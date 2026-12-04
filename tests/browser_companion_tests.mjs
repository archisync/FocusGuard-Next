import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import {test} from "node:test";
import {compileRules, decide, exactHostExpression, matches, normalizeHost, policySignature, siteChoices, siteRules} from "../browser-extension/policy.js";
import {isPrivateContext, instanceIdentity, permitRange, ownedSessionRuleIds} from "../browser-extension/context.js";

const rule = (value, match = "exact", list = "blocklist") => ({enabled: true, match, value, list});
const profile = (id, rules, active = true) => ({id, name: `Profile ${id}`, effective_active: active, remaining: 300, website_rules: rules});
const fixture = () => ({ok: true, server_now: 2000000000, settings: {"web.blocking_enabled": "true"}, presentation_editable: true, hard_mode: false, locked: false,
  categories: [{name: "Social", domains: ["social.example", "messages.example"]}], overrides: [],
  profiles: [profile(1, [rule("*.example", "wildcard"), rule("work.example", "exact", "allowlist")])]});

test("hostname matching agrees with exact, wildcard, regex, category and IP policy", () => {
  const snapshot = fixture();
  assert.equal(normalizeHost(" HTTPS://User:password@Example.COM.:8443/a?b=c "), "example.com");
  assert.equal(normalizeHost("https://[2001:db8::1]/"), "2001:db8::1");
  assert.equal(matches(rule("example.com"), "sub.example.com"), false);
  assert.equal(matches(rule("example.com"), "example.com"), true);
  assert.equal(matches(rule("*.example.com", "wildcard"), "example.com"), false);
  assert.equal(matches(rule("*.example.com", "wildcard"), "deep.sub.example.com"), true);
  assert.equal(matches(rule("a?.example.com", "wildcard"), "abc.example.com"), false);
  assert.equal(matches(rule("a?.example.com", "wildcard"), "a1.example.com"), true);
  assert.equal(matches(rule("/^social[0-9]+\\.example$/", "regex"), "social12.example"), true);
  assert.equal(matches(rule("/^social[0-9]+\\.example$/", "regex"), "x.social12.example"), false);
  assert.equal(matches(rule("Social", "category"), "deep.social.example", snapshot), true);
  assert.equal(matches(rule("Social", "category"), "social.example.evil", snapshot), false);
  assert.equal(matches(rule("192.0.2.0/24", "cidr"), "192.0.2.240"), true);
  assert.equal(matches(rule("192.0.2.0/24", "cidr"), "192.0.3.1"), false);
  assert.equal(matches(rule("2001:db8::/32", "cidr"), "2001:db8:abcd::2"), true);
  assert.equal(matches(rule("2001:db8::/32", "cidr"), "2001:db9::2"), false);
  assert.equal(matches(rule("::ffff:192.0.2.1", "ip"), "::ffff:c000:201"), true);
  assert.equal(matches({...rule("social.example"), enabled: false}, "social.example"), false);
});
test("an allowlist permits only its own profile and cannot relax another profile", () => {
  const snapshot = fixture();
  assert.equal(decide(snapshot, "social.example").blocked, true);
  assert.equal(decide(snapshot, "work.example").blocked, false);
  snapshot.profiles.push(profile(2, [rule("work.example")]));
  assert.equal(decide(snapshot, "work.example").blocked, true);
  assert.equal(decide(snapshot, "work.example").profile_id, 2);
  snapshot.profiles[1].effective_active = false;
  assert.equal(decide(snapshot, "work.example").blocked, false);
  snapshot.settings["web.blocking_enabled"] = "false";
  assert.equal(decide(snapshot, "social.example").blocked, false);
  assert.deepEqual(compileRules(snapshot, "chrome-extension://test/blocked.html"), []);
});
test("domain rules include the root, all subdomains and all paths in decisions and Chromium rules", () => {
  const snapshot = fixture();
  snapshot.profiles[0].website_rules = [rule("reddit.com", "domain")];
  const compiled = compileRules(snapshot, "chrome-extension://test/blocked.html");
  const redirects = compiled.filter(item => item.action.type === "redirect").map(item => new RegExp(item.condition.regexFilter, "i"));
  for (const url of ["https://reddit.com/", "https://reddit.com/r/funny", "https://www.reddit.com/r/funny", "http://deep.www.reddit.com:8080/a?q=b"]) {
    assert.equal(decide(snapshot, url).blocked, true, url);
    assert.equal(redirects.some(regex => regex.test(url)), true, url);
  }
  for (const url of ["https://notreddit.com/", "https://reddit.com.evil.test/", "https://reddit.com@safe.test/", "https://safe.test/?url=https://reddit.com/"]) {
    assert.equal(decide(snapshot, url).blocked, false, url);
    assert.equal(redirects.some(regex => regex.test(url)), false, url);
  }
  snapshot.profiles[0].website_rules.push(rule("work.reddit.com", "domain", "allowlist"));
  assert.equal(decide(snapshot, "https://sub.work.reddit.com/a").blocked, false);
  snapshot.profiles.push(profile(2, [rule("sub.work.reddit.com", "domain")]));
  assert.equal(decide(snapshot, "https://sub.work.reddit.com/a").blocked, true);
});
test("overrides expire against the supplied service clock and never apply in either lock mode", () => {
  const snapshot = fixture();
  snapshot.overrides.push({profile_id: 1, target_type: "website", target: "social.example", expires_at: 2000000010});
  assert.equal(decide(snapshot, "social.example", 2000000000).blocked, false);
  assert.equal(decide(snapshot, "social.example", 2000000010).blocked, true);
  assert.notEqual(policySignature(snapshot, 2000000000), policySignature(snapshot, 2000000010));
  for (const flag of ["locked", "hard_mode"]) {
    snapshot[flag] = true;
    assert.equal(decide(snapshot, "social.example", 2000000000).blocked, true);
    snapshot[flag] = false;
  }
  const signature = policySignature(snapshot, 2000000000);
  snapshot.profiles[0].remaining--;
  assert.equal(policySignature(snapshot, 2000000000), signature);
  snapshot.profiles[0].website_rules.push(rule("new.example"));
  assert.notEqual(policySignature(snapshot, 2000000000), signature);
});
test("DNR conditions anchor the hostname and gate overflow without dropping blocks", () => {
  const snapshot = fixture();
  snapshot.profiles[0].website_rules = [rule("example.com")];
  const rules = compileRules(snapshot, "chrome-extension://test/blocked.html");
  assert.equal(rules.length, 2);
  const condition = new RegExp(rules[0].condition.regexFilter, "i");
  for (const url of ["https://example.com/", "http://example.com:8080/a?q=b", "https://example.com./"]) assert.equal(condition.test(url), true, url);
  for (const url of ["https://sub.example.com/", "https://example.com.evil/", "https://safe.test/?url=https://example.com/", "https://example.com@evil.test/"]) assert.equal(condition.test(url), false, url);
  assert.equal(rules[0].action.type, "redirect");
  assert.equal(rules[1].action.type, "block");
  assert.equal(rules.some(item => item.action.type === "allow"), false);
  assert.equal(new RegExp(exactHostExpression("work.example")).test("https://sub.work.example/"), false);
  assert.equal(new RegExp(exactHostExpression("2001:db8::1")).test("https://[2001:db8::1]:8080/"), true);
  snapshot.profiles[0].website_rules = Array.from({length: 491}, (_, index) => rule(`host${index}.example`));
  const overflow = compileRules(snapshot, "chrome-extension://test/blocked.html");
  assert.equal(overflow.length, 1);
  assert.equal(overflow[0].condition.regexFilter, "^https?://.*$");
  assert.equal(overflow[0].action.type, "redirect");
});
test("manifest public keys produce the registered production and isolated test IDs", async () => {
  for (const [name, expected] of [["manifest.json", "pijfklmaobggppcbbflfmofaijdcnjgc"], ["manifest.test.json", "gfbphghbmacmlmhnjjgjjeghmnbmehae"]]) {
    const manifest = JSON.parse(await readFile(new URL(`../browser-extension/${name}`, import.meta.url), "utf8"));
    const digest = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex").slice(0, 32);
    assert.equal([...digest].map(char => String.fromCharCode(97 + parseInt(char, 16))).join(""), expected);
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.incognito, "split");
  }
});
// Node accepts top-level await in imported ESM but Chromium MV3 service workers
// do not. Compile the worker as an ordinary function after removing only its
// known static import so this harness exercises synchronous worker evaluation.
async function workerHarness(options = {}) {
  const source = await readFile(new URL("../browser-extension/background.js", import.meta.url), "utf8");
  const staticImport = /^import \{compileRules, decide, exactHostExpression, normalizeHost, policySignature, siteChoices, siteRules\} from "\.\/policy\.js";\r?\n/;
  const contextImport = /^import \{isPrivateContext, instanceIdentity, permitRange, ownedSessionRuleIds\} from "\.\/context\.js";\r?\n/m;
  assert.match(source, staticImport);
  assert.match(source, contextImport);
  const evaluate = new Function("chrome", "setInterval", "setTimeout", "clearTimeout", "performance", "Date",
    "compileRules", "decide", "exactHostExpression", "normalizeHost", "policySignature", "siteChoices", "siteRules",
    "isPrivateContext", "instanceIdentity", "permitRange", "ownedSessionRuleIds", source.replace(staticImport, "").replace(contextImport, ""));
  const event = () => ({listeners: [], addListener(callback) { this.listeners.push(callback); }});
  const state = {snapshot: fixture(), dynamic: [], session: [], updates: [], saved: {}, tabs: new Map(), intervals: [], alarms: [],
    dynamicUpdates: [], sessionUpdates: [], storageUpdates: [],
    elapsedOffset: 0, wallClock: Date.now(), ports: [], messages: [], badge: "", ...options};
  if (options.shared) for (const key of ["dynamic", "session", "saved"])
    Object.defineProperty(state, key, {get: () => options.shared[key], set: value => { options.shared[key] = value; }});
  const id = "pijfklmaobggppcbbflfmofaijdcnjgc", blocked = `chrome-extension://${id}/blocked.html`;
  const modify = (previous, change) => [...previous.filter(rule => !(change.removeRuleIds || []).includes(rule.id)), ...(change.addRules || [])];
  const chrome = {
    runtime: {id, lastError: null, getManifest: () => ({name: "FocusGuard Browser Companion"}), getURL: path => `chrome-extension://${id}/${path}`,
      onMessage: event(), onStartup: event(), onInstalled: event(), connectNative: () => {
        const connection = {onMessage: event(), onDisconnect: event(),
          disconnect() { connection.onDisconnect.listeners.forEach(callback => callback()); }, postMessage(request) {
            if (state.postError) throw new Error(state.postError);
            state.messages.push(structuredClone(request));
            let response;
            if (state.offline) response = {ok: false, error: "Offline test"};
            else if (request.command === "browser.heartbeat" && state.heartbeatReply) response = structuredClone(state.heartbeatReply);
            else if (request.command === "web.presentation.save") {
              response = state.saveError ? {ok: false, error: state.saveError} : {ok: true};
              if (response.ok) state.snapshot.settings["web.block_page_custom_message"] = request.args.message;
            } else if (request.command.startsWith("browser.rule.") || request.command.startsWith("browser.profile.")) {
              response = state.actionError ? {ok: false, error: state.actionError} : {ok: true};
            } else response = request.command === "browser.snapshot" ? structuredClone(state.snapshot) : {ok: true, ...decide(state.snapshot, request.args.host, state.snapshot.server_now)};
            queueMicrotask(() => connection.onMessage.listeners.forEach(callback => callback({...response, id: request.id})));
          }};
        state.ports.push(connection); return connection;
      }},
    extension: {isAllowedIncognitoAccess: async () => true, inIncognitoContext: !!options.privateContext},
    declarativeNetRequest: {getDynamicRules: async () => state.dynamic, getSessionRules: async () => state.session,
      updateDynamicRules: async change => { state.dynamicUpdates.push(structuredClone(change)); state.dynamic = modify(state.dynamic, change); },
      updateSessionRules: async change => { state.sessionUpdates.push(structuredClone(change)); state.session = modify(state.session, change); },
      isRegexSupported: async () => ({isSupported: true})},
    storage: {onChanged: event(), local: {setAccessLevel: async () => {}, get: async () => {
      if (state.storageError) throw new Error(state.storageError);
      return state.storagePending || state.saved;
    }, set: async value => { state.storageUpdates.push(structuredClone(value)); state.saved = {...state.saved, ...value}; }}},
    action: {setBadgeText: async ({text}) => { state.badge = text; }, setBadgeBackgroundColor: async () => {}, setTitle: async () => {}},
    tabs: {onRemoved: event(), query: async () => [...state.tabs.values()].filter(tab => /^https?:/.test(tab.url)),
      get: async tabId => state.tabs.get(tabId), update: async (tabId, change) => { state.updates.push({tabId, ...change}); state.tabs.set(tabId, {...state.tabs.get(tabId), ...change}); }, remove: async tabId => state.tabs.delete(tabId)},
    webNavigation: {onBeforeNavigate: event(), onErrorOccurred: event()}, webRequest: {onBeforeRequest: event()},
    alarms: {onAlarm: event(), create: async (...args) => { state.alarms.push(args); }}
  };
  evaluate(chrome, callback => { state.intervals.push(callback); return 1; }, setTimeout, clearTimeout,
    {now: () => performance.now() + state.elapsedOffset}, {now: () => state.wallClock},
    compileRules, decide, exactHostExpression, normalizeHost, policySignature, siteChoices, siteRules,
    isPrivateContext, instanceIdentity, permitRange, ownedSessionRuleIds);
  const message = (command, sender = {id}) => new Promise(resolve => chrome.runtime.onMessage.listeners[0](typeof command === "string" ? {command} : command, sender, resolve));
  return {state, chrome, id, blocked, message};
}
const settle = () => new Promise(resolve => setTimeout(resolve, 20));

test("both block pages refresh the hostname and report each fragment navigation once", async () => {
  for (const [folder, apiName] of [["browser-extension", "chrome"], ["browser-extension-firefox", "browser"]]) {
    const source = await readFile(new URL(`../${folder}/blocked.js`, import.meta.url), "utf8");
    const elements = new Map(), listeners = new Map(), timers = [], requests = [];
    const document = {documentElement: {dataset: {}}, getElementById(id) {
      if (!elements.has(id)) elements.set(id, {textContent: "", hidden: false, addEventListener() {}});
      return elements.get(id);
    }};
    const location = {hash: "#https://reddit.com/"};
    const api = {runtime: {async sendMessage(request) {
      requests.push(structuredClone(request));
      return {ok: true, host: new URL(location.hash.slice(1)).hostname, decision: {blocked: true}, settings: {"web.block_page_custom_message": "Plain text <message>"}};
    }}};
    new Function(apiName, "document", "location", "addEventListener", "setInterval", source)(api, document, location,
      (name, callback) => listeners.set(name, callback), callback => timers.push(callback));
    await settle();assert.equal(elements.get("host").textContent, "reddit.com");
    assert.equal(elements.get("message").textContent, "Plain text <message>");
    timers[0]();await settle();assert.equal(requests.filter(request => request.record).length, 1);
    location.hash = "#https://www.reddit.com/r/funny";listeners.get("hashchange")();await settle();
    assert.equal(elements.get("host").textContent, "www.reddit.com");
    const recorded = requests.filter(request => request.record);assert.equal(recorded.length, 2);assert.notEqual(recorded[0].attempt_id, recorded[1].attempt_id);
    timers[0]();await settle();assert.equal(requests.filter(request => request.record).length, 2);
  }
});

test("MV3 worker and its imports evaluate without top-level await and register listeners before startup awaits", async () => {
  for (const name of ["policy.js", "context.js"]) {
    const source = await readFile(new URL(`../browser-extension/${name}`, import.meta.url), "utf8");
    assert.doesNotThrow(() => new Function(source.replace(/^export function /gm, "function ")),
      `The transitive ${name} import must also evaluate synchronously.`);
  }
  let release;
  const storagePending = new Promise(resolve => { release = resolve; });
  const {state, chrome, message} = await workerHarness({storagePending});
  for (const event of [chrome.runtime.onMessage, chrome.runtime.onStartup, chrome.runtime.onInstalled,
    chrome.alarms.onAlarm, chrome.webNavigation.onBeforeNavigate, chrome.webNavigation.onErrorOccurred, chrome.webRequest.onBeforeRequest, chrome.tabs.onRemoved])
    assert.equal(event.listeners.length, 1, "Event listeners must register without awaiting startup storage.");
  assert.equal(state.intervals.length, 1);
  assert.equal(state.alarms.length, 1, "An alarm must wake a worker whose initialization previously failed.");
  const starting = await message("status");
  assert.equal(starting.initialized, false);
  assert.equal(starting.phase, "starting");
  release({}); await settle();
  assert.equal((await message("status")).connected, true);
});

test("worker reports startup failure and recovers on the reconnect alarm", async () => {
  const {state, chrome, message} = await workerHarness({storageError: "Storage unavailable"});
  await settle();
  const failure = await message("status");
  assert.equal(failure.initialized, false);
  assert.match(failure.error, /Companion startup failed: Storage unavailable/);
  assert.equal(state.ports.length, 0);
  await settle(); // The popup's status request also retried the failing startup.
  state.storageError = "";
  chrome.alarms.onAlarm.listeners[0]({name: "focusguard-reconnect"});
  await settle();
  const recovered = await message("status");
  assert.equal(recovered.initialized, true);
  assert.equal(recovered.connected, true);
  assert.equal(recovered.rules_loaded, true);
  assert.equal(recovered.error, "");
  assert.equal(state.badge, "");
  assert.equal(state.intervals.length, 1, "Retrying startup must not duplicate heartbeat timers.");
});

test("worker explains a pending browser closure reported by the service heartbeat", async () => {
  const reason = "Default: Companion must be loaded from the installed FocusGuard browser-extension folder; copies cannot satisfy browser protection.";
  const {state, message} = await workerHarness({heartbeatReply: {ok: true, compliant: false, reason, remaining_seconds: 12}});
  await settle();
  const warned = await message("status");
  assert.equal(warned.connected, true);
  assert.equal(warned.phase, "attention");
  assert.ok(warned.error.startsWith(reason));
  assert.match(warned.error, /closes in 12 s/);
  assert.equal(state.badge, "!");
  state.heartbeatReply = {ok: true};
  state.intervals[0]();
  await settle();
  const fixed = await message("status");
  assert.equal(fixed.error, "");
  assert.equal(fixed.phase, "ready");
  assert.equal(state.badge, "");
});

async function allowFromGate(harness, tabId, host = "work.example") {
  const url = `${harness.blocked}#https://${host}/project`;
  harness.state.tabs.set(tabId, {id: tabId, url, incognito: !!harness.state.privateContext});
  return harness.message({command: "resolve"}, {id: harness.id, url, tab: {id: tabId}});
}

test("split workers share one guard identity and private startup preserves regular DNR rules and permits", async () => {
  const regular = await workerHarness(); await settle();
  assert.equal((await allowFromGate(regular, 11)).allowed, true);
  const normalIds = regular.state.session.map(rule => rule.id);
  assert.ok(normalIds.every(id => id >= 1000000 && id < 2000000));
  regular.state.session.push({id: 900001});
  const dynamic = structuredClone(regular.state.dynamic);
  const privateWorker = await workerHarness({privateContext: true, shared: regular.state}); await settle();
  assert.equal((await privateWorker.message("status")).connected, true);
  const heartbeat = harness => harness.state.messages.find(request => request.command === "browser.heartbeat").args;
  assert.equal(heartbeat(privateWorker).instance_id, heartbeat(regular).instance_id);
  assert.equal(privateWorker.state.dynamicUpdates.length, 0, "Only the regular worker publishes shared dynamic rules.");
  assert.equal(privateWorker.state.storageUpdates.length, 0, "Private workers must not replace shared identity or policy storage.");
  assert.deepEqual(privateWorker.state.dynamic, dynamic);
  for (const id of [...normalIds, 900001]) assert.ok(privateWorker.state.session.some(rule => rule.id === id));
  assert.equal((await allowFromGate(privateWorker, 22)).allowed, true);
  const privateRules = privateWorker.state.session.filter(rule => rule.condition?.tabIds?.includes(22));
  assert.ok(privateRules.length > 0);
  assert.ok(privateRules.every(rule => rule.id >= 2000000 && rule.id < 3000000));
  regular.state.snapshot.profiles.push(profile(2, [rule("work.example")]));
  regular.state.intervals[0](); await settle();
  assert.deepEqual(regular.state.session, [{id: 900001}], "A regular policy change must revoke both contexts' permits while preserving other rule namespaces.");
});

test("a private first-run worker waits for regular profile identity without registering a second guard instance", async () => {
  const privateWorker = await workerHarness({privateContext: true}); await settle();
  const first = await privateWorker.message("status");
  assert.equal(first.initialized, false);
  assert.match(first.error, /Waiting for the regular browser companion/);
  assert.equal(privateWorker.state.ports.length, 0);
  assert.equal(privateWorker.state.storageUpdates.length, 0);
  await settle();
  const instanceId = "b1166be2-ef64-4dbd-bab3-d56ea911dc0d";
  privateWorker.state.saved = {instance_id: instanceId};
  privateWorker.chrome.storage.onChanged.listeners[0]({instance_id: {newValue: instanceId}}, "local");
  await settle();
  assert.equal((await privateWorker.message("status")).connected, true);
  const heartbeats = privateWorker.state.messages.filter(request => request.command === "browser.heartbeat");
  assert.ok(heartbeats.length > 0);
  assert.ok(heartbeats.every(request => request.args.instance_id === instanceId));
});

test("an offline private worker adopts shared policy updates and revokes cached allows without rewriting shared DNR", async () => {
  const regular = await workerHarness(); await settle();
  const privateWorker = await workerHarness({privateContext: true, shared: regular.state}); await settle();
  assert.equal((await allowFromGate(privateWorker, 22)).allowed, true);
  const updated = structuredClone(privateWorker.state.snapshot);
  updated.server_now += 1;
  updated.profiles.push(profile(2, [rule("work.example")]));
  privateWorker.state.offline = true;
  privateWorker.chrome.storage.onChanged.listeners[0]({policy: {newValue: updated}}, "local");
  await settle();
  assert.equal((await privateWorker.message("status")).connected, false);
  assert.equal(privateWorker.state.tabs.get(22).url, `${privateWorker.blocked}#https://work.example/project`);
  const decision = await allowFromGate(privateWorker, 22);
  assert.equal(decision.decision.blocked, true);
  assert.equal(decision.decision.cached, true);
  assert.equal(privateWorker.state.session.some(rule => rule.condition?.tabIds?.includes(22)), false);
  assert.equal(privateWorker.state.dynamicUpdates.length, 0);
});

test("a private cached permit removed by its peer is recreated before returning an allowed tab", async () => {
  const instanceId = "b1166be2-ef64-4dbd-bab3-d56ea911dc0d";
  const privateWorker = await workerHarness({privateContext: true, saved: {instance_id: instanceId}}); await settle();
  assert.equal((await allowFromGate(privateWorker, 22)).allowed, true);
  const oldIds = privateWorker.state.session.map(rule => rule.id);
  privateWorker.state.session = [];
  assert.equal((await allowFromGate(privateWorker, 22)).allowed, true);
  assert.ok(privateWorker.state.session.length > 0);
  assert.ok(privateWorker.state.session.every(rule => !oldIds.includes(rule.id)));
  assert.equal(privateWorker.state.tabs.get(22).url, "https://work.example/project");
});

test("allow-only navigation preloads listed supporting hosts only when every active profile permits them", async () => {
  const snapshot = fixture();
  snapshot.profiles = [profile(1, [rule("work.example", "exact", "allowlist"),
    rule("cdn.example", "domain", "allowlist"), rule("Social", "category", "allowlist"),
    {...rule("disabled.example", "exact", "allowlist"), enabled: false}]),
    profile(2, [rule("social.example", "domain")]),
    profile(3, [rule("inactive.example", "exact", "allowlist")], false)];
  const harness = await workerHarness({snapshot}); await settle();
  assert.equal((await allowFromGate(harness, 27)).allowed, true);
  const granted = harness.state.session.map(item => item.condition.regexFilter);
  assert.deepEqual(new Set(granted), new Set(["work.example", "cdn.example", "messages.example"].map(exactHostExpression)));
  assert.ok(harness.state.session.every(item => item.condition.tabIds.length === 1 && item.condition.tabIds[0] === 27));
  assert.ok(!granted.some(expression => new RegExp(expression).test("https://social.example/")),
    "An allow rule cannot preload a host blocked by a different active profile.");
});

test("concurrent supporting requests install one exact-host permit per tab", async () => {
  const harness = await workerHarness(); await settle();
  const onRequest = harness.chrome.webRequest.onBeforeRequest.listeners[0];
  for (let index = 0; index < 25; ++index)
    onRequest({type: "image", tabId: 31, url: `https://work.example/image-${index}.png`});
  await settle();
  assert.equal(harness.state.session.length, 1);
  assert.equal(harness.state.session[0].condition.regexFilter, exactHostExpression("work.example"));
  assert.deepEqual(harness.state.session[0].condition.tabIds, [31]);
  assert.equal(harness.state.sessionUpdates.filter(change => change.addRules?.length).length, 1,
    "Concurrent requests must share the pending grant instead of consuming duplicate rule IDs.");
});

test("worker replaces failed native ports and ignores a stale port disconnect", async () => {
  const {state, message} = await workerHarness({postError: "Native host not registered"});
  await settle();
  const disconnected = await message("status");
  assert.equal(disconnected.connected, false);
  assert.match(disconnected.error, /Native host not registered/);
  const stalePort = state.ports[0];
  state.postError = ""; state.intervals[0](); await settle();
  assert.equal((await message("status")).connected, true);
  stalePort.disconnect(); await settle();
  assert.equal((await message("status")).connected, true, "An old native connection must not mark the replacement offline.");
});
test("block-page decisions and reports follow the live tab after a same-document redirect", async () => {
  const {state, id, blocked, message} = await workerHarness();await settle();
  const sender = {id, url: `${blocked}#https://social.example/`, tab: {id: 9, incognito: false}};
  state.tabs.set(9, {id: 9, url: `${blocked}#https://messages.example/path`, incognito: false});
  const result = await message({command: "resolve", record: true, attempt_id: "same-document"}, sender);
  assert.equal(result.ok, true);assert.equal(result.host, "messages.example");
  assert.equal(state.messages.filter(item => item.command === "website.blocked").at(-1).args.host, "messages.example");
  const recorded = state.messages.filter(item => item.command === "website.blocked").length;
  state.tabs.get(9).incognito = true;
  assert.equal((await message({command: "resolve", record: true}, sender)).host, "messages.example");
  assert.equal(state.messages.filter(item => item.command === "website.blocked").length, recorded);
  state.tabs.get(9).url = "https://safe.example/";
  assert.equal((await message({command: "resolve", record: true}, sender)).ok, false);
});

test("managed policy errors open our block page only for a currently blocked matching navigation", async () => {
  const {state, chrome, blocked} = await workerHarness(); await settle();
  const onError = chrome.webNavigation.onErrorOccurred.listeners[0];
  const navigation = {tabId: 8, frameId: 0, url: "https://social.example/page", error: "net::ERR_BLOCKED_BY_ADMINISTRATOR"};
  state.tabs.set(8, {id: 8, url: navigation.url});
  onError(navigation); await settle();
  assert.equal(state.tabs.get(8).url, `${blocked}#${navigation.url}`);
  const count = state.updates.length;
  onError({...navigation, url: state.tabs.get(8).url}); await settle();
  assert.equal(state.updates.length, count, "Extension block-page failures must not cause redirect loops.");
  state.tabs.set(8, {id: 8, url: "https://work.example/"});
  onError({...navigation, url: "https://work.example/"});
  onError(navigation); // A stale error must not replace the user's next allowed page.
  await settle();
  assert.equal(state.tabs.get(8).url, "https://work.example/");
  assert.equal(state.updates.length, count, "Foreign managed blocks and stale errors stay untouched.");
  state.tabs.set(8, {id: 8, url: navigation.url});
  onError({...navigation, frameId: 2});
  onError({...navigation, error: "net::ERR_NAME_NOT_RESOLVED"}); await settle();
  assert.equal(state.updates.length, count);
});

test("worker saves only the popup message and reports service rejection or a newly locked policy", async () => {
  const {state, id, chrome, message} = await workerHarness(); await settle();
  const sender = {id, url: chrome.runtime.getURL("popup.html")};
  assert.equal((await message("status")).presentation_editable, true);
  const save = value => message({command: "presentation.save", message: value, arbitrary_setting: "ignored"}, sender);
  assert.equal((await save("Stay with your plan.")).ok, true); await settle();
  assert.equal((await message("status")).custom_message, "Stay with your plan.");
  const forwarded = state.messages.filter(item => item.command === "web.presentation.save");
  assert.deepEqual(forwarded[0].args, {message: "Stay with your plan."});
  assert.equal((await message({command: "presentation.save", message: "Wrong page"}, {id, url: chrome.runtime.getURL("blocked.html")})).ok, false);
  assert.equal((await save("x".repeat(1001))).ok, false);
  assert.equal(state.messages.filter(item => item.command === "web.presentation.save").length, 1);
  state.saveError = "Hard Mode became active.";
  assert.equal((await save("Rejected at the service")).error, state.saveError,
    "The service must decide edits even when the cached snapshot still says editable.");
  state.snapshot.presentation_editable = false; state.intervals[0](); await settle();
  assert.equal((await message("status")).presentation_editable, false);
  assert.match((await save("Locked")).error, /locked/);
  state.offline = true; state.intervals[0](); await settle();
  assert.equal((await message("status")).presentation_editable, false);
  assert.match((await save("Offline")).error, /Connect to FocusGuard/);
});

test("worker clears exact-host permits and redirects already-open tabs when policy changes", async () => {
    const {state, chrome, id, blocked} = await workerHarness();
    await settle();
    const gate = `${blocked}#https://work.example/project`;
    state.tabs.set(9, {id: 9, url: gate});
    const response = await new Promise(resolve => chrome.runtime.onMessage.listeners[0]({command: "resolve"}, {id, tab: {id: 9}, url: gate}, resolve));
    assert.equal(response.allowed, true);
    assert.equal(state.session.length, 1);
    assert.deepEqual(state.session[0].condition.tabIds, [9]);
    assert.equal(state.tabs.get(9).url, "https://work.example/project");
    state.snapshot.profiles.push(profile(2, [rule("work.example")]));
    state.intervals[0]();
    await settle();
    assert.equal(state.session.length, 0, "Policy updates remove old per-tab exceptions.");
    assert.equal(state.tabs.get(9).url, `${blocked}#https://work.example/project`, "The new block covers an existing page.");
    assert.equal(state.dynamic.some(item => item.action.type === "allow"), false);
    state.snapshot.overrides.push({profile_id: 2, target_type: "website", target: "work.example", expires_at: state.snapshot.server_now + 10});
    state.intervals[0](); await settle();
    const allowedAgain = await new Promise(resolve => chrome.runtime.onMessage.listeners[0]({command: "resolve"}, {id, tab: {id: 9}, url: state.tabs.get(9).url}, resolve));
    assert.equal(allowedAgain.allowed, true);
    assert.equal(state.session.length, 1);
    state.offline = true;
    state.wallClock = 946684800000; // A backwards Windows clock must not extend the exception.
    state.elapsedOffset = 11000;
    state.intervals[0](); await settle();
    assert.equal(state.session.length, 0, "Monotonic elapsed time expires a cached exception during an outage.");
    assert.equal(state.tabs.get(9).url, `${blocked}#https://work.example/project`);
});

test("both browser popups time out unresponsive status and private checks then recover", async () => {
  for (const folder of ["browser-extension", "browser-extension-firefox"]) {
    const source = await readFile(new URL(`../${folder}/popup.js`, import.meta.url), "utf8");
    const nodes = popupNodes();
    const timers = new Map(), intervals = [];
    let timerId = 0, healthy = false;
    const api = {runtime: {getManifest: () => ({name: "FocusGuard Browser Companion"}), sendMessage: async () => {
      if (!healthy) return new Promise(() => {});
      return {ok: true, initialized: true, connected: true, rules_loaded: true, rules: 4, last_sync: 123000, error: ""};
    }}, extension: {isAllowedIncognitoAccess: async () => healthy ? true : new Promise(() => {})}};
    new Function(folder === "browser-extension" ? "chrome" : "browser", "document", "setInterval", "setTimeout", "clearTimeout", source)(
      api, fakeDocument(nodes), callback => { intervals.push(callback); },
      (callback, ms) => { assert.equal(ms, 3000); timers.set(++timerId, callback); return timerId; }, id => timers.delete(id));
    await settle();
    assert.equal(timers.size, 2);
    for (const [id, callback] of timers) { timers.delete(id); callback(); }
    await settle();
    assert.match(nodes.get("connection").textContent, /unavailable/i, folder);
    assert.match(nodes.get("detail").textContent, /3 seconds/, folder);
    assert.match(nodes.get("private").textContent, /could not be verified/, folder);
    healthy = true; intervals[0](); await settle();
    assert.equal(nodes.get("connection").textContent, "Connected to FocusGuard", folder);
    assert.equal(nodes.get("private").textContent, "Private-window access is enabled.", folder);
    assert.match(nodes.get("rules").textContent, /4 browser rules/, folder);
    assert.equal(timers.size, 0, "Successful refresh must clear both deadline timers.");
  }
});

function fakeNode(tag = "div") {
  return {tag, textContent: "", value: "", disabled: true, hidden: false, className: "", children: [], listeners: {},
    addEventListener(event, callback) { this.listeners[event] = callback; },
    replaceChildren(...nodes) { this.children = nodes; }, append(...nodes) { this.children.push(...nodes); }};
}
function popupNodes() {
  const nodes = new Map(), get = nodes.get.bind(nodes);
  nodes.get = id => { if (!nodes.has(id)) nodes.set(id, fakeNode()); return get(id); };
  return nodes;
}
const fakeDocument = nodes => ({getElementById: id => nodes.get(id), createElement: tag => fakeNode(tag)});

test("both popup editors preserve typing, save the message and expose rejection without unlocking the form", async () => {
  for (const folder of ["browser-extension", "browser-extension-firefox"]) {
    const source = await readFile(new URL(`../${folder}/popup.js`, import.meta.url), "utf8");
    const nodes = popupNodes(), intervals = [], sent = [];
    const status = {ok: true, initialized: true, connected: true, presentation_editable: true, custom_message: "Old message", host: "com.focusguard.browser.test"};
    let rejection = "";
    const api = {runtime: {getManifest: () => ({name: "FocusGuard Browser Companion - Test"}), sendMessage: async request => {
      if (request.command === "status") return structuredClone(status);
      sent.push(request);
      if (rejection) return {ok: false, error: rejection};
      status.custom_message = request.message; return {ok: true};
    }}, extension: {isAllowedIncognitoAccess: async () => true}};
    new Function(folder === "browser-extension" ? "chrome" : "browser", "document", "setInterval", source)(
      api, fakeDocument(nodes), callback => { intervals.push(callback); });
    await settle();
    const editor = nodes.get("custom-message"), button = nodes.get("save-message");
    assert.equal(editor.value, "Old message"); assert.equal(editor.disabled, false);
    assert.equal(nodes.get("variant").textContent, "Test companion - com.focusguard.browser.test");
    editor.value = "My new message"; editor.listeners.input();
    intervals[0](); await settle();
    assert.equal(editor.value, "My new message", "Polling must not overwrite unsaved typing.");
    await nodes.get("message-form").listeners.submit({preventDefault() {}}); await settle();
    assert.deepEqual(sent[0], {command: "presentation.save", message: "My new message"});
    assert.equal(nodes.get("save-status").textContent, "Message saved.");
    editor.value = "Keep this rejected edit"; editor.listeners.input();
    rejection = "A schedule became active. Settings are locked.";
    await nodes.get("message-form").listeners.submit({preventDefault() {}}); await settle();
    assert.equal(nodes.get("save-status").textContent, rejection);
    assert.equal(editor.value, "Keep this rejected edit");
    status.error = "Specified native messaging host not found."; intervals[0](); await settle();
    assert.match(nodes.get("detail").textContent, /matching Test MSI/);
    assert.match(nodes.get("detail").textContent, /separate native hosts/);
    status.presentation_editable = false; intervals[0](); await settle();
    assert.equal(editor.disabled, true); assert.equal(button.disabled, true);
    const sentBefore = sent.length;
    await nodes.get("message-form").listeners.submit({preventDefault() {}});
    assert.equal(sent.length, sentBefore, "Locked forms must not issue a save request.");
    status.connected = false; intervals[0](); await settle();
    assert.equal(editor.disabled, true);
    assert.match(nodes.get("custom-help").textContent, /Connect to FocusGuard/);
    assert.equal(editor.value, "Keep this rejected edit");
  }
});

test("site helpers suggest safe rule scopes and list every matching saved rule", () => {
  assert.deepEqual(siteChoices("https://www.reddit.com/r/x").map(choice => `${choice.match}:${choice.value}`), ["domain:reddit.com", "exact:www.reddit.com"]);
  assert.deepEqual(siteChoices("mail.google.com").map(choice => choice.value), ["google.com", "mail.google.com", "mail.google.com"]);
  assert.equal(siteChoices("news.bbc.co.uk")[0].value, "bbc.co.uk", "A country second-level suffix is never offered alone.");
  assert.deepEqual(siteChoices("192.168.1.10"), [{match: "exact", value: "192.168.1.10"}]);
  assert.deepEqual(siteChoices("not a url ::"), []);
  const snapshot = fixture();
  snapshot.profiles.push({id: 2, name: "Study", effective_active: false, website_rules: [{id: 9, ...rule("reddit.com", "domain"), enabled: false}]});
  const found = siteRules(snapshot, "old.reddit.com");
  assert.deepEqual(found.map(item => [item.profile_id, item.rule_id, item.enabled]), [[2, 9, false]], "Disabled and inactive rules are still listed.");
});

test("worker forwards popup and manager rule actions, validates inputs and rejects other senders", async () => {
  const {state, id, chrome, message} = await workerHarness(); await settle();
  state.snapshot.profiles.push({id: 2, name: "Study", effective_active: false, website_rules: []});
  state.snapshot.rules_editable = true; state.snapshot.can_add_blocks = true;
  state.intervals[0](); await settle();
  const popup = {id, url: chrome.runtime.getURL("popup.html")}, manager = {id, url: `${chrome.runtime.getURL("manage.html")}#x`};
  const status = await message({command: "status", url: "https://www.reddit.com/r/focus"}, popup);
  assert.equal(status.site.host, "www.reddit.com");
  assert.equal(status.site.choices[0].value, "reddit.com");
  assert.equal(status.can_add_blocks, true); assert.equal(status.rules_editable, true);
  assert.deepEqual(status.profiles.map(profile => profile.id), [1, 2]);
  assert.equal(status.profiles[0].website_rules, undefined, "The popup status omits full rule lists.");
  assert.ok(Array.isArray((await message({command: "status", detail: true}, manager)).profiles[0].website_rules));
  const blockedStatus = await message({command: "status", url: `chrome-extension://${id}/blocked.html#https://news.example/a`}, popup);
  assert.equal(blockedStatus.site.host, "news.example", "The popup on a block page describes the blocked website.");
  assert.equal(blockedStatus.site.decision.blocked, true);
  assert.equal((await message({command: "status", url: "chrome://settings"}, popup)).site.supported, false);

  assert.equal((await message({command: "rule.add", profile_id: "1", list: "blocklist", match: "domain", value: "Reddit.COM"}, popup)).ok, true);
  assert.equal((await message({command: "rule.remove", rule_id: 7}, manager)).ok, true);
  assert.equal((await message({command: "profile.activate", profile_id: 2}, popup)).ok, true);
  assert.equal((await message({command: "profile.create", name: "  Deep work  "}, manager)).ok, true);
  const forwarded = state.messages.filter(item => /^browser\.(rule|profile)\./.test(item.command));
  assert.deepEqual(forwarded.map(item => [item.command, item.args]), [
    ["browser.rule.add", {profile_id: 1, list: "blocklist", match: "domain", value: "reddit.com"}],
    ["browser.rule.remove", {rule_id: 7}], ["browser.profile.activate", {profile_id: 2}], ["browser.profile.create", {name: "Deep work"}]]);
  assert.equal(chrome.runtime.onMessage.listeners[0]({command: "rule.add", profile_id: 1, list: "blocklist", match: "exact", value: "a.example"},
    {id: "other", url: chrome.runtime.getURL("popup.html")}, () => assert.fail("Foreign extensions get no reply.")), false);
  for (const sender of [{id, url: chrome.runtime.getURL("blocked.html")}, {id}])
    assert.equal((await message({command: "rule.add", profile_id: 1, list: "allowlist", match: "exact", value: "a.example"}, sender)).ok, false);
  assert.equal(state.messages.filter(item => /^browser\.(rule|profile)\./.test(item.command)).length, 4, "Untrusted senders never reach the native host.");
  state.actionError = "Settings and existing rules cannot be changed while Hard Mode, Locked Mode, or a schedule is active.";
  const rejected = await message({command: "rule.remove", rule_id: 7}, popup);
  assert.equal(rejected.error, state.actionError);
  assert.equal((await message("status")).last_action.ok, false);
  assert.equal((await message({command: "quick.set", profile_id: 2}, popup)).ok, true);
  assert.equal(state.saved.quick_profile_id, 2);
  assert.equal((await message("status")).quick_profile_id, 2);
  assert.equal((await message({command: "quick.set", profile_id: 1}, {id, url: chrome.runtime.getURL("blocked.html")})).ok, false);
});

test("popup shows the current site, offers scoped block and allow actions and honors locks", async () => {
  for (const folder of ["browser-extension", "browser-extension-firefox"]) {
    const source = await readFile(new URL(`../${folder}/popup.js`, import.meta.url), "utf8");
    const nodes = popupNodes(), intervals = [], sent = [];
    const status = {ok: true, initialized: true, connected: true, presentation_editable: true, rules_editable: true, can_add_blocks: true,
      host: "com.focusguard.browser", quick_profile_id: 2,
      profiles: [{id: 1, name: "Work", effective_active: true, rule_count: 3}, {id: 2, name: "Study", effective_active: false, rule_count: 0}],
      site: {supported: true, host: "www.reddit.com", choices: siteChoices("www.reddit.com"), decision: {blocked: false},
        rules: [{profile_id: 1, profile_name: "Work", rule_id: 5, list: "allowlist", match: "domain", value: "reddit.com", enabled: true}]}};
    const api = {runtime: {getManifest: () => ({name: "FocusGuard Browser Companion"}), sendMessage: async request => {
      if (request.command === "status") { assert.equal(request.url, "https://www.reddit.com/r/focus"); return structuredClone(status); }
      sent.push(request); return {ok: true};
    }}, tabs: {query: async () => [{url: "https://www.reddit.com/r/focus"}]}, extension: {isAllowedIncognitoAccess: async () => true}};
    new Function(folder === "browser-extension" ? "chrome" : "browser", "document", "setInterval", source)(api, fakeDocument(nodes), callback => { intervals.push(callback); });
    await settle();
    assert.equal(nodes.get("site-card").hidden, false, folder);
    assert.equal(nodes.get("site-host").textContent, "www.reddit.com");
    assert.equal(nodes.get("site-state").textContent, "Allowed");
    assert.equal(nodes.get("profile-select").children.find(option => option.selected).value, "2", "The quick-action profile is preselected.");
    assert.deepEqual(nodes.get("scope-select").children.map(option => option.textContent), ["reddit.com and its subdomains", "Only www.reddit.com"]);
    assert.equal(nodes.get("site-rules").children.length, 1);
    assert.equal(nodes.get("block-site").disabled, false); assert.equal(nodes.get("allow-site").disabled, false);
    nodes.get("block-site").listeners.click(); await settle();
    assert.deepEqual(sent.at(-1), {command: "rule.add", profile_id: 2, list: "blocklist", match: "domain", value: "reddit.com"});
    assert.match(nodes.get("action-status").textContent, /Blocked reddit.com and its subdomains in Study/);
    nodes.get("scope-select").listeners.change({target: {value: "exact:www.reddit.com"}});
    nodes.get("allow-site").listeners.click(); await settle();
    assert.deepEqual(sent.at(-1), {command: "rule.add", profile_id: 2, list: "allowlist", match: "exact", value: "www.reddit.com"});
    nodes.get("quick-host").value = "https://Example.org/path";
    await nodes.get("quick-form").listeners.submit({preventDefault() {}}); await settle();
    assert.deepEqual(sent.at(-1), {command: "rule.add", profile_id: 2, list: "blocklist", match: "domain", value: "example.org"});
    Object.assign(status, {hard_mode: true, hard_remaining: 3600, rules_editable: false});
    intervals[0](); await settle();
    assert.equal(nodes.get("allow-site").disabled, true, "Allowing waits for Hard Mode to end.");
    assert.equal(nodes.get("block-site").disabled, false, "Blocking stays available in Hard Mode.");
    assert.match(nodes.get("mode-banner").textContent, /Hard Mode is on for 1h 0m/);
    status.locked = true; status.can_add_blocks = false; intervals[0](); await settle();
    assert.equal(nodes.get("block-site").disabled, true);
  }
});
