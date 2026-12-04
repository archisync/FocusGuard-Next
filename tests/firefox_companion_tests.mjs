import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import {decide} from "../browser-extension-firefox/policy.js";

test("Firefox packages use isolated IDs and the shared policy implementation", async () => {
  const chromium = await readFile(new URL("../browser-extension/policy.js", import.meta.url), "utf8");
  const firefox = await readFile(new URL("../browser-extension-firefox/policy.js", import.meta.url), "utf8");
  assert.equal(firefox, chromium);
  for (const [name, expected] of [["manifest.json", "focusguardmain@focusguard.local"], ["manifest.test.json", "focusguard-test@focusguard.local"]]) {
    const manifest = JSON.parse(await readFile(new URL(`../browser-extension-firefox/${name}`, import.meta.url), "utf8"));
    assert.ok(manifest.name.length > 0 && manifest.name.length <= 45, "Mozilla signing requires a name of at most 45 characters");
    assert.doesNotMatch(manifest.name, /Mozilla|Firefox/i, "Submission names must use FocusGuard branding only");
    assert.equal(manifest.browser_specific_settings.gecko.id, expected);
    assert.equal(manifest.background.persistent, true);
    assert.ok(manifest.permissions.includes("webRequestBlocking"));
  }
});
test("Firefox cancels blocked resources, waits for navigation decisions and sends profile heartbeats", async () => {
  const event = () => ({listeners: [], addListener(callback, filter, options) { this.listeners.push(callback); this.options = options; }});
  const id = "focusguardmain@focusguard.local", origin = "moz-extension://test-instance/";
  const rule = (value, list = "blocklist") => ({enabled: true, match: "exact", list, value});
  const state = {snapshot: {ok: true, server_now: 2000000000, settings: {"web.blocking_enabled": "true"}, categories: [], overrides: [],
    profiles: [{id: 1, name: "Work", effective_active: true, website_rules: [rule("blocked.example"), rule("allowed.example"), rule("allowed.example", "allowlist")]}]},
    messages: [], tabs: new Map(), storage: {}, timers: [], privateAllowed: true};
  const onMessage = event(), onDisconnect = event(), originalInterval = globalThis.setInterval;
  globalThis.setInterval = callback => { state.timers.push(callback); return 1; };
  globalThis.browser = {
    runtime: {id, getManifest: () => ({name: "FocusGuard Main Browser Companion"}), getURL: path => origin + path,
      onMessage: event(), connectNative: () => ({onMessage, onDisconnect, disconnect() {}, postMessage(request) {
        state.messages.push(structuredClone(request));
        const response = request.command === "browser.snapshot" ? structuredClone(state.snapshot) : request.command === "browser.heartbeat" ? {ok: true} : {ok: true, ...decide(state.snapshot, request.args.host, state.snapshot.server_now)};
        queueMicrotask(() => onMessage.listeners.forEach(callback => callback({...response, id: request.id})));
      }})},
    extension: {isAllowedIncognitoAccess: async () => state.privateAllowed},
    storage: {local: {get: async () => state.storage, set: async value => { state.storage = {...state.storage, ...value}; }}},
    browserAction: {setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}},
    tabs: {query: async () => [...state.tabs.values()], get: async tabId => state.tabs.get(tabId),
      update: async (tabId, change) => state.tabs.set(tabId, {id: tabId, ...change}), remove: async tabId => state.tabs.delete(tabId)},
    webRequest: {onBeforeRequest: event()}, webNavigation: {onBeforeNavigate: event()}
  };
  const settle = () => new Promise(resolve => setTimeout(resolve, 25));
  try {
    await import(`../browser-extension-firefox/background.js?test=${Date.now()}`); await settle();
    assert.deepEqual(browser.webRequest.onBeforeRequest.options, ["blocking"]);
    const beforeRequest = browser.webRequest.onBeforeRequest.listeners[0];
    assert.deepEqual(beforeRequest({type: "image", url: "https://blocked.example/image.png", tabId: 1}), {cancel: true});
    assert.deepEqual(beforeRequest({type: "image", url: "https://allowed.example/image.png", tabId: 1}), {});
    assert.deepEqual(beforeRequest({type: "main_frame", url: "https://blocked.example/", tabId: 1}), {redirectUrl: `${origin}blocked.html#https://blocked.example/`});
    const allowed = beforeRequest({type: "main_frame", url: "https://allowed.example/", tabId: 1});
    assert.ok(allowed instanceof Promise, "The browser waits for the current native decision.");
    assert.deepEqual(await allowed, {});
    const first = state.messages.find(message => message.command === "browser.heartbeat");
    assert.equal(first.args.private_allowed, true);
    assert.equal(first.args.extension_id, id);
    assert.equal(first.args.browser_family, "firefox");
    assert.match(first.args.instance_id, /^[0-9a-f-]{36}$/i);
    assert.equal(state.storage.instance_id, first.args.instance_id);
    assert.equal("browser_pid" in first.args, false, "JavaScript never chooses the process identity.");
    state.tabs.set(1, {id: 1, url: "https://allowed.example/"});
    state.snapshot.profiles.push({id: 2, name: "Second", effective_active: true, website_rules: [rule("allowed.example")]});
    state.privateAllowed = false; state.timers[0](); await settle();
    assert.equal(state.tabs.get(1).url, `${origin}blocked.html#https://allowed.example/`);
    const last = state.messages.filter(message => message.command === "browser.heartbeat").at(-1);
    assert.equal(last.args.private_allowed, false);
    assert.equal(last.args.instance_id, first.args.instance_id);
    assert.deepEqual(beforeRequest({type: "script", url: "https://allowed.example/app.js", tabId: 1}), {cancel: true}, "An allow from the first profile cannot bypass the second profile.");
    const staleSender = {id, url: `${origin}blocked.html#https://blocked.example/`, tab: {id: 1, incognito: false}};
    const live = await browser.runtime.onMessage.listeners[0]({command: "resolve", record: true, attempt_id: "same-document"}, staleSender);
    assert.equal(live.host, "allowed.example", "The live tab fragment must replace a stale sender URL.");
    assert.equal(state.messages.filter(item => item.command === "website.blocked").at(-1).args.host, "allowed.example");
    const reports = state.messages.filter(item => item.command === "website.blocked").length;
    state.tabs.get(1).incognito = true;
    await browser.runtime.onMessage.listeners[0]({command: "resolve", record: true}, staleSender);
    assert.equal(state.messages.filter(item => item.command === "website.blocked").length, reports);
    state.tabs.get(1).url = "https://safe.example/";
    assert.equal((await browser.runtime.onMessage.listeners[0]({command: "resolve"}, staleSender)).ok, false);
  } finally { globalThis.setInterval = originalInterval; delete globalThis.browser; }
});
