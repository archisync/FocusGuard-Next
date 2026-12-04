import {compileRules, decide, exactHostExpression, normalizeHost, policySignature, siteChoices, siteRules} from "./policy.js";
import {isPrivateContext, instanceIdentity, permitRange, ownedSessionRuleIds} from "./context.js";

const hostName = chrome.runtime.getManifest().name.endsWith(" - Test") ? "com.focusguard.browser.test" : "com.focusguard.browser";
const blockedPage = chrome.runtime.getURL("blocked.html");
const privateContext = isPrivateContext(chrome), permitIds = permitRange(privateContext);
let port = null, requestId = 0, snapshot = null, signature = "", busy = false, generation = 0, initialized = false;
let policyReceivedAt = performance.now();
let instanceId = "";
let startupTask = null;
let refreshAgain = false;
let nextPermitId = permitIds.start;
let sharedPolicy = null;
let permitQueue = Promise.resolve();
const pending = new Map(), permits = new Map();
// Pages that may ask for rule and profile changes. Web pages and content can't.
const uiPages = new Set(["popup.html", "manage.html"].map(page => chrome.runtime.getURL(page)));
const fromUi = sender => sender.id === chrome.runtime.id && uiPages.has(String(sender.url || "").split(/[?#]/)[0]);
let quickProfileId = 0, lastAction = null;
const health = {initialized: false, phase: "starting", connected: false, rules_loaded: false,
  last_sync: 0, rules: 0, error: "Starting the browser companion.", limited_subresources: false};

async function badge(warning) {
  try {
    await chrome.action.setBadgeText({text: warning ? "!" : ""});
    if (warning) await chrome.action.setBadgeBackgroundColor({color: "#B45309"});
  } catch { /* A badge failure must not interrupt policy synchronization. */ }
}
function failConnection(current, message, disconnect = true) {
  if (port === current) {
    port = null; health.connected = false; health.error = message;
    void badge(true);
  }
  for (const [id, entry] of pending) if (entry.port === current) {
    pending.delete(id); entry.complete({ok: false, error: message});
  }
  if (disconnect) { try { current.disconnect(); } catch { } }
}

function connect() {
  if (port) return;
  try {
    const current = chrome.runtime.connectNative(hostName);
    port = current;
    current.onMessage.addListener(reply => {
      const entry = pending.get(reply?.id);
      if (entry?.port === current) { pending.delete(reply.id); entry.complete(reply); }
    });
    current.onDisconnect.addListener(() => {
      const error = chrome.runtime.lastError?.message || "The FocusGuard connection closed.";
      failConnection(current, error, false);
    });
  } catch (error) { port = null; health.connected = false; health.error = error.message; void badge(true); }
}
function native(command, args = {}) {
  connect();
  if (!port) return Promise.resolve({ok: false, error: health.error});
  const current = port;
  return new Promise(resolve => {
    const id = ++requestId;
    const timer = setTimeout(() => {
      failConnection(current, "The local FocusGuard service did not respond within 8 seconds.");
    }, 8000);
    pending.set(id, {port: current, complete: reply => { clearTimeout(timer); resolve(reply); }});
    try { current.postMessage({id, command, args}); }
    catch (error) { failConnection(current, error.message); }
  });
}
async function clearPermits(allContexts = false) {
  permits.clear();
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  const ids = allContexts ? [...ownedSessionRuleIds(rules, false), ...ownedSessionRuleIds(rules, true)] : ownedSessionRuleIds(rules, privateContext);
  if (ids.length) await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds: ids});
}
function policyNow() {
  return Number(snapshot?.server_now || 0) + Math.max(0, performance.now() - policyReceivedAt) / 1000;
}
async function sweepTabs() {
  if (!snapshot) return;
  for (const tab of await chrome.tabs.query({url: ["http://*/*", "https://*/*"]})) {
    const url = tab.pendingUrl || tab.url;
    const host = normalizeHost(url);
    if (host && decide(snapshot, host, policyNow()).blocked)
      await chrome.tabs.update(tab.id, {url: `${blockedPage}#${url}`}).catch(() => {});
  }
}
async function applyPolicy(value, fresh = false) {
  const receivedAt = performance.now();
  const now = fresh ? Number(value.server_now || 0) : policyNow();
  const next = policySignature(value, now);
  if (next === signature) {
    snapshot = value; if (fresh) policyReceivedAt = receivedAt;
    if (privateContext) health.rules = (await chrome.declarativeNetRequest.getDynamicRules()).length;
    return;
  }
  ++generation;
  await clearPermits(!privateContext);
  let rules = compileRules(value, blockedPage, now);
  health.limited_subresources = rules.length === 1;
  for (const regex of new Set(rules.map(rule => rule.condition.regexFilter))) {
    const result = await chrome.declarativeNetRequest.isRegexSupported({regex, isCaseSensitive: false, requireCapturing: true});
    if (!result.isSupported) {
      // The local matcher remains authoritative if a valid engine expression
      // exceeds Chrome's RE2 limit. Do not discard that block silently.
      rules = [{id: 1, priority: 1, action: {type: "redirect", redirect: {regexSubstitution: `${blockedPage}#\\0`}},
        condition: {regexFilter: "^https?://.*$", resourceTypes: ["main_frame"]}}];
      health.limited_subresources = true;
      break;
    }
  }
  const old = await chrome.declarativeNetRequest.getDynamicRules();
  // Chrome shares DNR stores across split contexts. A single regular-context
  // writer avoids conflicting replacements and an offline private cache
  // overwriting newer service rules. Both contexts retain navigation checks.
  if (!privateContext) await chrome.declarativeNetRequest.updateDynamicRules({removeRuleIds: old.map(rule => rule.id), addRules: rules});
  snapshot = value; signature = next; health.rules = privateContext ? old.length : rules.length;
  health.rules_loaded = true;
  if (fresh) policyReceivedAt = receivedAt;
  if (!privateContext) await chrome.storage.local.set({policy: value, last_sync: health.last_sync});
  await sweepTabs();
}
function heartbeatProblem(heartbeat) {
  if (!heartbeat.ok) return heartbeat.error || "Browser heartbeat was rejected.";
  // The service reports why this browser fails verification before it closes it.
  if (heartbeat.compliant === false) {
    const seconds = Number(heartbeat.remaining_seconds) || 0;
    return `${heartbeat.reason || "Browser protection is incomplete."} ${seconds ? `This browser closes in ${seconds} s unless it is fixed.` : "FocusGuard is closing this browser."}`;
  }
  return "";
}
async function pulse() {
  if (busy || !initialized) return;
  busy = true;
  try {
    if (sharedPolicy) {
      const value = sharedPolicy; sharedPolicy = null;
      if (!snapshot || Number(value.server_now) >= Number(snapshot.server_now)) await applyPolicy(value, true);
    }
    const privateAllowed = await chrome.extension.isAllowedIncognitoAccess();
    const heartbeat = await native("browser.heartbeat", {private_allowed: privateAllowed, instance_id: instanceId,
      extension_id: chrome.runtime.id, browser_family: "chromium"});
    health.private_allowed = privateAllowed;
    const reply = await native("browser.snapshot");
    if (reply.ok) {
      health.connected = true; health.last_sync = Date.now(); health.error = heartbeatProblem(heartbeat);
      await applyPolicy(reply, true);
      health.phase = health.error ? "attention" : "ready";
      await badge(Boolean(health.error));
    } else {
      health.connected = false; health.error = reply.error || "The local service is unavailable.";
      // Expired exceptions must stop applying even while the pipe is offline.
      if (snapshot) await applyPolicy(snapshot);
      health.phase = "offline";
      await badge(true);
    }
  } catch (error) { health.error = error.message; health.phase = "attention"; await badge(true); }
  finally {
    busy = false;
    if (refreshAgain) { refreshAgain = false; void pulse(); }
  }
}
function permitHost(tabId, host, expectedGeneration) {
  // Resource requests arrive concurrently. Serialize grants so one host cannot
  // accumulate duplicate session rules while the first grant is still pending.
  const task = permitQueue.then(() => installPermit(tabId, host, expectedGeneration));
  permitQueue = task.catch(() => {});
  return task;
}
async function installPermit(tabId, host, expectedGeneration) {
  if (tabId < 0 || expectedGeneration !== generation) return false;
  const key = `${tabId}:${host}`;
  const cached = permits.get(key);
  if (cached) {
    // A policy update in the peer context may have removed this permit.
    const current = await chrome.declarativeNetRequest.getSessionRules();
    if (expectedGeneration !== generation) return false;
    if (current.some(rule => rule.id === cached.id)) return true;
    permits.delete(key);
  }
  if (permits.size >= 450 || nextPermitId > permitIds.end) { await clearPermits(); nextPermitId = permitIds.start; }
  if (expectedGeneration !== generation) return false;
  const id = nextPermitId++;
  await chrome.declarativeNetRequest.updateSessionRules({addRules: [{id, priority: 100000,
    action: {type: "allow"}, condition: {regexFilter: exactHostExpression(host), tabIds: [tabId],
      resourceTypes: ["main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping", "csp_report", "media", "websocket", "other"]}}]});
  if (expectedGeneration !== generation) {
    await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds: [id]}); return false;
  }
  permits.set(key, {id, tabId}); return true;
}
async function preloadAllowedHosts(tabId, navigationHost, expectedGeneration) {
  // Install known supporting hosts before resuming an allowed navigation. The
  // nonblocking request listener cannot rescue an already denied first CDN
  // request. Every grant must pass all active profiles and remain exact-host.
  const hosts = new Set([navigationHost]);
  const add = value => {
    const host = normalizeHost(value);
    if (hosts.size < 128 && host && !decide(snapshot, host, policyNow()).blocked) hosts.add(host);
  };
  if (snapshot) for (const profile of snapshot.profiles || []) {
    if (!profile.effective_active) continue;
    for (const rule of profile.website_rules || []) {
      if (!rule.enabled || rule.list !== "allowlist") continue;
      if (["exact", "domain", "ip"].includes(rule.match)) add(rule.value);
      if (rule.match === "category") for (const category of snapshot.categories || [])
        if (category.name === rule.value) for (const host of category.domains || []) add(host);
    }
  }
  for (const host of hosts) if (!await permitHost(tabId, host, expectedGeneration)) return false;
  return expectedGeneration === generation;
}
async function checkedDecision(host) {
  const reply = await native("website.check", {host});
  if (reply.ok) return {...reply, cached: false};
  if (snapshot) return {...decide(snapshot, host, policyNow()), cached: true};
  return {blocked: true, cached: true, unavailable: true, profile_name: "Connection required"};
}
async function resolvePage(sender, message) {
  if (!sender.tab || !sender.url?.startsWith(`${blockedPage}#`)) throw new Error("Open a FocusGuard block page first.");
  // A redirect to another fragment can keep the same extension document. The
  // sender URL may still describe its first navigation, so read the live tab.
  const visible = await chrome.tabs.get(sender.tab.id);
  if (!visible.url?.startsWith(`${blockedPage}#`)) throw new Error("This tab is no longer showing a FocusGuard block page.");
  const original = visible.url.slice(blockedPage.length + 1);
  let url;
  try { url = new URL(original); } catch { throw new Error("The blocked address is invalid."); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("Unsupported website address.");
  const host = normalizeHost(url.hostname);
  const currentGeneration = generation;
  const decision = await checkedDecision(host);
  if (!decision.blocked) {
    if (await preloadAllowedHosts(sender.tab.id, host, currentGeneration)) {
      const current = await chrome.tabs.get(sender.tab.id);
      if (current.url === visible.url) await chrome.tabs.update(sender.tab.id, {url: original});
    }
    return {ok: true, allowed: true};
  }
  if (message.record && !decision.unavailable && !visible.incognito)
    await native("website.blocked", {host, attempt_id: String(message.attempt_id || "").slice(0, 128)});
  return {ok: true, host, decision, settings: snapshot?.settings || {}, hard_remaining: snapshot?.hard_remaining || 0,
    hard_indefinite: snapshot?.hard_indefinite || false};
}
function profileSummary(detail) {
  return (snapshot?.profiles || []).map(profile => ({id: profile.id, name: profile.name, color: profile.color || "#0284C7",
    is_active: profile.is_active === true, scheduled: profile.scheduled === true, effective_active: profile.effective_active === true,
    remaining: profile.remaining || 0, rule_count: (profile.website_rules || []).length,
    ...(detail ? {website_rules: profile.website_rules || []} : {})}));
}
function quickProfile() {
  const profiles = snapshot?.profiles || [];
  return profiles.find(profile => profile.id === quickProfileId) || profiles.find(profile => profile.effective_active) || profiles[0] || null;
}
function siteView(address) {
  let text = String(address || "");
  if (text.startsWith(`${blockedPage}#`)) text = text.slice(blockedPage.length + 1);
  let url;
  try { url = new URL(text); } catch { return {supported: false}; }
  if (url.protocol !== "http:" && url.protocol !== "https:") return {supported: false};
  const host = normalizeHost(url.hostname);
  if (!host) return {supported: false};
  return {supported: true, host, choices: siteChoices(host),
    decision: snapshot ? decide(snapshot, host, policyNow()) : {blocked: false, unknown: true}, rules: snapshot ? siteRules(snapshot, host) : []};
}
async function refreshSoon() { if (busy) refreshAgain = true; else await pulse(); }
async function companionAction(message) {
  if (!health.connected) throw new Error("Connect to FocusGuard first: the FocusGuard service must be running.");
  const id = field => Number(message[field]);
  const requests = {
    "rule.add": () => ["browser.rule.add", {profile_id: id("profile_id"), list: message.list, match: message.match, value: normalizeHost(message.value)}],
    "rule.remove": () => ["browser.rule.remove", {rule_id: id("rule_id")}],
    "profile.activate": () => ["browser.profile.activate", {profile_id: id("profile_id")}],
    "profile.create": () => ["browser.profile.create", {name: String(message.name || "").trim()}]
  };
  const [command, args] = requests[message.command]();
  const reply = await native(command, args);
  const what = message.command === "rule.add" ? `${message.list === "allowlist" ? "Allowed" : "Blocked"} ${args.value}` :
    message.command === "rule.remove" ? "Rule removed" : message.command === "profile.activate" ? "Profile started" : `Profile "${args.name}" created`;
  lastAction = {at: Date.now(), ok: reply?.ok === true, text: reply?.ok ? what : reply?.error || "FocusGuard rejected the change."};
  if (reply?.ok) await refreshSoon();
  return reply;
}
async function flash(ok, title) {
  try {
    await chrome.action.setBadgeText({text: ok ? "\u2713" : "!"});
    await chrome.action.setBadgeBackgroundColor({color: ok ? "#15803D" : "#B45309"});
    await chrome.action.setTitle({title: `FocusGuard - ${title}`});
    setTimeout(() => { void badge(Boolean(health.error)); chrome.action.setTitle({title: chrome.runtime.getManifest().action.default_title}).catch(() => {}); }, 4000);
  } catch { /* Badge feedback is optional. */ }
}
async function quickRule(kind, address) {
  try {
    const site = siteView(address), profile = quickProfile();
    if (!site.supported) throw new Error("FocusGuard can add rules only for http and https websites.");
    if (!profile) throw new Error("No FocusGuard profile is available yet.");
    const choice = kind === "host" ? {match: "exact", value: site.host} : site.choices[0];
    const reply = await companionAction({command: "rule.add", profile_id: profile.id, list: kind === "allow" ? "allowlist" : "blocklist", ...choice});
    await flash(reply?.ok === true, lastAction.text);
  } catch (error) { lastAction = {at: Date.now(), ok: false, text: error.message}; await flash(false, error.message); }
}
function createMenus() {
  const menus = chrome.contextMenus;
  if (!menus) return;
  const pages = ["http://*/*", "https://*/*"];
  Promise.resolve(menus.removeAll()).then(() => {
    menus.create({id: "fg-root", title: "FocusGuard", contexts: ["page", "link"]});
    menus.create({id: "fg-block-site", parentId: "fg-root", title: "Block this website", contexts: ["page"], documentUrlPatterns: pages});
    menus.create({id: "fg-block-host", parentId: "fg-root", title: "Block only this exact host", contexts: ["page"], documentUrlPatterns: pages});
    menus.create({id: "fg-allow-site", parentId: "fg-root", title: "Allow this website (allowlist)", contexts: ["page"], documentUrlPatterns: pages});
    menus.create({id: "fg-block-link", parentId: "fg-root", title: "Block the linked website", contexts: ["link"], targetUrlPatterns: pages});
    menus.create({id: "fg-manage", parentId: "fg-root", title: "Open FocusGuard manager", contexts: ["page", "link"]});
  }).catch(() => {});
}
chrome.contextMenus?.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "fg-manage") { void chrome.runtime.openOptionsPage(); return; }
  const kinds = {"fg-block-site": "site", "fg-block-host": "host", "fg-allow-site": "allow", "fg-block-link": "site"};
  if (kinds[info.menuItemId]) void quickRule(kinds[info.menuItemId], info.menuItemId === "fg-block-link" ? info.linkUrl : tab?.url || info.pageUrl);
});
chrome.commands?.onCommand.addListener(command => {
  if (command !== "block-current-site") return;
  chrome.tabs.query({active: true, currentWindow: true}).then(([tab]) => quickRule("site", tab?.url)).catch(() => {});
});
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  const task = async () => {
    if (message.command === "status") {
      // Status must answer even if storage or rule restoration is still pending.
      // Opening the popup also retries a failed startup after worker suspension.
      if (!initialized) void start();
      return {ok: true, ...health, host: hostName, version: chrome.runtime.getManifest().version,
        custom_message: snapshot?.settings?.["web.block_page_custom_message"] || "",
        presentation_editable: health.connected && snapshot?.presentation_editable === true,
        rules_editable: health.connected && snapshot?.rules_editable === true,
        can_add_blocks: health.connected && snapshot?.can_add_blocks !== false && Boolean(snapshot),
        hard_mode: snapshot?.hard_mode === true, locked: snapshot?.locked === true,
        hard_remaining: snapshot?.hard_remaining || 0, hard_indefinite: snapshot?.hard_indefinite === true,
        profiles: profileSummary(message.detail === true), quick_profile_id: quickProfile()?.id || 0, last_action: lastAction,
        site: message.url ? siteView(message.url) : null};
    }
    if (["rule.add", "rule.remove", "profile.activate", "profile.create"].includes(message.command)) {
      if (!fromUi(sender)) throw new Error("Open the FocusGuard popup or manager to change rules.");
      return companionAction(message);
    }
    if (message.command === "quick.set") {
      if (!fromUi(sender)) throw new Error("Open the FocusGuard popup or manager to change this preference.");
      quickProfileId = Number(message.profile_id) || 0;
      await chrome.storage.local.set({quick_profile_id: quickProfileId});
      return {ok: true};
    }
    if (message.command === "presentation.save") {
      if (!fromUi(sender)) throw new Error("Open the companion popup or manager to edit the block-page message.");
      if (typeof message.message !== "string" || message.message.length > 1000) throw new Error("The message must contain at most 1000 characters.");
      if (!health.connected) throw new Error("Connect to FocusGuard before changing the message.");
      if (snapshot?.presentation_editable !== true) throw new Error("Message editing is locked while Hard Mode, Locked Mode or a schedule is active.");
      // Cached metadata controls the form only. The service independently checks
      // editability and accepts only this single presentation setting.
      const reply = await native("web.presentation.save", {message: message.message});
      if (reply.ok) { if (busy) refreshAgain = true; else void pulse(); }
      return reply;
    }
    if (message.command === "resolve") return resolvePage(sender, message);
    if (message.command === "close" && sender.tab && sender.url?.startsWith(blockedPage)) {
      await chrome.tabs.remove(sender.tab.id); return {ok: true};
    }
    return {ok: false, error: "Unknown companion command."};
  };
  task().then(sendResponse).catch(error => sendResponse({ok: false, error: error.message}));
  return true;
});
// Check every main-frame navigation as well as DNR. This catches service-worker
// cached pages that never issue a network request and compiled-regex fallbacks.
chrome.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId !== 0 || !snapshot) return;
  const host = normalizeHost(details.url);
  if (host && decide(snapshot, host, policyNow()).blocked)
    chrome.tabs.update(details.tabId, {url: `${blockedPage}#${details.url}`}).catch(() => {});
}, {url: [{schemes: ["http", "https"]}]});
// Chrome's managed URL policy can win the navigation race before DNR redirects.
// Replace that error page only when our own active policy blocks the same URL.
chrome.webNavigation.onErrorOccurred.addListener(details => {
  if (details.frameId !== 0 || details.error !== "net::ERR_BLOCKED_BY_ADMINISTRATOR" || !snapshot || !/^https?:\/\//i.test(details.url)) return;
  const host = normalizeHost(details.url);
  if (!host || !decide(snapshot, host, policyNow()).blocked) return;
  chrome.tabs.get(details.tabId).then(tab => {
    const current = tab.pendingUrl || tab.url;
    if (current === details.url)
      return chrome.tabs.update(details.tabId, {url: `${blockedPage}#${details.url}`});
  }).catch(() => {});
}, {url: [{schemes: ["http", "https"]}]});
// Exact-host permits for policy-allowed embedded resources never apply to
// another tab or override a block from another active profile.
chrome.webRequest.onBeforeRequest.addListener(details => {
  if (details.type === "main_frame" || details.tabId < 0 || !snapshot) return;
  const host = normalizeHost(details.url);
  if (host && !decide(snapshot, host, policyNow()).blocked) permitHost(details.tabId, host, generation).catch(() => {});
}, {urls: ["http://*/*", "https://*/*"]});
chrome.tabs.onRemoved.addListener(tabId => {
  const ids = [];
  for (const [key, value] of permits) if (value.tabId === tabId) { ids.push(value.id); permits.delete(key); }
  if (ids.length) chrome.declarativeNetRequest.updateSessionRules({removeRuleIds: ids}).catch(() => {});
});
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === "focusguard-reconnect") void start(); });
chrome.runtime.onStartup.addListener(() => { void start(); });
chrome.runtime.onInstalled.addListener(() => { createMenus(); void start(); });
chrome.storage.onChanged.addListener((changes, area) => {
  if (!privateContext || area !== "local") return;
  if (changes.policy?.newValue?.ok) {
    sharedPolicy = changes.policy.newValue;
    ++generation; permits.clear();
    if (busy) refreshAgain = true; else void start();
  } else if (!initialized && changes.instance_id) void start();
});

async function initialize() {
  // Register a wakeup before other asynchronous work so a recoverable startup
  // failure can be retried after Chrome suspends this service worker.
  await chrome.alarms.create("focusguard-reconnect", {periodInMinutes: 1});
  await chrome.storage.local.setAccessLevel({accessLevel: "TRUSTED_CONTEXTS"});
  const saved = await chrome.storage.local.get(["policy", "last_sync", "instance_id", "quick_profile_id"]);
  quickProfileId = Number(saved.quick_profile_id) || 0;
  instanceId = instanceIdentity(saved, privateContext, () => crypto.randomUUID());
  if (!privateContext && saved.instance_id !== instanceId) await chrome.storage.local.set({instance_id: instanceId});
  await clearPermits();
  if (saved.policy) {
    // A previous process has no trustworthy monotonic elapsed time. Reconnect
    // before honoring temporary exceptions after a browser restart.
    snapshot = {...saved.policy, overrides: []}; health.last_sync = saved.last_sync || 0;
    await applyPolicy(snapshot, true);
  }
}
function start() {
  if (initialized) return pulse();
  if (startupTask) return startupTask;
  health.phase = "starting";
  startupTask = initialize().then(async () => {
    initialized = true; health.initialized = true;
    health.error = "Waiting for the FocusGuard service.";
    await pulse();
  }).catch(async error => {
    health.initialized = false; health.connected = false; health.phase = "retrying";
    health.error = `Companion startup failed: ${error.message}. Retrying automatically.`;
    await badge(true);
  }).finally(() => { startupTask = null; });
  return startupTask;
}

// MV3 workers must evaluate synchronously. Keep all listeners above this point
// and put asynchronous startup inside start(), never at module top level.
setInterval(() => { void start(); }, 2000);
void start();
