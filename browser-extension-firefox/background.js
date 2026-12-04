import {decide, normalizeHost, policySignature, siteChoices, siteRules} from "./policy.js";

const hostName = browser.runtime.getManifest().name.endsWith(" - Test") ? "com.focusguard.browser.test" : "com.focusguard.browser";
const blockedPage = browser.runtime.getURL("blocked.html");
const pending = new Map();
let port = null, requestId = 0, snapshot = null, receivedAt = performance.now(), signature = "";
let instanceId = "", busy = false, initialized = false;
let refreshAgain = false;
// Pages that may ask for rule and profile changes. Web pages and content can't.
const uiPages = new Set(["popup.html", "manage.html"].map(page => browser.runtime.getURL(page)));
const fromUi = sender => sender.id === browser.runtime.id && uiPages.has(String(sender.url || "").split(/[?#]/)[0]);
let quickProfileId = 0, lastAction = null;
const health = {connected: false, private_allowed: false, last_sync: 0, rules: 0, error: "Waiting for the local FocusGuard service.", limited_subresources: false};
const policyNow = () => Number(snapshot?.server_now || 0) + Math.max(0, performance.now() - receivedAt) / 1000;

function connect() {
  if (port) return;
  try {
    const current = browser.runtime.connectNative(hostName); port = current;
    current.onMessage.addListener(reply => {
      const callback = pending.get(reply.id);
      if (callback) { pending.delete(reply.id); callback(reply); }
    });
    current.onDisconnect.addListener(() => {
      health.error = current.error?.message || "The local FocusGuard connection closed.";
      health.connected = false;
      if (port === current) port = null;
      for (const callback of pending.values()) callback({ok: false, error: health.error});
      pending.clear();
      browser.browserAction.setBadgeText({text: "!"});
      browser.browserAction.setBadgeBackgroundColor({color: "#B45309"});
    });
  } catch (error) { health.error = error.message; port = null; }
}
function native(command, args = {}) {
  connect();
  if (!port) return Promise.resolve({ok: false, error: health.error});
  return new Promise(resolve => {
    const id = ++requestId;
    const timer = setTimeout(() => {
      pending.delete(id); resolve({ok: false, error: "The local FocusGuard service did not respond."});
      if (port) { port.disconnect(); port = null; }
    }, 8000);
    pending.set(id, reply => { clearTimeout(timer); resolve(reply); });
    try { port.postMessage({id, command, args}); }
    catch (error) { pending.delete(id); clearTimeout(timer); resolve({ok: false, error: error.message}); }
  });
}
async function sweepTabs() {
  if (!snapshot) return;
  for (const tab of await browser.tabs.query({url: ["http://*/*", "https://*/*"]})) {
    const url = tab.pendingUrl || tab.url;
    if (decide(snapshot, url, policyNow()).blocked)
      await browser.tabs.update(tab.id, {url: `${blockedPage}#${url}`}).catch(() => {});
  }
}
async function acceptPolicy(value, fresh) {
  const now = fresh ? Number(value.server_now || 0) : policyNow();
  const next = policySignature(value, now), changed = next !== signature;
  snapshot = value; signature = next;
  if (fresh) receivedAt = performance.now();
  health.rules = (value.profiles || []).filter(profile => profile.effective_active).reduce((count, profile) => count + (profile.website_rules || []).filter(rule => rule.enabled).length, 0);
  if (changed) {
    await browser.storage.local.set({policy: value, last_sync: health.last_sync});
    await sweepTabs();
  }
}
function heartbeatProblem(heartbeat) {
  if (!heartbeat.ok) return heartbeat.error || "The browser heartbeat was rejected.";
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
    health.private_allowed = await browser.extension.isAllowedIncognitoAccess();
    const heartbeat = await native("browser.heartbeat", {private_allowed: health.private_allowed, instance_id: instanceId,
      extension_id: browser.runtime.id, browser_family: "firefox"});
    const reply = await native("browser.snapshot");
    if (reply.ok) {
      health.connected = true; health.last_sync = Date.now(); health.error = heartbeatProblem(heartbeat);
      await acceptPolicy(reply, true); await browser.browserAction.setBadgeText({text: ""});
    } else {
      health.connected = false; health.error = reply.error || "The local service is unavailable.";
      if (snapshot) await acceptPolicy(snapshot, false);
      await browser.browserAction.setBadgeText({text: "!"});
    }
  } catch (error) { health.error = error.message; }
  finally {
    busy = false;
    if (refreshAgain) { refreshAgain = false; void pulse(); }
  }
}
async function checkedDecision(host) {
  const reply = await native("website.check", {host});
  if (reply.ok) return {...reply, cached: false};
  if (snapshot) return {...decide(snapshot, host, policyNow()), cached: true};
  return {blocked: true, cached: true, unavailable: true, profile_name: "Connection required"};
}
function blockedResponse(details) {
  return details.type === "main_frame" ? {redirectUrl: `${blockedPage}#${details.url}`} : {cancel: true};
}
function beforeRequest(details) {
  const host = normalizeHost(details.url);
  if (!host) return {};
  if (snapshot && decide(snapshot, host, policyNow()).blocked) return blockedResponse(details);
  if (details.type !== "main_frame" && snapshot) return {};
  // Firefox's blocking webRequest listener can return a Promise. Main-frame
  // requests wait for the exact current decision before any request is sent.
  return checkedDecision(host).then(result => result.blocked ? blockedResponse(details) : {});
}
browser.webRequest.onBeforeRequest.addListener(beforeRequest, {urls: ["http://*/*", "https://*/*"]}, ["blocking"]);
browser.webNavigation.onBeforeNavigate.addListener(details => {
  if (details.frameId !== 0 || !snapshot || !decide(snapshot, details.url, policyNow()).blocked) return;
  browser.tabs.update(details.tabId, {url: `${blockedPage}#${details.url}`}).catch(() => {});
}, {url: [{schemes: ["http", "https"]}]});
async function resolvePage(sender, message) {
  if (!sender.tab || !sender.url?.startsWith(`${blockedPage}#`)) throw new Error("Open a FocusGuard block page first.");
  const visible = await browser.tabs.get(sender.tab.id);
  if (!visible.url?.startsWith(`${blockedPage}#`)) throw new Error("This tab is no longer showing a FocusGuard block page.");
  const original = visible.url.slice(blockedPage.length + 1);
  const url = new URL(original);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("Unsupported website address.");
  const host = normalizeHost(url.hostname), decision = await checkedDecision(host);
  if (!decision.blocked) {
    const tab = await browser.tabs.get(sender.tab.id);
    if (tab.url === visible.url) await browser.tabs.update(sender.tab.id, {url: original});
    return {ok: true, allowed: true};
  }
  if (message.record && !decision.unavailable && !visible.incognito) await native("website.blocked", {host, attempt_id: String(message.attempt_id || "").slice(0, 128)});
  return {ok: true, host, decision, settings: snapshot?.settings || {}, hard_remaining: snapshot?.hard_remaining || 0, hard_indefinite: snapshot?.hard_indefinite || false};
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
    await browser.browserAction.setBadgeText({text: ok ? "\u2713" : "!"});
    await browser.browserAction.setBadgeBackgroundColor({color: ok ? "#15803D" : "#B45309"});
    await browser.browserAction.setTitle({title: `FocusGuard - ${title}`});
    setTimeout(() => {
      browser.browserAction.setBadgeText({text: health.connected && !health.error ? "" : "!"}).catch(() => {});
      browser.browserAction.setTitle({title: browser.runtime.getManifest().browser_action.default_title}).catch(() => {});
    }, 4000);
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
  const menus = browser.contextMenus;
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
browser.contextMenus?.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "fg-manage") { void browser.runtime.openOptionsPage(); return; }
  const kinds = {"fg-block-site": "site", "fg-block-host": "host", "fg-allow-site": "allow", "fg-block-link": "site"};
  if (kinds[info.menuItemId]) void quickRule(kinds[info.menuItemId], info.menuItemId === "fg-block-link" ? info.linkUrl : tab?.url || info.pageUrl);
});
browser.commands?.onCommand.addListener(command => {
  if (command !== "block-current-site") return;
  browser.tabs.query({active: true, currentWindow: true}).then(([tab]) => quickRule("site", tab?.url)).catch(() => {});
});
browser.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== browser.runtime.id) return Promise.resolve({ok: false, error: "Unknown sender."});
  const task = async () => {
    if (message.command === "status") return {ok: true, ...health, host: hostName, initialized, rules_loaded: Boolean(snapshot),
      version: browser.runtime.getManifest().version,
      custom_message: snapshot?.settings?.["web.block_page_custom_message"] || "",
      presentation_editable: health.connected && snapshot?.presentation_editable === true,
      rules_editable: health.connected && snapshot?.rules_editable === true,
      can_add_blocks: health.connected && snapshot?.can_add_blocks !== false && Boolean(snapshot),
      hard_mode: snapshot?.hard_mode === true, locked: snapshot?.locked === true,
      hard_remaining: snapshot?.hard_remaining || 0, hard_indefinite: snapshot?.hard_indefinite === true,
      profiles: profileSummary(message.detail === true), quick_profile_id: quickProfile()?.id || 0, last_action: lastAction,
      site: message.url ? siteView(message.url) : null};
    if (["rule.add", "rule.remove", "profile.activate", "profile.create"].includes(message.command)) {
      if (!fromUi(sender)) throw new Error("Open the FocusGuard popup or manager to change rules.");
      return companionAction(message);
    }
    if (message.command === "quick.set") {
      if (!fromUi(sender)) throw new Error("Open the FocusGuard popup or manager to change this preference.");
      quickProfileId = Number(message.profile_id) || 0;
      await browser.storage.local.set({quick_profile_id: quickProfileId});
      return {ok: true};
    }
    if (message.command === "presentation.save") {
      if (!fromUi(sender)) throw new Error("Open the companion popup or manager to edit the block-page message.");
      if (typeof message.message !== "string" || message.message.length > 1000) throw new Error("The message must contain at most 1000 characters.");
      if (!health.connected) throw new Error("Connect to FocusGuard before changing the message.");
      if (snapshot?.presentation_editable !== true) throw new Error("Message editing is locked while Hard Mode, Locked Mode or a schedule is active.");
      const reply = await native("web.presentation.save", {message: message.message});
      if (reply.ok) { if (busy) refreshAgain = true; else void pulse(); }
      return reply;
    }
    if (message.command === "resolve") return resolvePage(sender, message);
    if (message.command === "close" && sender.tab && sender.url?.startsWith(blockedPage)) { await browser.tabs.remove(sender.tab.id); return {ok: true}; }
    return {ok: false, error: "Unknown companion command."};
  };
  return task().catch(error => ({ok: false, error: error.message}));
});
const saved = await browser.storage.local.get(["policy", "last_sync", "instance_id", "quick_profile_id"]);
quickProfileId = Number(saved.quick_profile_id) || 0;
instanceId = typeof saved.instance_id === "string" && /^[0-9a-f-]{36}$/i.test(saved.instance_id) ? saved.instance_id : crypto.randomUUID();
await browser.storage.local.set({instance_id: instanceId});
if (saved.policy) { health.last_sync = saved.last_sync || 0; await acceptPolicy({...saved.policy, overrides: []}, true); }
initialized = true;
createMenus();
setInterval(pulse, 2000);
pulse();
