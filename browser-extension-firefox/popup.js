// Toolbar popup shared by the Chromium and Firefox companions (no frameworks).
const api = typeof browser !== "undefined" ? browser : chrome;
const firefox = typeof browser !== "undefined";
const $ = id => document.getElementById(id);
let refreshing = false;
let saving = false, dirty = false, lastStatus = null, working = false;
let tabUrl = null, chosenProfile = 0, chosenScope = "", profileKey = "", scopeKey = "";
const editor = $("custom-message"), saveButton = $("save-message");

function bounded(operation, message, timeout = 3000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeout);
    Promise.resolve().then(operation).then(
      value => { clearTimeout(timer); resolve(value); },
      error => { clearTimeout(timer); reject(error); }
    );
  });
}
function setText(id, value) { const node = $(id); if (node) node.textContent = value; }
function setHidden(id, hidden) { const node = $(id); if (node) node.hidden = hidden; }
function setDisabled(id, disabled) { const node = $(id); if (node) node.disabled = disabled; }
function make(tag, className = "", text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function duration(seconds) {
  const total = Math.max(0, Math.ceil(seconds)), days = Math.floor(total / 86400), hours = Math.floor(total % 86400 / 3600), minutes = Math.floor(total % 3600 / 60);
  return days ? `${days}d ${hours}h` : hours ? `${hours}h ${minutes}m` : `${minutes}m`;
}
function scopeLabel(choice) {
  return choice.match === "exact" ? `Only ${choice.value}` : `${choice.value} and its subdomains`;
}
function feedback(text, kind = "") {
  const node = $("action-status");
  if (!node) return;
  node.textContent = text; node.className = `status ${kind}`;
}

function syncEditor(status) {
  lastStatus = status;
  const editable = status?.connected && status.presentation_editable === true;
  editor.disabled = saving || !editable;
  saveButton.disabled = saving || !editable;
  const saved = status?.custom_message || "";
  if (!dirty) editor.value = saved;
  else if (status && saved === editor.value) dirty = false;
  document.getElementById("custom-help").textContent = !status?.connected ? "Connect to FocusGuard to edit this message." : !editable ?
    "Message editing is locked while Hard Mode, Locked Mode or a schedule is active." :
    "Shown on the website block page. Leave blank to use the default message.";
}
editor.addEventListener("input", () => {
  dirty = true;
  document.getElementById("save-status").textContent = "Unsaved changes.";
});
document.getElementById("message-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (saving || !lastStatus?.connected || lastStatus.presentation_editable !== true) return;
  const message = editor.value;
  if (message.length > 1000) { document.getElementById("save-status").textContent = "Use at most 1000 characters."; return; }
  saving = true; syncEditor(lastStatus);
  document.getElementById("save-status").textContent = "Saving...";
  try {
    const reply = await bounded(() => api.runtime.sendMessage({command: "presentation.save", message}),
      "The save result could not be confirmed within 10 seconds. Reconnect and check the message before trying again.", 10000);
    if (!reply?.ok) throw new Error(reply?.error || "The message could not be saved.");
    // Keep the edit intact until a fresh service snapshot confirms the value.
    dirty = true;
    document.getElementById("save-status").textContent = "Message saved.";
  } catch (error) { document.getElementById("save-status").textContent = error.message; }
  finally { saving = false; syncEditor(lastStatus); void refresh(); }
});

// Rule and profile changes. The Windows service decides whether each one is
// allowed right now; the buttons only mirror its current restrictions.
async function act(request, success) {
  if (working) return;
  working = true; renderControls(lastStatus); feedback("Saving...");
  try {
    const reply = await bounded(() => api.runtime.sendMessage(request), "FocusGuard did not confirm the change within 10 seconds.", 10000);
    if (!reply?.ok) throw new Error(reply?.error || "FocusGuard rejected the change.");
    feedback(success, "ok");
  } catch (error) { feedback(error.message, "error"); }
  finally { working = false; void refresh(); }
}
function selectedProfile(status) {
  const profiles = status?.profiles || [];
  return profiles.find(profile => profile.id === chosenProfile) || profiles.find(profile => profile.id === status?.quick_profile_id) || profiles[0] || null;
}
function selectedChoice(status) {
  const choices = status?.site?.choices || [];
  return choices.find(choice => `${choice.match}:${choice.value}` === chosenScope) || choices[0] || null;
}
function addRule(list, choice) {
  const profile = selectedProfile(lastStatus);
  if (!profile || !choice) return;
  void act({command: "rule.add", profile_id: profile.id, list, match: choice.match, value: choice.value},
    `${list === "allowlist" ? "Allowed" : "Blocked"} ${choice.match === "exact" ? choice.value : `${choice.value} and its subdomains`} in ${profile.name}.`);
}
$("block-site")?.addEventListener("click", () => addRule("blocklist", selectedChoice(lastStatus)));
$("allow-site")?.addEventListener("click", () => addRule("allowlist", selectedChoice(lastStatus)));
$("profile-select")?.addEventListener("change", event => {
  chosenProfile = Number(event.target.value) || 0;
  // The chosen profile also becomes the target of the right-click menu and shortcut.
  Promise.resolve(api.runtime.sendMessage({command: "quick.set", profile_id: chosenProfile})).catch(() => {});
});
$("scope-select")?.addEventListener("change", event => { chosenScope = event.target.value; });
function quickHost() {
  const value = ($("quick-host")?.value || "").trim().replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0].toLowerCase();
  if (!value || !/^[a-z0-9.-]+$/.test(value) || !value.includes(".")) { feedback("Enter a website such as example.com.", "error"); return null; }
  return value;
}
$("quick-form")?.addEventListener("submit", event => {
  event.preventDefault();
  const host = quickHost(); if (host) { addRule("blocklist", {match: "domain", value: host.replace(/^www\./, "")}); $("quick-host").value = ""; }
});
$("quick-allow")?.addEventListener("click", () => {
  const host = quickHost(); if (host) { addRule("allowlist", {match: "domain", value: host.replace(/^www\./, "")}); $("quick-host").value = ""; }
});
$("new-profile")?.addEventListener("click", () => { setHidden("new-profile-form", !$("new-profile-form").hidden); $("new-profile-name")?.focus?.(); });
$("new-profile-form")?.addEventListener("submit", event => {
  event.preventDefault();
  const name = ($("new-profile-name")?.value || "").trim();
  if (!name) { feedback("Enter a profile name.", "error"); return; }
  $("new-profile-name").value = ""; setHidden("new-profile-form", true);
  void act({command: "profile.create", name}, `Profile "${name}" created.`);
});
$("open-manager")?.addEventListener("click", () => { Promise.resolve(api.runtime.openOptionsPage?.()).catch(() => {}); window.close?.(); });

function renderControls(status) {
  const connected = status?.connected === true;
  const canBlock = connected && status.can_add_blocks === true && !working;
  const canEdit = connected && status.rules_editable === true && !working;
  const hasProfile = Boolean(selectedProfile(status));
  setDisabled("block-site", !canBlock || !hasProfile);
  setDisabled("quick-block", !canBlock || !hasProfile);
  setDisabled("allow-site", !canEdit || !hasProfile);
  setDisabled("quick-allow", !canEdit || !hasProfile);
  setDisabled("profile-select", !connected);
  setDisabled("new-profile", !connected || status.locked === true);
  setDisabled("create-profile", !connected || status.locked === true || working);
}
function renderSite(status) {
  const site = status?.site;
  setHidden("site-card", !site?.supported);
  setHidden("site-unsupported", !(site && !site.supported));
  if (!site?.supported) return;
  setText("site-host", site.host);
  const decision = site.decision || {}, rules = site.rules || [];
  const allowed = rules.some(rule => rule.enabled && rule.list === "allowlist");
  const state = $("site-state");
  if (state) {
    state.textContent = decision.unknown ? "Unknown" : decision.blocked ? "Blocked" : allowed ? "Allowed" : "Not restricted";
    state.className = `tag ${decision.blocked ? "blocked" : allowed ? "allowed" : "open"}`;
  }
  setText("site-detail", decision.blocked ? `Blocked now by ${decision.profile_name || "an active profile"}.` :
    rules.length ? `${rules.length} saved rule${rules.length === 1 ? "" : "s"} match this site. None block it right now.` : "No FocusGuard rule mentions this website yet.");
  const select = $("profile-select"), profiles = status.profiles || [], profile = selectedProfile(status);
  const nextProfileKey = JSON.stringify([profiles.map(item => [item.id, item.name]), profile?.id]);
  if (select && nextProfileKey !== profileKey) {
    profileKey = nextProfileKey;
    select.replaceChildren(...profiles.map(item => {
      const option = make("option", "", `${item.name}${item.effective_active ? " (active)" : ""}`);
      option.value = String(item.id); option.selected = item.id === profile?.id; return option;
    }));
  }
  const scope = $("scope-select"), choices = site.choices || [], choice = selectedChoice(status);
  const nextScopeKey = JSON.stringify([choices, choice]);
  if (scope && nextScopeKey !== scopeKey) {
    scopeKey = nextScopeKey;
    scope.replaceChildren(...choices.map(item => {
      const option = make("option", "", scopeLabel(item));
      option.value = `${item.match}:${item.value}`; option.selected = item === choice; return option;
    }));
  }
  const list = $("site-rules");
  if (!list) return;
  list.replaceChildren(...rules.map(rule => {
    const item = make("li"), grow = make("div", "grow");
    grow.append(make("div", "value", `${rule.list === "allowlist" ? "Allowed" : "Blocked"} in ${rule.profile_name}`),
      make("div", "muted small", `${rule.match === "domain" ? `${rule.value} and subdomains` : `${rule.match}: ${rule.value}`}${rule.enabled ? "" : " (disabled)"}`));
    const remove = make("button", "ghost", "Remove");
    remove.type = "button"; remove.disabled = !(status.connected && status.rules_editable === true) || working;
    remove.title = remove.disabled ? "Removing rules is locked while Hard Mode, Locked Mode or a schedule is active." : "Remove this rule";
    remove.addEventListener("click", () => act({command: "rule.remove", rule_id: rule.rule_id}, `Removed the rule for ${rule.value}.`));
    item.append(make("span", `dot`), grow, remove);
    return item;
  }));
}
function renderProfiles(status) {
  const list = $("profile-list");
  if (!list) return;
  const profiles = status?.profiles || [];
  if (!profiles.length) { list.replaceChildren(make("li", "empty", status?.connected ? "No profiles yet. Create one here or in the Windows app." : "Connect to FocusGuard to see your profiles.")); return; }
  list.replaceChildren(...profiles.map(profile => {
    const item = make("li"), dot = make("span", "dot"), grow = make("div", "grow");
    dot.style && (dot.style.background = profile.color || "");
    const state = profile.effective_active ? (profile.scheduled ? "Active (schedule)" : "Active") : profile.is_active ? "On" : "Off";
    grow.append(make("div", "value", profile.name), make("div", "muted small", `${state} - ${profile.rule_count || 0} website rule${profile.rule_count === 1 ? "" : "s"}${profile.id === status.quick_profile_id ? " - quick actions" : ""}`));
    item.append(dot, grow);
    if (!profile.effective_active) {
      const start = make("button", "ghost", "Start");
      start.type = "button"; start.disabled = !status.connected || status.locked === true || working;
      start.title = "Activate this profile now. Profiles can be paused only from the Windows app.";
      start.addEventListener("click", () => act({command: "profile.activate", profile_id: profile.id}, `${profile.name} is now active.`));
      item.append(start);
    }
    return item;
  }));
}
function renderMode(status) {
  const banner = $("mode-banner");
  if (!banner) return;
  let text = "";
  if (status?.connected && status.hard_mode) text = `Hard Mode is on${status.hard_indefinite ? "" : status.hard_remaining ? ` for ${duration(status.hard_remaining)}` : ""}. You can still add blocks; allowing and removing wait until it ends.`;
  else if (status?.connected && status.locked) text = "Settings are locked. Unlock them in the Windows app to add or change rules.";
  else if (status?.connected && status.rules_editable === false && (status.profiles || []).some(profile => profile.scheduled)) text = "A schedule is running. You can add blocks now; allow rules and removals wait until it ends.";
  banner.textContent = text; banner.hidden = !text;
}

async function currentTab() {
  if (tabUrl !== null || !api.tabs?.query) return tabUrl || "";
  try { const [tab] = await api.tabs.query({active: true, currentWindow: true}); tabUrl = tab?.url || tab?.pendingUrl || ""; }
  catch { tabUrl = ""; }
  return tabUrl;
}
async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const url = await currentTab();
    const [response, privateAccess] = await Promise.allSettled([
      bounded(() => api.runtime.sendMessage(url ? {command: "status", url} : {command: "status"}), `The companion ${firefox ? "background" : "worker"} did not respond within 3 seconds.`),
      bounded(() => api.extension.isAllowedIncognitoAccess(), "The browser did not report private-window permission.")
    ]);
    const pill = $("state-pill");
    if (response.status === "fulfilled" && response.value?.ok) {
      const status = response.value;
      const title = status.initialized === false ? (status.phase === "retrying" || status.error?.startsWith("Companion startup failed:") ? "Companion startup needs attention" : "Companion is starting") : status.connected ?
        (status.error ? "Connected - protection needs attention" : "Connected to FocusGuard") :
        ((status.rules_loaded ?? Boolean(status.last_sync)) ? "Offline - saved policy retained" : "Offline - no policy loaded");
      document.getElementById("connection").textContent = title;
      if (pill) { pill.textContent = status.connected ? (status.error ? "Attention" : "Protected") : "Offline"; pill.className = `pill ${status.connected ? (status.error ? "warn" : "ok") : "bad"}`; }
      const variant = status.host?.endsWith(".test") ? "Test" : "Production";
      document.getElementById("variant").textContent = `${variant} companion - ${status.host || "native host unknown"}`;
      document.getElementById("rules").textContent = `${status.rules || 0} browser rules. Last sync: ${status.last_sync ? new Date(status.last_sync).toLocaleTimeString() : "waiting"}.`;
      setText("version", status.version ? `Companion version ${status.version}.` : "");
      const hostMissing = /specified native messaging host not found|no such native application|native messaging host.*not found/i.test(status.error || "");
      document.getElementById("detail").textContent = hostMissing ?
        `The ${variant} native host was not found. Install the matching ${variant} MSI or ${firefox ? "install the matching signed companion from your FocusGuard release" : "load the browser-extension folder from your installed FocusGuard app"}. Test and Production companions use separate native hosts.` : status.error || (status.limited_subresources ?
        "Large or complex policy: every navigation is checked locally. Embedded resource coverage is limited." :
        "Website navigation is checked before VPN or proxy traffic.");
      const recent = status.last_action && Date.now() - status.last_action.at < 15000 && !working;
      if (recent && !$("action-status")?.textContent) feedback(status.last_action.text, status.last_action.ok ? "ok" : "error");
      syncEditor(status); renderMode(status); renderSite(status); renderProfiles(status); renderControls(status);
    } else {
      const error = response.status === "rejected" ? response.reason?.message : response.value?.error;
      document.getElementById("connection").textContent = `Companion ${firefox ? "background" : "worker"} unavailable`;
      if (pill) { pill.textContent = "Unavailable"; pill.className = "pill bad"; }
      const variant = api.runtime.getManifest().name.endsWith(" - Test") ? "Test" : "Production";
      document.getElementById("variant").textContent = `${variant} companion - ${variant === "Test" ? "com.focusguard.browser.test" : "com.focusguard.browser"}`;
      document.getElementById("rules").textContent = "Protection status could not be verified.";
      document.getElementById("detail").textContent = `${error || "No status response was received."} ${firefox ? "Open this extension's Details page in about:addons" : "Open this extension's Details or Errors page"} and reload the updated companion.`;
      syncEditor(null); renderMode(null); renderSite(null); renderProfiles(null); renderControls(null);
    }
    const privateOk = privateAccess.status === "fulfilled" && privateAccess.value === true;
    document.getElementById("private").textContent = privateAccess.status !== "fulfilled" || typeof privateAccess.value !== "boolean" ?
      `Private-window access could not be verified. ${privateAccess.reason?.message || "Open the extension's Details page to check it."}` : privateAccess.value ?
      "Private-window access is enabled." :
      `${firefox ? "Enable Run in Private Windows" : "Enable Allow in Incognito or Allow in InPrivate"} in the browser extension settings. This is required while website blocking is active.`;
    const warning = $("private-warning");
    if (warning) { warning.hidden = privateOk; warning.textContent = privateOk ? "" : document.getElementById("private").textContent; }
  } catch (error) {
    document.getElementById("connection").textContent = "Companion status unavailable";
    document.getElementById("detail").textContent = error.message;
    syncEditor(null);
  } finally { refreshing = false; }
}
void refresh();
setInterval(() => { void refresh(); }, 2000);
