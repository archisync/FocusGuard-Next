// Full-page rule manager shared by the Chromium and Firefox companions (no frameworks).
// Every change goes through the companion background and the native host to the
// Windows service, which enforces Hard Mode, Locked Mode and schedule restrictions.
const api = typeof browser !== "undefined" ? browser : chrome;
const firefox = typeof browser !== "undefined";
const $ = id => document.getElementById(id);
let status = null, selected = 0, working = false, refreshing = false, dirty = false, saving = false, listKey = "";

function bounded(operation, message, timeout = 4000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeout);
    Promise.resolve().then(operation).then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error); });
  });
}
function make(tag, className = "", text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function feedback(text, kind = "") { const node = $("action-status"); node.textContent = text; node.className = `status ${kind}`; }
function duration(seconds) {
  const total = Math.max(0, Math.ceil(seconds)), days = Math.floor(total / 86400), hours = Math.floor(total % 86400 / 3600), minutes = Math.floor(total % 3600 / 60);
  return days ? `${days}d ${hours}h` : hours ? `${hours}h ${minutes}m` : `${minutes}m`;
}
function cleanHost(text) {
  const value = String(text || "").trim().replace(/^[a-z]+:\/\//i, "").split(/[/?#\s]/)[0].replace(/\.+$/, "").toLowerCase();
  return /^[a-z0-9.-]+$/.test(value) && value.includes(".") ? value : "";
}
const profileOf = id => (status?.profiles || []).find(profile => profile.id === id) || null;
const connected = () => status?.connected === true;

async function send(request, timeout = 10000) {
  const reply = await bounded(() => api.runtime.sendMessage(request), "FocusGuard did not confirm the change in time. Check the Windows app.", timeout);
  if (!reply?.ok) throw new Error(reply?.error || "FocusGuard rejected the change.");
  return reply;
}
async function act(request, success) {
  if (working) return false;
  working = true; render(); feedback("Saving...");
  try { await send(request); feedback(success, "ok"); return true; }
  catch (error) { feedback(error.message, "error"); return false; }
  finally { working = false; await refresh(); }
}

function renderProfiles() {
  const profiles = status?.profiles || [];
  $("profile-count").textContent = profiles.length ? `${profiles.length}` : "";
  const key = JSON.stringify([profiles.map(p => [p.id, p.name, p.color, p.effective_active, p.is_active, p.scheduled, p.rule_count]), selected, status?.quick_profile_id]);
  if (key === listKey) return;
  listKey = key;
  if (!profiles.length) { $("profile-list").replaceChildren(make("li", "empty", connected() ? "No profiles yet." : "Waiting for FocusGuard.")); return; }
  $("profile-list").replaceChildren(...profiles.map(profile => {
    const item = make("li", profile.id === selected ? "selected" : ""), dot = make("span", "dot"), grow = make("div", "grow");
    dot.style.background = profile.color || "";
    const state = profile.effective_active ? (profile.scheduled ? "Active - schedule" : "Active") : "Off";
    grow.append(make("div", "value", profile.name), make("div", "meta", `${state} - ${profile.rule_count} rule${profile.rule_count === 1 ? "" : "s"}${profile.id === status.quick_profile_id ? " - quick actions" : ""}`));
    item.append(dot, grow); item.tabIndex = 0; item.setAttribute("role", "button");
    const choose = () => { selected = profile.id; listKey = ""; render(); };
    item.addEventListener("click", choose);
    item.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); choose(); } });
    return item;
  }));
}
function renderProfilePanel() {
  const profile = profileOf(selected);
  $("profile-panel").hidden = !profile; $("no-profile").hidden = Boolean(profile);
  if (!profile) return;
  $("profile-dot").style.background = profile.color || "";
  $("profile-name").textContent = profile.name;
  const tag = $("profile-state");
  tag.textContent = profile.effective_active ? (profile.scheduled ? "Active by schedule" : "Active") : "Off";
  tag.className = `tag ${profile.effective_active ? "allowed" : ""}`;
  $("profile-start").hidden = profile.effective_active;
  $("profile-start").disabled = !connected() || status.locked === true || working;
  $("profile-quick").disabled = profile.id === status.quick_profile_id || working;
  $("profile-quick").textContent = profile.id === status.quick_profile_id ? "Quick-action profile" : "Use for quick actions";
}
function renderRules() {
  const profile = profileOf(selected), rows = $("rule-rows"), empty = $("rule-empty");
  if (!profile) { rows.replaceChildren(); empty.hidden = true; return; }
  const text = $("filter").value.trim().toLowerCase(), list = $("filter-list").value;
  const rules = (profile.website_rules || []).filter(rule => (!list || rule.list === list) &&
    (!text || `${rule.value} ${rule.note || ""} ${rule.match}`.toLowerCase().includes(text)));
  const editable = connected() && status.rules_editable === true && !working;
  rows.replaceChildren(...rules.map(rule => {
    const row = make("tr", rule.enabled === false ? "disabled" : "");
    const kind = make("td"); kind.append(make("span", `tag ${rule.list === "allowlist" ? "allowed" : "blocked"}`, rule.list === "allowlist" ? "Allow" : "Block"));
    const remove = make("button", "ghost", "Remove");
    remove.type = "button"; remove.disabled = !editable;
    remove.title = editable ? "Remove this rule" : "Removing rules is locked while Hard Mode, Locked Mode or a schedule is active.";
    remove.addEventListener("click", () => act({command: "rule.remove", rule_id: rule.id}, `Removed ${rule.value}.`));
    const action = make("td"); action.append(remove);
    row.append(kind, make("td", "", rule.match === "domain" ? "Site + subdomains" : rule.match === "exact" ? "Exact host" : rule.match),
      make("td", "value", `${rule.value}${rule.enabled === false ? " (disabled)" : ""}`), make("td", "muted", rule.note || ""), action);
    return row;
  }));
  empty.hidden = rules.length > 0;
  empty.textContent = (profile.website_rules || []).length ? "No rules match the filter." : "This profile has no website rules yet. Add one above.";
}
function renderControls() {
  const profile = profileOf(selected), canBlock = connected() && status.can_add_blocks === true && !working;
  const canAllow = connected() && status.rules_editable === true && !working;
  const allow = $("add-list").value === "allowlist";
  $("add-button").disabled = !profile || (allow ? !canAllow : !canBlock);
  $("bulk-add").disabled = !profile || (allow ? !canAllow : !canBlock);
  $("create-profile").disabled = !connected() || status.locked === true || working;
  $("add-button").title = allow && !canAllow ? "Allow rules wait until Hard Mode, Locked Mode or the active schedule ends." : "";
  const banner = $("mode-banner");
  let text = "";
  if (connected() && status.hard_mode) text = `Hard Mode is on${status.hard_indefinite ? "" : status.hard_remaining ? ` for ${duration(status.hard_remaining)}` : ""}. New blocks are accepted; allows and removals wait until it ends.`;
  else if (connected() && status.locked) text = "Settings are locked in the Windows app. Unlock them there to change rules.";
  else if (connected() && status.rules_editable === false) text = "A schedule is running. New blocks are accepted; allows and removals wait until it ends.";
  banner.textContent = text; banner.hidden = !text;
}
function renderEditor() {
  const editable = connected() && status.presentation_editable === true;
  $("custom-message").disabled = saving || !editable; $("save-message").disabled = saving || !editable;
  const saved = status?.custom_message || "";
  if (!dirty) $("custom-message").value = saved; else if (saved === $("custom-message").value) dirty = false;
  $("custom-help").textContent = !connected() ? "Connect to FocusGuard to edit this message." : !editable ?
    "Message editing is locked while Hard Mode, Locked Mode or a schedule is active." : "Shown on the website block page. Leave blank for the default message.";
}
function render() {
  if (status && !profileOf(selected)) selected = status.quick_profile_id || status.profiles?.[0]?.id || 0;
  renderProfiles(); renderProfilePanel(); renderRules(); renderControls(); renderEditor();
}
async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const [reply, privateAccess] = await Promise.allSettled([
      bounded(() => api.runtime.sendMessage({command: "status", detail: true}), "The companion did not respond within 4 seconds."),
      bounded(() => api.extension.isAllowedIncognitoAccess(), "The browser did not report private-window permission.")]);
    const pill = $("state-pill");
    if (reply.status === "fulfilled" && reply.value?.ok) {
      status = reply.value;
      $("connection").textContent = status.connected ? (status.error ? "Connected - needs attention" : "Connected") : "Offline";
      $("detail").textContent = status.error || "Website navigation is checked before VPN or proxy traffic.";
      $("rules").textContent = `${status.rules || 0} active browser rules${status.last_sync ? `, synced ${new Date(status.last_sync).toLocaleTimeString()}` : ""}.`;
      $("version").textContent = status.version || "";
      $("variant").textContent = `${status.host?.endsWith(".test") ? "Test" : "Production"} companion${status.version ? ` ${status.version}` : ""}`;
      pill.textContent = status.connected ? (status.error ? "Attention" : "Protected") : "Offline";
      pill.className = `pill ${status.connected ? (status.error ? "warn" : "ok") : "bad"}`;
    } else {
      status = null;
      $("connection").textContent = "Companion unavailable";
      $("detail").textContent = reply.reason?.message || reply.value?.error || "No response.";
      pill.textContent = "Unavailable"; pill.className = "pill bad";
    }
    $("private").textContent = privateAccess.status === "fulfilled" && privateAccess.value === true ? "Allowed" :
      `Not allowed - enable ${firefox ? "Run in Private Windows" : "Allow in Incognito / InPrivate"} for this extension.`;
    render();
  } finally { refreshing = false; }
}

$("add-form").addEventListener("submit", async event => {
  event.preventDefault();
  const host = cleanHost($("add-value").value), list = $("add-list").value, match = $("add-match").value;
  if (!host) { feedback("Enter a website such as example.com.", "error"); return; }
  if (await act({command: "rule.add", profile_id: selected, list, match, value: host},
    `${list === "allowlist" ? "Allowed" : "Blocked"} ${host}${match === "domain" ? " and its subdomains" : ""}.`)) $("add-value").value = "";
});
$("add-list").addEventListener("change", renderControls);
$("bulk-add").addEventListener("click", async () => {
  if (working) return;
  const hosts = [...new Set($("bulk-values").value.split(/[\r\n,;]+/).map(cleanHost).filter(Boolean))];
  if (!hosts.length) { feedback("Enter at least one website, one per line.", "error"); return; }
  const list = $("add-list").value, match = $("add-match").value, failed = [];
  working = true; render();
  for (const [index, host] of hosts.entries()) {
    $("bulk-progress").textContent = `${index + 1} of ${hosts.length}: ${host}`;
    try { await send({command: "rule.add", profile_id: selected, list, match, value: host}); }
    catch (error) { failed.push(`${host} (${error.message})`); }
  }
  working = false; $("bulk-progress").textContent = "";
  if (failed.length) { feedback(`Added ${hosts.length - failed.length} of ${hosts.length}. Not added: ${failed.join("; ")}`, "error"); $("bulk-values").value = failed.map(item => item.split(" ")[0]).join("\n"); }
  else { feedback(`Added ${hosts.length} website${hosts.length === 1 ? "" : "s"}.`, "ok"); $("bulk-values").value = ""; }
  await refresh();
});
$("new-profile-form").addEventListener("submit", async event => {
  event.preventDefault();
  const name = $("new-profile-name").value.trim();
  if (!name) { feedback("Enter a profile name.", "error"); return; }
  if (await act({command: "profile.create", name}, `Profile "${name}" created.`)) {
    $("new-profile-name").value = "";
    const created = (status?.profiles || []).filter(profile => profile.name === name).at(-1);
    if (created) { selected = created.id; listKey = ""; render(); }
  }
});
$("profile-start").addEventListener("click", () => {
  const profile = profileOf(selected);
  if (profile) void act({command: "profile.activate", profile_id: profile.id}, `${profile.name} is now active.`);
});
$("profile-quick").addEventListener("click", () => {
  const profile = profileOf(selected);
  if (profile) void act({command: "quick.set", profile_id: profile.id}, `${profile.name} now receives right-click and shortcut rules.`);
});
for (const id of ["filter", "filter-list"]) $(id).addEventListener("input", renderRules);
$("copy-rules").addEventListener("click", async () => {
  const profile = profileOf(selected);
  if (!profile) return;
  const text = (profile.website_rules || []).map(rule => `${rule.list === "allowlist" ? "allow" : "block"}\t${rule.match}\t${rule.value}`).join("\n");
  try { await navigator.clipboard.writeText(text); feedback(`Copied ${profile.website_rules.length} rules from ${profile.name}.`, "ok"); }
  catch { feedback("The browser did not allow copying to the clipboard.", "error"); }
});
$("custom-message").addEventListener("input", () => { dirty = true; $("save-status").textContent = "Unsaved changes."; });
$("message-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (saving || !connected() || status.presentation_editable !== true) return;
  saving = true; renderEditor(); $("save-status").textContent = "Saving...";
  try { await send({command: "presentation.save", message: $("custom-message").value}); dirty = true; $("save-status").textContent = "Message saved."; }
  catch (error) { $("save-status").textContent = error.message; }
  finally { saving = false; await refresh(); }
});
void refresh();
setInterval(() => { if (!working) void refresh(); }, 3000);
