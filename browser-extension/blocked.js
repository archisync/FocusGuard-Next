// Block page shared by the Chromium and Firefox companions.
const api = typeof browser !== "undefined" ? browser : chrome;
const element = id => document.getElementById(id);
// Original short lines, one per day, so the page does not feel static.
const lines = ["One focused step is progress.", "The work you planned is still waiting for you.", "Attention is the most valuable thing you spend today.",
  "Small, steady sessions add up to big results.", "Come back to this later. Your plan comes first now.", "Distraction is loud; your goals are worth the quiet.",
  "Finish the next small thing, then take a real break."];
let attempt = crypto.randomUUID(), currentHash = null;
let busy = false;
function duration(seconds) {
  const total = Math.max(0, Math.ceil(seconds));
  const days = Math.floor(total / 86400), hours = Math.floor(total % 86400 / 3600), minutes = Math.floor(total % 3600 / 60);
  return `${days ? `${days}d ` : ""}${hours}h ${minutes}m ${total % 60}s`;
}
async function refresh(record = false) {
  if (busy) return;
  const fragment = location.hash;
  if (fragment !== currentHash) { attempt = crypto.randomUUID(); record = true; }
  busy = true;
  try {
    const reply = await api.runtime.sendMessage({command: "resolve", record, attempt_id: attempt});
    if (fragment !== location.hash) return;
    if (!reply.ok) { element("connection").textContent = reply.error; return; }
    currentHash = fragment;
    if (reply.allowed) { element("host").textContent = "This website is allowed. Opening it now..."; return; }
    const settings = reply.settings || {}, decision = reply.decision || {};
    const theme = settings["web.block_page_theme"] || "system";
    document.documentElement.dataset.theme = theme;
    element("host").textContent = reply.host;
    element("title").textContent = decision.unavailable ? "Reconnect to FocusGuard." : "Keep your focus.";
    element("message").textContent = settings["web.block_page_custom_message"] || "This moment belongs to what you planned to do.";
    element("profile").textContent = settings["web.block_page_show_profile"] === "false" ? "" : `Blocked by ${decision.profile_name || "your focus rules"}.`;
    element("quote").hidden = settings["web.block_page_show_quote"] === "false";
    element("quote").textContent = lines[Math.floor(Date.now() / 86400000) % lines.length];
    const remaining = reply.hard_remaining || decision.remaining || 0;
    element("timer").hidden = settings["web.block_page_show_timer"] === "false" || (!remaining && !reply.hard_indefinite);
    element("timer").textContent = reply.hard_indefinite ? "Hard Mode has no automatic end time." : `Time remaining: ${duration(remaining)}`;
    element("connection").textContent = decision.cached ? "The service is offline. The last saved focus rules remain active." : "Your website rules apply before browser VPN or proxy traffic.";
  } catch (error) { element("connection").textContent = error.message; }
  finally { busy = false; if (fragment !== location.hash) void refresh(true); }
}
element("close").addEventListener("click", () => api.runtime.sendMessage({command: "close"}));
// The tab was redirected here, so the previous page is one step back.
element("back").addEventListener("click", () => { if (history.length > 1) history.back(); else api.runtime.sendMessage({command: "close"}); });
addEventListener("hashchange", () => { void refresh(); });
refresh(true);
setInterval(() => refresh(false), 2000);
