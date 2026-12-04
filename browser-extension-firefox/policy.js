// Pure policy functions shared by the browser worker and Node 24 regression tests.
const escapeRegex = value => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
export function normalizeHost(value) {
  try {
    const input = String(value).trim();
    const url = new URL(input.includes("://") ? input : `http://${input.includes(":") && !input.startsWith("[") && (input.match(/:/g) || []).length > 1 ? `[${input}]` : input}`);
    return url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  } catch { return ""; }
}
function address(value) {
  const host = value.toLowerCase();
  if (!host.includes(":")) {
    const parts = host.split(".");
    if (parts.length !== 4 || parts.some(x => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
    return {bits: 32, value: parts.reduce((total, part) => total * 256n + BigInt(part), 0n)};
  }
  let expanded = host;
  if (host.includes(".")) {
    const at = host.lastIndexOf(":");
    const v4 = address(host.slice(at + 1));
    if (!v4) return null;
    expanded = host.slice(0, at + 1) + (v4.value >> 16n).toString(16) + ":" + (v4.value & 65535n).toString(16);
  }
  if ((expanded.match(/::/g) || []).length > 1) return null;
  const [left, right] = expanded.split("::");
  let parts = left ? left.split(":") : [];
  const tail = right ? right.split(":") : [];
  if (right !== undefined) {
    if (parts.length + tail.length >= 8) return null;
    parts = [...parts, ...Array(8 - parts.length - tail.length).fill("0"), ...tail];
  }
  if (parts.length !== 8 || parts.some(x => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  return {bits: 128, value: parts.reduce((total, part) => total * 65536n + BigInt(parseInt(part, 16)), 0n)};
}
function regexBody(value) {
  let body = value.startsWith("/") && value.endsWith("/") ? value.slice(1, -1) : value;
  if (body.startsWith("^")) body = body.slice(1);
  if (body.endsWith("$") && !body.endsWith("\\$")) body = body.slice(0, -1);
  return body;
}
function categoryDomains(snapshot, name) {
  return (snapshot.categories || []).find(category => category.name === name)?.domains || [];
}
export function matches(rule, host, snapshot = {}) {
  if (!rule.enabled || !host) return false;
  const value = String(rule.value || "");
  switch (rule.match) {
    case "exact": return host === normalizeHost(value);
    case "domain": {const root = normalizeHost(value); return Boolean(root) && (host === root || host.endsWith(`.${root}`));}
    case "wildcard": return new RegExp(`^(?:${escapeRegex(value.toLowerCase()).replace(/\\\*/g, ".*").replace(/\\\?/g, ".")})$`, "i").test(host);
    case "regex":
      try { return new RegExp(`^(?:${regexBody(value)})$`, "i").test(host); } catch { return false; }
    case "category": return categoryDomains(snapshot, value).some(domain => host === domain || host.endsWith(`.${domain}`));
    case "ip":
    case "cidr": {
      const [network, prefix] = value.split("/");
      const a = address(normalizeHost(network)), b = address(host);
      if (!a || !b || a.bits !== b.bits) return false;
      const bits = rule.match === "ip" ? a.bits : Number(prefix);
      if (!Number.isInteger(bits) || bits < 0 || bits > a.bits || (rule.match === "cidr" && prefix === undefined)) return false;
      const shift = BigInt(a.bits - bits);
      return (a.value >> shift) === (b.value >> shift);
    }
    default: return false;
  }
}
function overrides(snapshot, now) {
  return snapshot.hard_mode || snapshot.locked ? [] : (snapshot.overrides || []).filter(item => item.expires_at > now);
}
export function decide(snapshot, input, now = Date.now() / 1000) {
  const host = normalizeHost(input);
  if (!host || snapshot.settings?.["web.blocking_enabled"] === "false") return {blocked: false};
  const exceptions = overrides(snapshot, now);
  for (const profile of snapshot.profiles || []) {
    if (!profile.effective_active || exceptions.some(item => item.profile_id === profile.id &&
      (item.target_type === "profile" || (item.target_type === "website" && normalizeHost(item.target) === host)))) continue;
    const rules = profile.website_rules || [];
    if (rules.some(rule => rule.list === "allowlist" && matches(rule, host, snapshot))) continue;
    if (rules.some(rule => rule.enabled && rule.list === "allowlist") ||
        rules.some(rule => rule.list === "blocklist" && matches(rule, host, snapshot)))
      return {blocked: true, profile_id: profile.id, profile_name: profile.name, remaining: profile.remaining || 0, hard_mode: Boolean(snapshot.hard_mode)};
  }
  return {blocked: false};
}
export function policySignature(snapshot, now = Date.now() / 1000) {
  return JSON.stringify({enabled: snapshot.settings?.["web.blocking_enabled"] !== "false", hard: !!snapshot.hard_mode,
    locked: !!snapshot.locked, categories: snapshot.categories || [], overrides: overrides(snapshot, now),
    profiles: (snapshot.profiles || []).map(profile => ({id: profile.id, active: !!profile.effective_active, rules: profile.website_rules || []}))});
}
function hostExpressions(rule, snapshot) {
  const value = String(rule.value || "");
  switch (rule.match) {
    case "domain": {const root = normalizeHost(value); return root ? [`(?:[^/?#:]+\\.)?${escapeRegex(root)}`] : [];}
    case "exact":
    case "ip": {
      const host = normalizeHost(value);
      return host ? [escapeRegex(host.includes(":") ? `[${host}]` : host)] : [];
    }
    case "category": return categoryDomains(snapshot, value).map(domain => `(?:[^/?#:]+\\.)?${escapeRegex(domain)}`);
    case "wildcard": return [escapeRegex(value).replace(/\\\*/g, "[^/?#]*").replace(/\\\?/g, "[^/?#]")];
    case "regex": return [regexBody(value)];
    // Candidate IP navigation is checked against the exact CIDR by the gate.
    case "cidr": return [value.includes(":") ? "\\[[0-9a-f:.]+\\]" : "[0-9.]+"];
    default: return [];
  }
}
export function exactHostExpression(host) {
  const name = normalizeHost(host);
  if (!name) throw new Error("Invalid hostname.");
  return `^https?://(?:[^/?#]*@)?${escapeRegex(name.includes(":") ? `[${name}]` : name)}\\.*(?::[0-9]+)?(?:[/?#].*)?$`;
}
export function compileRules(snapshot, blockedPage, now = Date.now() / 1000) {
  if (snapshot.settings?.["web.blocking_enabled"] === "false") return [];
  const expressions = new Set();
  const exceptions = overrides(snapshot, now);
  for (const profile of snapshot.profiles || []) {
    if (!profile.effective_active || exceptions.some(item => item.profile_id === profile.id && item.target_type === "profile")) continue;
    // An enabled allow list changes this profile into an allow-only policy.
    // Gate every host through the final matcher so another profile's deny can
    // never be relaxed by a broad DNR allow rule. Tab-scoped permits admit
    // only hosts that pass the full active-policy intersection.
    if ((profile.website_rules || []).some(rule => rule.enabled && rule.list === "allowlist")) {
      expressions.clear(); expressions.add("^https?://.*$"); break;
    }
    for (const rule of profile.website_rules || []) if (rule.enabled && rule.list === "blocklist")
      for (const expression of hostExpressions(rule, snapshot)) expressions.add(`^https?://(?:[^/?#]*@)?(?:${expression})\\.*(?::[0-9]+)?(?:[/?#].*)?$`);
  }
  // Chrome allows 1000 dynamic regex rules. Each candidate consumes two. If a
  // policy is larger, gate every navigation through the exact cached/native
  // matcher rather than silently dropping rules beyond the browser's limit.
  if (expressions.size > 490) return [{id: 1, priority: 1, action: {type: "redirect", redirect: {regexSubstitution: `${blockedPage}#\\0`}},
    condition: {regexFilter: "^https?://.*$", resourceTypes: ["main_frame"]}}];
  let id = 1;
  return [...expressions].flatMap(regexFilter => [
    {id: id++, priority: 1, action: {type: "redirect", redirect: {regexSubstitution: `${blockedPage}#\\0`}}, condition: {regexFilter, resourceTypes: ["main_frame"]}},
    {id: id++, priority: 1, action: {type: "block"}, condition: {regexFilter, excludedResourceTypes: ["main_frame"]}}
  ]);
}
// Scope suggestions for adding a rule from the browser, broadest first. There
// is no public-suffix list here: a short second-level label under a two-letter
// country code (example.co.uk) keeps three labels so "co.uk" is never offered.
const countrySecondLevel = new Set(["ac", "co", "com", "edu", "go", "gob", "gov", "ltd", "mil", "ne", "net", "nic", "or", "org", "plc", "sch"]);
export function siteChoices(input) {
  const host = normalizeHost(input);
  if (!host) return [];
  if (!/^[a-z0-9.-]+$/.test(host) || !host.includes(".") || address(host)) return [{match: "exact", value: host}];
  const labels = host.split(".");
  const keep = labels.length >= 3 && labels.at(-1).length === 2 && countrySecondLevel.has(labels.at(-2)) ? 3 : 2;
  const choices = [];
  for (let count = Math.min(keep, labels.length); count <= labels.length; ++count) {
    // "www.example.com and subdomains" adds nothing useful over example.com.
    if (count > keep && count === labels.length && labels[0] === "www") continue;
    choices.push({match: "domain", value: labels.slice(-count).join(".")});
  }
  choices.push({match: "exact", value: host});
  return choices;
}
// Every saved website rule (enabled or not, in any profile) that matches a host.
export function siteRules(snapshot, input) {
  const host = normalizeHost(input), found = [];
  if (!host) return found;
  for (const profile of snapshot?.profiles || [])
    for (const rule of profile.website_rules || [])
      if (matches({...rule, enabled: true}, host, snapshot))
        found.push({profile_id: profile.id, profile_name: profile.name, rule_id: rule.id, list: rule.list,
          match: rule.match, value: rule.value, enabled: rule.enabled !== false});
  return found;
}
