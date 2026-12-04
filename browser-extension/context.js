// Split incognito workers share extension storage and DNR session rules. Keep
// their profile identity shared while giving temporary permits separate owners.
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const normalPermits = Object.freeze({start: 1000000, end: 1999999});
const privatePermits = Object.freeze({start: 2000000, end: 2999999});

export function isPrivateContext(chrome) {
  return chrome?.extension?.inIncognitoContext === true;
}

export function instanceIdentity(saved, isPrivate, createId) {
  const existing = saved?.instance_id;
  if (typeof existing === "string" && uuid.test(existing)) return existing;
  // Only the regular worker creates this installation setting. Two writers
  // could register different required guard instances during a first-run race.
  if (isPrivate) throw new Error("Waiting for the regular browser companion to initialize this profile");
  const created = createId();
  if (typeof created !== "string" || !uuid.test(created)) throw new Error("Cannot create a valid browser profile identity");
  return created;
}

// Both boundaries are inclusive. IDs below this range belong to dynamic rules
// or an older session namespace and must not be removed as this worker's rules.
export function permitRange(isPrivate) {
  return isPrivate ? privatePermits : normalPermits;
}

export function ownedSessionRuleIds(rules, isPrivate) {
  const {start, end} = permitRange(isPrivate);
  return rules.filter(rule => Number.isInteger(rule?.id) && rule.id >= start && rule.id <= end)
    .map(rule => rule.id);
}
