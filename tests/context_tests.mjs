import assert from "node:assert/strict";
import {test} from "node:test";
import {instanceIdentity, isPrivateContext, ownedSessionRuleIds, permitRange} from "../browser-extension/context.js";

const profileId = "42eea9bd-0c66-4419-bb22-e43fd943ab11";

test("split context detection uses the browser's explicit incognito context flag", () => {
  assert.equal(isPrivateContext({extension: {inIncognitoContext: true}}), true);
  for (const chrome of [undefined, {}, {extension: {}}, {extension: {inIncognitoContext: false}},
    {extension: {inIncognitoContext: "true"}}]) assert.equal(isPrivateContext(chrome), false);
});

test("regular and private workers reuse one persisted profile identity", () => {
  const saved = Object.freeze({instance_id: profileId});
  const createId = () => assert.fail("An existing profile identity must not be replaced");
  assert.equal(instanceIdentity(saved, false, createId), profileId);
  assert.equal(instanceIdentity(saved, true, createId), profileId);
  assert.equal(instanceIdentity(saved, true, createId), instanceIdentity(saved, false, createId));
});

test("only a regular worker creates a missing identity and private startup waits without writing", () => {
  let created = 0;
  const createId = () => { ++created; return profileId; };
  for (const saved of [undefined, {}, {instance_id: null}, {instance_id: ""}, {instance_id: "-".repeat(36)},
    {instance_id: "not-a-profile-identity"}]) {
    assert.throws(() => instanceIdentity(saved, true, createId), /Waiting for the regular browser companion/);
  }
  assert.equal(created, 0, "A private first-run worker cannot race the regular writer");
  const saved = Object.freeze({});
  const identity = instanceIdentity(saved, false, createId);
  assert.equal(created, 1);
  assert.equal(identity, profileId);
  assert.deepEqual(saved, {}, "Identity selection does not write shared storage itself");
  assert.equal(instanceIdentity({instance_id: identity}, true, createId), identity);
  assert.equal(created, 1, "The waiting private worker adopts the newly persisted regular identity");
});

test("identity validation preserves valid existing IDs and rejects broken generators", () => {
  assert.equal(instanceIdentity({instance_id: profileId.toUpperCase()}, true, null), profileId.toUpperCase());
  for (const generated of [undefined, 123, "x".repeat(36), "-".repeat(36)])
    assert.throws(() => instanceIdentity({}, false, () => generated), /valid browser profile identity/);
});

test("normal and private session permit namespaces have exact separate inclusive boundaries", () => {
  assert.deepEqual(permitRange(false), {start: 1000000, end: 1999999});
  assert.deepEqual(permitRange(true), {start: 2000000, end: 2999999});
  assert.ok(permitRange(false).end < permitRange(true).start);
  assert.ok(Object.isFrozen(permitRange(false)) && Object.isFrozen(permitRange(true)));
  const rules = [1, 999999, 1000000, 1000001, 1999999, 2000000, 2000001, 2999999, 3000000,
    -1000000, 1000000.5, "1000000", null, NaN].map(id => ({id}));
  rules.push(null, {});
  const original = structuredClone(rules);
  assert.deepEqual(ownedSessionRuleIds(rules, false), [1000000, 1000001, 1999999]);
  assert.deepEqual(ownedSessionRuleIds(rules, true), [2000000, 2000001, 2999999]);
  assert.deepEqual(rules, original, "Ownership inspection must not change rules in shared storage");
  assert.deepEqual(ownedSessionRuleIds([], false), []);
  assert.deepEqual(ownedSessionRuleIds([], true), []);
});

test("restarting either split worker preserves all permits owned by its peer", () => {
  const shared = [{id: 1}, {id: 1000000}, {id: 1500000}, {id: 2000000}, {id: 2500000}, {id: 3000000}];
  for (const privateContext of [false, true]) {
    const removed = new Set(ownedSessionRuleIds(shared, privateContext));
    const remaining = shared.filter(rule => !removed.has(rule.id));
    assert.deepEqual(ownedSessionRuleIds(remaining, !privateContext), ownedSessionRuleIds(shared, !privateContext));
    assert.deepEqual(ownedSessionRuleIds(remaining, privateContext), []);
    assert.ok(remaining.some(rule => rule.id === 1) && remaining.some(rule => rule.id === 3000000));
  }
});
