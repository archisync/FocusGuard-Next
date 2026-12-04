import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import {compileRules, decide} from "../browser-extension/policy.js";

const rule = (value, match = "domain", list = "allowlist", enabled = true) => ({value, match, list, enabled});
const profile = (id, rules, active = true) => ({id, name: `Profile ${id}`, effective_active: active, website_rules: rules});
const policy = profiles => ({profiles, overrides: [], hard_mode: false, locked: false, settings: {"web.blocking_enabled": "true"}});
const page = "chrome-extension://test/blocked.html";

test("an active website allow list denies every nonmatching host, independently of app lists", () => {
  const snapshot = policy([profile(1, [rule("study.example")])]);
  for (const url of ["https://study.example", "https://www.study.example/lesson", "https://deep.www.study.example/a?q=1"])
    assert.equal(decide(snapshot, url).blocked, false, url);
  for (const url of ["https://video.example", "https://notstudy.example", "https://study.example.evil", "https://study.example@evil.example"])
    assert.equal(decide(snapshot, url).blocked, true, url);
  snapshot.profiles[0].website_rules = [];
  snapshot.profiles[0].app_rules = [rule("study.exe", "exe")];
  assert.equal(decide(snapshot, "video.example").blocked, false);
  assert.deepEqual(compileRules(snapshot, page), []);
});

test("disabled allow entries and inactive profiles never activate allow-only mode", () => {
  const snapshot = policy([profile(1, [rule("study.example", "domain", "allowlist", false), rule("video.example", "domain", "blocklist")])]);
  assert.equal(decide(snapshot, "unrelated.example").blocked, false);
  assert.equal(decide(snapshot, "video.example").blocked, true);
  assert.equal(compileRules(snapshot, page)[0].condition.regexFilter.includes("video"), true);
  snapshot.profiles[0].website_rules[0].enabled = true;
  assert.equal(decide(snapshot, "unrelated.example").blocked, true);
  snapshot.profiles[0].effective_active = false;
  assert.equal(decide(snapshot, "unrelated.example").blocked, false);
  assert.deepEqual(compileRules(snapshot, page), []);
});

test("same-profile allows win while separate active allow lists intersect", () => {
  const snapshot = policy([profile(1, [rule("study.example"), rule("study.example", "domain", "blocklist")])]);
  assert.equal(decide(snapshot, "study.example").blocked, false);
  snapshot.profiles.push(profile(2, [rule("lesson.study.example")]));
  assert.equal(decide(snapshot, "study.example").blocked, true);
  assert.equal(decide(snapshot, "lesson.study.example").blocked, false);
  snapshot.profiles.push(profile(3, [rule("lesson.study.example", "domain", "blocklist")]));
  assert.equal(decide(snapshot, "lesson.study.example").profile_id, 3);
  snapshot.profiles[2].effective_active = false;
  snapshot.profiles[1].website_rules = [rule("unrelated.example")];
  for (const host of ["study.example", "lesson.study.example", "unrelated.example", "video.example"])
    assert.equal(decide(snapshot, host).blocked, true, host);
});

test("exact, category, wildcard, regex and IP allow entries retain their matching boundaries", () => {
  for (const [entry, allowed, denied] of [
    [rule("study.example", "exact"), "study.example", "www.study.example"],
    [rule("*.study.example", "wildcard"), "www.study.example", "study.example"],
    [rule("/^lesson[0-9]+\\.study\\.example$/", "regex"), "lesson12.study.example", "lesson.study.example"],
    [rule("Education", "category"), "www.study.example", "video.example"],
    [rule("192.0.2.0/24", "cidr"), "192.0.2.9", "192.0.3.9"],
    [rule("2001:db8::/32", "cidr"), "2001:db8:abcd::1", "2001:db9::1"]
  ]) {
    const snapshot = policy([profile(1, [entry])]);
    snapshot.categories = [{name: "Education", domains: ["study.example"]}];
    assert.equal(decide(snapshot, allowed).blocked, false, `${entry.match} allowed`);
    assert.equal(decide(snapshot, denied).blocked, true, `${entry.match} denied`);
    const compiled = compileRules(snapshot, page);
    assert.equal(compiled.length, 2);
    assert.equal(compiled[0].condition.regexFilter, "^https?://.*$");
    assert.equal(compiled[0].action.type, "redirect");
    assert.deepEqual(compiled[0].condition.resourceTypes, ["main_frame"]);
    assert.equal(compiled[1].action.type, "block");
    assert.deepEqual(compiled[1].condition.excludedResourceTypes, ["main_frame"]);
  }
});

test("allow-only overrides expire and are never honored in Locked or Hard Mode", () => {
  const snapshot = policy([profile(1, [rule("study.example")])]);
  snapshot.overrides = [{profile_id: 1, target_type: "profile", expires_at: 100}];
  assert.equal(decide(snapshot, "video.example", 99).blocked, false);
  assert.deepEqual(compileRules(snapshot, page, 99), []);
  assert.equal(decide(snapshot, "video.example", 100).blocked, true);
  assert.equal(compileRules(snapshot, page, 100).length, 2);
  snapshot.overrides[0].target_type = "website";
  snapshot.overrides[0].target = "video.example";
  assert.equal(decide(snapshot, "video.example", 99).blocked, false);
  assert.equal(decide(snapshot, "other.example", 99).blocked, true);
  assert.equal(compileRules(snapshot, page, 99).length, 2);
  for (const flag of ["hard_mode", "locked"]) {
    snapshot[flag] = true;
    assert.equal(decide(snapshot, "video.example", 99).blocked, true);
    snapshot[flag] = false;
  }
  snapshot.settings["web.blocking_enabled"] = "false";
  assert.equal(decide(snapshot, "video.example", 100).blocked, false);
  assert.deepEqual(compileRules(snapshot, page, 100), []);
});

test("large allow lists retain universal navigation and embedded-resource denial", () => {
  const snapshot = policy([profile(1, Array.from({length: 2000}, (_, i) => rule(`study${i}.example`, "exact")))]);
  assert.equal(decide(snapshot, "study1999.example").blocked, false);
  assert.equal(decide(snapshot, "video.example").blocked, true);
  const compiled = compileRules(snapshot, page);
  assert.equal(compiled.length, 2);
  assert.equal(compiled.some(item => item.action.type === "block"), true);
});

test("Firefox and Chromium use byte-identical allow-only policy code", async () => {
  assert.deepEqual(await readFile(new URL("../browser-extension/policy.js", import.meta.url)),
    await readFile(new URL("../browser-extension-firefox/policy.js", import.meta.url)));
});
