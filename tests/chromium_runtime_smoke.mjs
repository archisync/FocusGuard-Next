// Real MV3 startup and popup checks in a disposable profile. Requires Node.js 24.
// Install the pinned runner without browser downloads:
// node npm-cli.js install --prefix "<shared tools>/chromium-runtime" --ignore-scripts --no-audit --no-fund --save-exact puppeteer-core@25.10.0
// node tests/chromium_runtime_smoke.mjs --browser "C:/Program Files/Google/Chrome/Application/chrome.exe"
// --variant test uses manifest.test.json only inside the disposable extension copy.
// --negative-control confirms that Chrome rejects the original top-level-await failure.
// --fixture-policy tests real navigation/rules/pages with a mock native port only
// inside the disposable extension copy. It never contacts an installed service.
// --private additionally grants access in this disposable profile and checks
// real private windows. Requires --fixture-policy and an incognito split manifest.
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {cp, mkdir, mkdtemp, readFile, realpath, rm, writeFile} from "node:fs/promises";
import path from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";

assert.match(process.version, /^v24\./, "Run browser smoke tests with Node.js 24.");
const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
function option(name, fallback) {
  const index = args.indexOf(name);
  if (index < 0) return fallback;
  assert.ok(args[index + 1] && !args[index + 1].startsWith("--"), `${name} needs a value.`);
  return args[index + 1];
}
const executablePath = option("--browser", process.env.FOCUSGUARD_CHROMIUM);
assert.ok(executablePath, "Provide --browser with a Chrome, Edge or Chrome for Testing executable.");
const extensionSource = path.resolve(option("--extension", path.join(repository, "browser-extension")));
// Shared build tools live in "<projects root>/tools" (two levels above the repository);
// override with FOCUSGUARD_TOOLS or --puppeteer.
const sharedTools = path.resolve(process.env.FOCUSGUARD_TOOLS ?? path.join(repository, "..", "..", "tools"));
const puppeteerModule = path.resolve(option("--puppeteer", path.join(sharedTools, "chromium-runtime/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js")));
const {default: puppeteer} = await import(pathToFileURL(puppeteerModule).href);
const temporaryRoot = path.join(repository, ".tools/chromium-runtime-runs");
await mkdir(temporaryRoot, {recursive: true});
const runDirectory = await mkdtemp(path.join(temporaryRoot, "run-"));
const extensionDirectory = path.join(runDirectory, "extension");
const negativeControl = args.includes("--negative-control");
const fixturePolicy = args.includes("--fixture-policy");
const privateChecks = args.includes("--private");
assert.ok(!(negativeControl && fixturePolicy), "Choose either a negative control or a fixture policy.");
assert.ok(!privateChecks || fixturePolicy, "Private-window tests require an isolated fixture policy.");
const variant = option("--variant", "source");
assert.ok(["source", "test"].includes(variant), "--variant must be source or test.");
const errors = [];
const registrationErrors = [];
let browser;
let reloadedWorker;
try {
  await cp(extensionSource, extensionDirectory, {recursive: true});
  if (variant === "test") await cp(path.join(extensionDirectory, "manifest.test.json"), path.join(extensionDirectory, "manifest.json"));
  const manifest = JSON.parse(await readFile(path.join(extensionDirectory, "manifest.json"), "utf8"));
  if (privateChecks) assert.equal(manifest.incognito, "split", "Packaged block pages need split mode in private main frames.");
  const extensionId = [...createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest().subarray(0, 16)]
    .map(byte => String.fromCharCode(97 + (byte >> 4), 97 + (byte & 15))).join("");
  const backgroundFile = path.join(extensionDirectory, manifest.background.service_worker);
  if (fixturePolicy) {
    // Do not install registry entries or mutate a real workspace to exercise a
    // browser. The actual companion and browser APIs run against this fixture.
    const bootstrap = `
globalThis.__focusguardFixture = {offline: false, events: [], saves: [], policy: {
  ok: true, server_now: Date.now()/1000, hard_mode: false, locked: false, presentation_editable: true,
  settings: {"web.blocking_enabled": "true", "web.block_page_theme": "light", "web.block_page_custom_message": "Fixture message"},
  categories: [], overrides: [], profiles: [{id: 1, name: "Isolated browser fixture", effective_active: true,
    remaining: 300, website_rules: [{enabled: true, list: "blocklist", match: "domain", value: "focusguard-smoke.invalid"}]}]
}};
chrome.runtime.onMessage.addListener((request, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !request.command?.startsWith("fixture.")) return false;
  const fixture = globalThis.__focusguardFixture;
  if (request.command === "fixture.offline") fixture.offline = !!request.offline;
  respond({events: fixture.events, saves: fixture.saves, private_context: chrome.extension.inIncognitoContext});
  return false;
});
chrome.runtime.connectNative = () => {
  const listeners = [];
  return {onMessage: {addListener: listener => listeners.push(listener)}, onDisconnect: {addListener() {}}, disconnect() {},
    postMessage(request) {
      const f = globalThis.__focusguardFixture;
      let reply = {ok: true};
      if (f.offline) reply = {ok: false, error: "Isolated fixture native port is offline."};
      else if (request.command === "browser.snapshot") reply = structuredClone(f.policy);
      else if (request.command === "website.check" || request.command === "website.blocked") {
        reply = {ok: true, ...decide(f.policy, request.args.host)};
        if (request.command === "website.blocked") f.events.push(structuredClone(request.args));
      } else if (request.command === "web.presentation.save") {
        f.saves.push(structuredClone(request.args));
        f.policy.settings["web.block_page_custom_message"] = request.args.message;
      }
      queueMicrotask(() => listeners.forEach(listener => listener({...reply, id: request.id})));
    }};
};
`;
    await writeFile(backgroundFile, bootstrap + await readFile(backgroundFile, "utf8"));
  }
  if (negativeControl) {
    await writeFile(backgroundFile, `await Promise.resolve();\n${await readFile(backgroundFile, "utf8")}`);
  }
  browser = await puppeteer.launch({
    executablePath: path.resolve(executablePath),
    userDataDir: path.join(runDirectory, "profile"),
    headless: true,
    enableExtensions: true,
    pipe: true,
    timeout: 20000,
    protocolTimeout: 10000,
    args: ["--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"]
  });
  console.log(`Launched ${await browser.version()} in an isolated temporary profile.`);
  const observerPage = await browser.newPage();
  const observerSession = await observerPage.createCDPSession();
  observerSession.on("ServiceWorker.workerErrorReported", event => registrationErrors.push(event.errorMessage.errorMessage));
  await observerSession.send("ServiceWorker.enable");
  browser.on("targetcreated", target => {
    if (target.type() !== "service_worker") return;
    void target.createCDPSession().then(async session => {
      session.on("Runtime.exceptionThrown", event => errors.push({surface: "worker", message: event.exceptionDetails.exception?.description || event.exceptionDetails.text}));
      await session.send("Runtime.enable");
    }).catch(error => errors.push({surface: "worker attachment", message: error.message}));
  });
  const installedId = await browser.installExtension(extensionDirectory);
  console.log(`Loaded companion ${installedId}.`);
  assert.equal(installedId, extensionId, "The browser must load the expected companion manifest.");
  if (privateChecks) {
    // Use the same browser API as its extensions settings page. This changes
    // only the newly created disposable profile, never a user's preferences.
    // API definition: chromium/src/chrome/common/extensions/api/developer_private.webidl.
    const extensionsPage = await browser.newPage();
    await extensionsPage.goto("chrome://extensions/", {waitUntil: "domcontentloaded"});
    const previousWorkers = new Set(browser.targets().filter(target => target.type() === "service_worker" &&
      target.url() === `chrome-extension://${extensionId}/${manifest.background.service_worker}`));
    await extensionsPage.evaluate(async id => {
      await chrome.developerPrivate.updateProfileConfiguration({inDeveloperMode: true});
      await chrome.developerPrivate.updateExtensionConfiguration({extensionId: id, incognitoAccess: true});
      const info = await chrome.developerPrivate.getExtensionInfo(id);
      if (!info.incognitoAccess.isActive) throw new Error("Disposable companion private access was not enabled.");
    }, extensionId);
    // Toggling private access reloads the extension. Its old worker can remain
    // visible briefly, while extension documents already reject navigation.
    reloadedWorker = await browser.waitForTarget(target => target.type() === "service_worker" &&
      target.url() === `chrome-extension://${extensionId}/${manifest.background.service_worker}` &&
      !previousWorkers.has(target), {timeout: 10000});
    await extensionsPage.close();
    console.log("Enabled private access only for the disposable companion/profile.");
  }
  const workerTarget = reloadedWorker || await browser.waitForTarget(target => target.type() === "service_worker" &&
    target.url() === `chrome-extension://${extensionId}/${manifest.background.service_worker}`, {timeout: negativeControl ? 6000 : 12000}).catch(error => {
      if (negativeControl && error.name === "TimeoutError") return null;
      throw error;
    });
  if (negativeControl) {
    const page = await browser.newPage();
    await page.goto(`chrome-extension://${extensionId}/${manifest.action.default_popup}`, {waitUntil: "load", timeout: 12000});
    await page.waitForFunction(() => /unavailable/i.test(document.getElementById("connection")?.textContent || ""), {timeout: 6000});
    const statusError = await page.evaluate(async () => {
      try {
        return await Promise.race([
          chrome.runtime.sendMessage({command: "status"}).then(() => ""),
          new Promise(resolve => setTimeout(() => resolve("The failed worker did not answer within 3 seconds."), 3000))
        ]);
      }
      catch (error) { return error.message; }
    });
    assert.ok(statusError, "Top-level await must prevent the worker from answering status.");
    assert.ok(registrationErrors.some(error => /top-level await is disallowed/i.test(error)), "Chrome must report the original MV3 top-level-await registration error.");
    const popup = await page.$eval("#connection", element => element.textContent);
    console.log(JSON.stringify({ok: true, negative_control: "MV3 top-level await rejected", browser: await browser.version(), status_error: statusError, popup, registration_errors: registrationErrors}, null, 2));
  } else {
    assert.ok(workerTarget, "The MV3 service worker must register.");
    const page = await browser.newPage();
    page.on("pageerror", error => errors.push({surface: "popup", message: error.message}));
    await page.goto(`chrome-extension://${extensionId}/${manifest.action.default_popup}`, {waitUntil: "load", timeout: 12000});
    await page.waitForFunction(async () => {
      const status = await Promise.race([
        chrome.runtime.sendMessage({command: "status"}),
        new Promise(resolve => setTimeout(() => resolve(null), 1000))
      ]);
      return status?.ok && status.initialized && status.phase !== "starting";
    }, {timeout: 18000, polling: 250});
    await page.waitForFunction(() => {
      const text = document.getElementById("connection")?.textContent || "";
      return text && !/connecting|starting/i.test(text);
    }, {timeout: 15000});
    const status = await page.evaluate(async () => await chrome.runtime.sendMessage({command: "status"}));
    assert.equal(status?.ok, true, "The registered worker must answer the popup status message.");
    assert.equal(status.initialized, true, "The worker must finish initialization.");
    assert.equal(typeof status.connected, "boolean");
    if (args.includes("--expect-connected")) assert.equal(status.connected, true, "The selected companion must connect to its installed native host.");
    const workerSession = await workerTarget.createCDPSession();
    await workerSession.send("Runtime.enable");
    const identity = await workerSession.send("Runtime.evaluate", {expression: "chrome.runtime.id", returnByValue: true});
    assert.equal(identity.result.value, extensionId, "The service worker must have a running execution context.");
    let navigationChecks;
    let privateNavigationChecks;
    if (fixturePolicy) {
      assert.equal(status.connected, true, "The isolated mock port must supply the test policy.");
      const dnr = await page.evaluate(() => chrome.declarativeNetRequest.getDynamicRules());
      assert.equal(dnr.length, 2, "The browser must accept both compiled Domain rules without falling back.");
      assert.equal(status.limited_subresources, false);
      const blocked = await browser.newPage();
      const visits = ["https://focusguard-smoke.invalid/", "https://focusguard-smoke.invalid/r/funny",
        "https://www.focusguard-smoke.invalid/r/funny", "https://deep.www.focusguard-smoke.invalid/a?b=c"];
      for (const url of visits) {
        await blocked.bringToFront();
        // onBeforeNavigate may replace the navigation before goto resolves.
        await blocked.goto(url, {waitUntil: "domcontentloaded", timeout: 8000}).catch(error => {
          if (!/ERR_ABORTED|ERR_BLOCKED_BY_CLIENT/.test(error.message)) throw error;
        });
        await blocked.waitForFunction(expected => location.href.startsWith(`chrome-extension://${expected}/blocked.html#`) &&
          document.getElementById("host")?.textContent === new URL(location.hash.slice(1)).hostname,
          {timeout: 8000}, extensionId).catch(async error => {
            const details = await blocked.evaluate(() => ({url: location.href, title: document.title, host: document.getElementById("host")?.textContent, detail: document.getElementById("connection")?.textContent}));
            throw new Error(`Block-page navigation failed: ${JSON.stringify(details)}; ${error.message}`);
          });
        assert.equal(await blocked.$eval("#title", element => element.textContent), "Keep your focus.");
        assert.equal(await blocked.$eval("#message", element => element.textContent), "Fixture message");
      }
      console.log("Root, path and subdomain navigation checks passed.");
      if (privateChecks) {
        const before = await page.evaluate(() => chrome.runtime.sendMessage({command: "fixture.trace"}));
        const cycles = [];
        for (let cycle = 0; cycle < 2; ++cycle) {
          const initialUrl = `about:blank#focusguard-private-${cycle}`;
          // A regular split context is not entitled to the returned private
          // window object. Observe our unique target through automation instead.
          await page.evaluate(async url => { await chrome.windows.create({incognito: true, url, state: "minimized"}); }, initialUrl);
          let privatePage;
          try {
            const privateTarget = await browser.waitForTarget(target => target.type() === "page" && target.url() === initialUrl, {timeout: 8000});
            privatePage = await privateTarget.page();
            assert.ok(privatePage, "The browser must create a real private page.");
            await privatePage.bringToFront();
            await privatePage.goto(`chrome-extension://${extensionId}/popup.html`, {waitUntil: "domcontentloaded", timeout: 8000});
            await privatePage.waitForFunction(async () => {
              const status = await chrome.runtime.sendMessage({command: "status"});
              return chrome.extension.inIncognitoContext && status.connected && status.rules_loaded;
            }, {polling: 100, timeout: 10000});
            const privateWorker = await browser.waitForTarget(target => target.type() === "service_worker" &&
              target.url() === workerTarget.url() && target.browserContext() === privateTarget.browserContext(), {timeout: 8000});
            assert.ok(privateWorker, "The browser must start a private split worker.");
            // Direct CDP attachment to a private extension worker can expose a
            // stale target on Chrome. A fixture-only runtime reply verifies the
            // worker that actually serves this private extension document.
            const privateIdentity = await privatePage.evaluate(() => chrome.runtime.sendMessage({command: "fixture.trace"}));
            assert.equal(privateIdentity.private_context, true, "Private navigation must run its own split worker.");

            // Chrome owns these rule stores. Probe them in actual separate
            // contexts so workers cannot accidentally erase each other's rules.
            const probe = {id: 900001, priority: 1, action: {type: "block"}, condition: {urlFilter: "||focusguard-rule-probe.invalid^", resourceTypes: ["image"]}};
            await page.evaluate(async rule => {
              await chrome.declarativeNetRequest.updateSessionRules({addRules: [rule]});
              await chrome.declarativeNetRequest.updateDynamicRules({addRules: [rule]});
            }, probe);
            const sharing = await privatePage.evaluate(async id => ({
              session_shared: (await chrome.declarativeNetRequest.getSessionRules()).some(rule => rule.id === id),
              dynamic_shared: (await chrome.declarativeNetRequest.getDynamicRules()).some(rule => rule.id === id)
            }), probe.id);
            assert.deepEqual(sharing, {session_shared: true, dynamic_shared: true},
              "Regular and private workers must share the browser's DNR stores.");
            await page.evaluate(async id => {
              await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds: [id]});
              await chrome.declarativeNetRequest.updateDynamicRules({removeRuleIds: [id]});
            }, probe.id);

            const privateVisits = ["https://focusguard-smoke.invalid/private", "https://www.focusguard-smoke.invalid/r/private"];
            for (const url of privateVisits) {
              await privatePage.bringToFront();
              await privatePage.goto(url, {waitUntil: "domcontentloaded", timeout: 8000}).catch(error => {
                if (!/ERR_ABORTED|ERR_BLOCKED_BY_CLIENT/.test(error.message)) throw error;
              });
              await privatePage.waitForFunction(expected => location.href === expected &&
                document.getElementById("host")?.textContent === new URL(location.hash.slice(1)).hostname,
                {polling: 100, timeout: 8000}, `chrome-extension://${extensionId}/blocked.html#${url}`);
              assert.equal(await privatePage.$eval("#title", element => element.textContent), "Keep your focus.");
              assert.equal(await privatePage.$eval("#message", element => element.textContent), "Fixture message");
              assert.equal(await privatePage.evaluate(() => chrome.extension.inIncognitoContext), true);
            }
            const privateTrace = await privatePage.evaluate(() => chrome.runtime.sendMessage({command: "fixture.trace"}));
            assert.deepEqual(privateTrace.events, [], "Private visits must not generate block telemetry.");
            cycles.push({visits: privateVisits.length, custom_message: true, private_block_reports: 0, rule_stores: sharing});
          } finally {
            if (privatePage) await privatePage.close();
          }
          // Closing a private worker must leave the regular worker ready and
          // its policy usable before another private window is opened.
          await page.bringToFront();
          const regularStatus = await page.evaluate(() => chrome.runtime.sendMessage({command: "status"}));
          assert.equal(regularStatus.connected, true);
          assert.equal(regularStatus.rules_loaded, true);
          const after = await page.evaluate(() => chrome.runtime.sendMessage({command: "fixture.trace"}));
          assert.equal(after.events.length, before.events.length, "Private visits must not be reported by the regular worker.");
        }
        privateNavigationChecks = {cycles};
        console.log("Private main-frame block pages, custom messages and telemetry privacy checks passed through two window cycles.");
      }
      await page.bringToFront();
      await page.waitForFunction(() => !document.getElementById("custom-message").disabled, {polling: 100, timeout: 8000});
      await page.$eval("#custom-message", element => { element.value = "A message saved from the companion popup."; element.dispatchEvent(new Event("input", {bubbles: true})); });
      await page.click("#save-message");
      await page.waitForFunction(() => document.getElementById("save-status").textContent === "Message saved.", {polling: 100, timeout: 8000});
      await blocked.bringToFront();
      await blocked.waitForFunction(() => document.getElementById("message").textContent === "A message saved from the companion popup.", {polling: 100, timeout: 8000});
      const trace = await page.evaluate(() => chrome.runtime.sendMessage({command: "fixture.trace"}));
      assert.deepEqual(trace.saves, [{message: "A message saved from the companion popup."}]);
      for (const url of visits) assert.ok(trace.events.some(event => event.host === new URL(url).hostname), `Missing block telemetry for ${url}`);
      await page.evaluate(() => chrome.runtime.sendMessage({command: "fixture.offline", offline: true}));
      await page.bringToFront();
      await page.waitForFunction(async () => (await chrome.runtime.sendMessage({command: "status"})).connected === false, {polling: 100, timeout: 8000});
      await blocked.bringToFront();
      await blocked.reload({waitUntil: "domcontentloaded"});
      await blocked.waitForFunction(() => /last saved focus rules remain active/.test(document.getElementById("connection").textContent), {timeout: 8000});
      assert.equal(await blocked.$eval("#host", element => element.textContent), "deep.www.focusguard-smoke.invalid");
      navigationChecks = {visits: visits.length, block_reports: trace.events.length, custom_message_saved: true, cached_policy_offline: true};
      await blocked.close();
      await page.evaluate(() => chrome.runtime.sendMessage({command: "fixture.offline", offline: false}));
      await page.bringToFront();
      await page.waitForFunction(async () => (await chrome.runtime.sendMessage({command: "status"})).connected === true, {polling: 100, timeout: 8000});
    }
    await page.waitForFunction(connected => {
      const text = document.getElementById("connection")?.textContent || "";
      return connected ? /^Connected/.test(text) : /^Offline/.test(text);
    }, {timeout: 5000}, status.connected);
    const popup = await page.evaluate(() => Object.fromEntries(["connection", "rules", "detail", "private"]
      .map(id => [id, document.getElementById(id)?.textContent || ""])));
    assert.ok(popup.rules.length > 0 && popup.detail.length > 0 && popup.private.length > 0, "The popup must render every status field.");
    if (status.connected) assert.match(popup.connection, /^Connected/);
    else {
      assert.match(popup.connection, /^Offline/, "Missing native connectivity must be explicit in the popup.");
      assert.ok(status.error, "Offline status must explain the connection error.");
    }
    assert.equal(errors.length, 0, `Unexpected browser exceptions: ${JSON.stringify(errors)}`);
    assert.equal(registrationErrors.length, 0, `Unexpected service worker registration errors: ${JSON.stringify(registrationErrors)}`);
    console.log(JSON.stringify({ok: true, browser: await browser.version(), worker: workerTarget.url(), status, popup,
      fixture_navigation: navigationChecks, private_fixture_navigation: privateNavigationChecks}, null, 2));
  }
} finally {
  if (browser) await browser.close();
  // Only remove the unique directory created by this test, after verifying its boundary.
  const resolvedRoot = await realpath(temporaryRoot);
  const resolvedRun = await realpath(runDirectory);
  const relative = path.relative(resolvedRoot, resolvedRun);
  assert.ok(relative && !relative.startsWith("..") && !path.isAbsolute(relative), "Temporary cleanup must remain inside the smoke-test directory.");
  await rm(resolvedRun, {recursive: true, force: true, maxRetries: 8, retryDelay: 150});
}
