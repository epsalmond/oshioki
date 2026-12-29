// Run after npm ci --prefix server/web and an export via scripts/prototype.
import { strict as assert } from "node:assert";
import { createRequire } from "node:module";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const playwright = createRequire(new URL("../server/web/package.json", import.meta.url))("playwright");
const engine = process.env.OSHIOKI_BROWSER_ENGINE ?? "chromium";
assert(["chromium", "firefox", "webkit"].includes(engine), "choose chromium, firefox or webkit");
const theme = process.env.OSHIOKI_BROWSER_THEME ?? "default";
const viewportsByTheme = {
  default: [[390, 844, "light"], [320, 640, "dark"], [1024, 768, "light"]],
  dark: [[320, 640, "dark"], [390, 844, "dark"], [1024, 768, "dark"]],
  light: [[320, 640, "light"], [390, 844, "light"], [1024, 768, "light"]],
};
assert(
  ["default", "dark", "light"].includes(theme),
  `invalid OSHIOKI_BROWSER_THEME=${JSON.stringify(theme)}: choose default, dark or light`
);
const viewports = viewportsByTheme[theme];
const [file, output] = process.argv.slice(2);
assert(file, "usage: node scripts/test-browser-prototype.mjs FILE [SCREENSHOT_DIR]");
if (output) await mkdir(output, { recursive: true });
const browser = await playwright[engine].launch();
try {
  for (const [width, height, colorScheme] of viewports) {
    const page = await browser.newPage({ viewport: { width, height }, colorScheme, locale: "en-US" });
    page.setDefaultTimeout(18000);
    const failures = [];
    page.on("request", request => {
      if (/^https?:/.test(request.url())) failures.push(request.url());
    });
    page.on("pageerror", error => failures.push(error.message));
    page.on("console", message => { if (message.type() === "error") failures.push(message.text()); });
    await page.goto(pathToFileURL(file).href);
    const scenario = page.getByRole("combobox");
    const shot = async name => {
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + " overflowed");
      if (output) await page.locator("main").screenshot({ path: join(output, name + "-" + width + ".png") });
    };
    assert.equal(await page.locator("#pending a").count(), 4);
    await shot("inbox");
    for (const [name, button] of [["request", "approve"], ["auth", "authenticate"], ["tool", "deny"], ["uac", "approve"]]) {
      await page.locator("#pending a").first().click();
      await shot(name);
      if (name === "request") {
        assert(await page.locator("#command-icon").isVisible());
        assert(await page.locator("#edit-icon").isHidden());
        await page.locator("summary").click();
        assert.match(await page.locator("#env").innerText(), /C.UTF-8/);
        assert.match(await page.locator("#title").innerText(), /Run as administrator on build/);
      }
      if (name === "auth") assert.match(await page.locator("#warning").innerText(), /partial command/);
      if (name === "uac") {
        assert(await page.locator("#shield-icon").isVisible());
        assert(await page.locator("#warn-shield-icon").isHidden());
        assert.match(await page.locator("#title").innerText(), /Approve Windows UAC on workstation-01/);
        assert.match(await page.locator("#uac-publisher").innerText(), /Verified: Example Software Corp\./);
        assert.match(await page.locator("#uac-target").innerText(), /Executable: C:\\Program Files\\Example\\ExampleSetup-2\.4\.exe/);
        assert.match(await page.locator("#uac-target").innerText(), /Command line: "C:\\Program Files\\Example\\ExampleSetup-2\.4\.exe" \/install \/norestart/);
        await page.locator("summary").click();
        assert.match(await page.locator("#uac-technical").innerText(), /UAC trust state: Trusted/);
        assert.match(await page.locator("#uac-technical").innerText(), /SHA-256:/);
      }
      await page.locator("#" + button).click();
      assert(await page.locator("#actions").isHidden());
      await page.locator(".brand").click();
    }
    assert.equal(await page.locator("#pending a").count(), 0);
    await page.locator("#refresh").click();
    assert.equal(await page.locator("#pending a").count(), 4);
    await page.locator("#add").click();
    assert(await page.locator("#enrollment-url").isVisible());
    await scenario.selectOption("sudoedit");
    await shot("sudoedit");
    assert(await page.locator("#edit-icon").isVisible());
    assert(await page.locator("#command-icon").isHidden());
    assert.match(await page.locator("#title").innerText(), /Edit file as root on build/);
    assert.match(await page.locator("#warning").innerText(), /read-only viewer grants full write access/);
    assert.match(await page.locator("#command-label").innerText(), /File to write as root/);
    assert.match(await page.locator("#argv").innerText(), /\/etc\/sudoers/);
    assert.match(await page.locator("#editor-label").innerText(), /Editor \(as alex\)/);
    assert.match(await page.locator("#editor").innerText(), /\/usr\/bin\/less/);
    assert.match(await page.locator("#signature-scope").innerText(), /Signs only this file edit\./);
    await scenario.selectOption("sudoedit-multi");
    await shot("sudoedit-multi");
    assert(await page.locator("#edit-icon").isVisible());
    assert(await page.locator("#command-icon").isHidden());
    assert.match(await page.locator("#title").innerText(), /Edit 2 files as UID 33 on web-01/);
    assert.match(await page.locator("#warning").innerText(), /Writes back as UID 33/);
    assert.match(await page.locator("#command-label").innerText(), /Files to write as UID 33/);
    assert.match(await page.locator("#argv").innerText(), /app\.conf/);
    assert.match(await page.locator("#argv").innerText(), /tls\.conf/);
    assert.match(await page.locator("#execution").innerText(), /GID: 33/);
    assert.match(await page.locator("#execution").innerText(), /Follows symbolic links/);
    assert.match(await page.locator("#editor").innerText(), /\/usr\/bin\/vim -u NONE/);
    assert.match(await page.locator("#signature-scope").innerText(), /Signs only editing these 2 files\./);
    await scenario.selectOption("uac-unsigned-internet");
    await shot("uac-unsigned-internet");
    assert(await page.locator("#warn-shield-icon").isVisible());
    assert(await page.locator("#shield-icon").isHidden());
    assert.match(await page.locator("#warning").innerText(), /Unsigned application/);
    assert.match(await page.locator("#warning").innerText(), /Windows marked this UAC prompt untrusted/);
    assert.match(await page.locator("#warning").innerText(), /Downloaded from the Internet/);
    assert.match(await page.locator("#uac-publisher").innerText(), /Unsigned/);
    assert.match(await page.locator("#uac-origin").innerText(), /Internet \(Zone 3\)/);
    assert.match(await page.locator("#uac-target").innerText(), /Executable: C:\\Users\\alex\\Downloads\\helper-setup\.exe/);
    assert.match(await page.locator("#uac-target").innerText(), /Command line: "C:\\Users\\alex\\Downloads\\helper-setup\.exe" --elevate/);
    await page.locator("summary").click();
    assert.match(await page.locator("#uac-technical").innerText(), /UAC trust state: Untrusted/);
    assert.match(await page.locator("#uac-technical").innerText(), /https:\/\/downloads\.example\/releases\/helper-setup\.exe/);
    await scenario.selectOption("uac-com");
    await shot("uac-com");
    assert(await page.locator("#shield-icon").isVisible());
    assert.match(await page.locator("#uac-target").innerText(), /\{3E5FC7F9-9A51-4367-9063-A120244FBEC7\}/);
    assert.match(await page.locator("#uac-application").innerText(), /Network Configuration Manager/);
    assert.match(await page.locator("#uac-origin").innerText(), /COM elevation/);
    await scenario.selectOption("setup");
    await shot("setup");
    await page.locator("#continue-enrollment").click();
    await shot("enroll");
    await page.locator("#enroll").click();
    await page.locator("#enable-notifications").click();
    assert.match(await page.locator("#push-server").innerText(), /2 of 2/);
    assert.deepEqual(failures, []);
    await page.close();
  }
} finally { await browser.close(); }
console.log(`Offline ${engine} prototype passed at 320, 390 and 1024 pixels.`);
