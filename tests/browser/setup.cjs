// The Python fixture serves only local generated files. Use the runner's installed browser.
const assert = require("node:assert/strict");
const { chromium } = require("playwright-core");
const base = process.argv[2];

async function test(browser, width) {
  const context = await browser.newContext({
    viewport: { width, height: 850 },
    colorScheme: width === 320 ? "dark" : "light",
    permissions: ["clipboard-read", "clipboard-write"]
  });
  const page = await context.newPage();
  const errors = [];
  const files = [];
  page.setDefaultTimeout(7500);
  page.on("pageerror", error => errors.push(error.message));
  page.on("request", r => {
    if (r.url().startsWith(base)) files.push(new URL(r.url()).pathname);
  });
  const noOverflow = async () => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.goto(base);
  await page.locator("#order li").first().waitFor();
  assert.deepEqual(files.sort(), ["/", "/start.css", "/start.js"]);
  assert.deepEqual(await page.locator("#order strong").allTextContents(), ["VPN", "Direct", "VPN", "Direct", "VPN"]);
  await noOverflow();
  await page.locator("#catalog").click();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), "https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/catalog.json");
  await page.getByText("sing-box", {exact: true}).click();
  await page.selectOption("#profile", "compact");
  await page.uncheck("#lite");
  await page.locator(".options summary").click();
  await page.uncheck("#voice");
  await page.check("#wide");
  await page.locator("#copy-route").click();
  await page.locator("#feedback").getByText("Скопировано").waitFor();
  const route = JSON.parse(await page.evaluate(() => navigator.clipboard.readText())).route;
  assert.deepEqual(route.rule_set.map(s => s.tag),
    ["routing-direct-exceptions", "routing-core", "routing-services", "routing-registry-ip", "routing-registry-ip-cidr"]);
  assert.deepEqual(route.rules.slice(1).map(rule => rule.outbound), ["direct", "vpn", "vpn", "vpn"]);
  await page.locator("#sing summary").click();
  await noOverflow();

  await page.locator("#nav-lookup").click();
  await page.locator("#sample-result").getByText("VPN").waitFor();
  assert.equal(await page.inputValue("#lookup-profile"), "compact");
  const check = async (target, expected) => {
    await page.fill("#lookup-input", target);
    await page.press("#lookup-input", "Enter");
    const result = page.locator("#lookup-result");
    await result.filter({hasText: /Direct|VPN|Укажите домен|Не удалось/}).waitFor();
    assert.ok((await result.innerText()).includes(expected), await result.innerText());
    await noOverflow();
  };
  await check("https://example.com", "Укажите домен");
  await check("1.1.1.1", "Укажите домен");
  await check("www.example.com", "Direct");
  await check("ПРИМЕР.РФ.", "VPN");
  await page.selectOption("#lookup-profile", "smart");
  await check("www.example.com", "routing-smart");
  await check("direct.example.com", "routing-direct-exceptions");
  assert.match(await page.innerText("#lookup-result"), /routing-smart/);
  assert.ok(files.every(file => !file.includes("example.com") && !file.includes("xn--")));
  await page.goto(base + "#lookup");
  await page.reload();
  assert.equal(await page.inputValue("#lookup-profile"), "full");
  await page.route("**/domains/index.json*", async route => {
    const response = await route.fetch();
    const index = await response.json();
    index.source_sha256 = "0".repeat(64);
    await route.fulfill({json: index});
  });
  await check("example.com", "Не удалось");
  assert.doesNotMatch(await page.innerText("#lookup-result"), /Direct|VPN/);
  await page.unroute("**/domains/index.json*");
  await page.route("**/domains/e.json*", route => route.fulfill({status: 503}));
  await check("example.com", "Не удалось");
  assert.doesNotMatch(await page.innerText("#lookup-result"), /Direct/);
  await page.unroute("**/domains/e.json*");
  // An older edge response can have exactly the right counts but different names.
  await page.route("**/domains/e.json*", route => route.fulfill({
    json: {version: 3, rules: [{domain: [], domain_suffix: ["expired.com"]}]}
  }));
  await check("example.com", "Не удалось");
  assert.doesNotMatch(await page.innerText("#lookup-result"), /Direct|VPN/);
  await page.unroute("**/domains/e.json*");
  await check("example.com", "VPN");
  for (const hash of ["overview", "networks", "validation", "changes", "probes", "sources"]) {
    await page.goto(base + "#" + hash);
    await page.waitForURL(base + "report.html#" + hash);
  }
  await page.goto(base + "monitoring.html");
  assert.match(await page.innerText("main"), /ru-direct Lite/);
  assert.match(await page.innerText("main"), /Проверено/);
  await page.locator("summary").first().click();
  assert.equal(await page.innerText("code"), "a".repeat(64));
  await noOverflow();
  assert.deepEqual(errors, []);
  await context.close();
}

async function main() {
  const browser = await chromium.launch(process.env.CHROME_BIN ? {executablePath: process.env.CHROME_BIN} : {channel: "chrome"});
  try {
    for (const width of [320, 390, 1280]) await test(browser, width);
  } finally {
    await browser.close();
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
