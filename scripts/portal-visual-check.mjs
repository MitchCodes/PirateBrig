// Synthetic browser audit. Run with the Vite dev server on 127.0.0.1:5175.
// Node 22+ and Chrome/Edge. Uses an isolated profile, never the user's browser.
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
const output = path.resolve(".taste-skill/portal-audit");
fs.mkdirSync(output, { recursive: true });
const chrome = [process.env.CHROME_PATH, "C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "/usr/bin/chromium"].find(p => p && fs.existsSync(p));
if (!chrome) throw new Error("Set CHROME_PATH to Chrome or Edge");
const profile = fs.mkdtempSync(path.join(output, "profile-"));
const proc = spawn(chrome, ["--headless=new", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: "ignore", windowsHide: true });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const report = { checks: [], errors: [] };
let ws;
try {
  const portFile = path.join(profile, "DevToolsActivePort");
  for (let i = 0; !fs.existsSync(portFile) && i < 100; i++) await sleep(100);
  const port = Number(fs.readFileSync(portFile, "utf8").split("\n")[0]);
  const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT" })).json();
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let seq = 0; const pending = new Map();
  ws.onmessage = event => { const message = JSON.parse(event.data); if (message.id) { const p = pending.get(message.id); if (p) { pending.delete(message.id); message.error ? p.reject(message.error) : p.resolve(message.result); } } else if (message.method === "Runtime.exceptionThrown") report.errors.push(message.params.exceptionDetails.text + ": " + (message.params.exceptionDetails.exception?.description ?? "")); };
  const send = (method, params = {}) => new Promise((resolve, reject) => { const id = ++seq; pending.set(id, { resolve, reject: e => reject(new Error(method + ": " + e.message)) }); ws.send(JSON.stringify({ id, method, params })); });
  const ev = async expression => { const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
  await send("Page.enable"); await send("Runtime.enable");
  const shot = async name => { const r = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false }); fs.writeFileSync(path.join(output, name + ".png"), Buffer.from(r.data, "base64")); };
  const check = async name => {
    const data = await ev(`({ heading: document.querySelector('h1')?.textContent ?? document.querySelector('.gate h2')?.textContent, width: innerWidth, scrollWidth: document.documentElement.scrollWidth, theme: document.documentElement.dataset.theme, controlsWithoutNames: [...document.querySelectorAll('button, input, select, textarea')].filter(e => e.getBoundingClientRect().width && !e.closest('[hidden],[inert]') && !e.textContent.trim() && !e.getAttribute('aria-label') && !e.closest('label') && !e.id).length })`);
    report.checks.push({ name, ...data });
    if (data.scrollWidth > data.width + 1) report.errors.push(`${name}: horizontal page overflow ${data.scrollWidth}/${data.width}`);
    await shot(name);
  };
  const navigate = async (route, scenario = "default") => {
    await send("Page.navigate", { url: `http://127.0.0.1:5175/?preview=${scenario}#/${route}` });
    await sleep(300);
    await send("Page.reload", { ignoreCache: true });
    for (let i = 0; i < 80; i++) { await sleep(100); try { if (await ev(`!!document.querySelector('main h1, .gate h2')`)) break; } catch { /* navigation changes execution contexts */ } }
    await sleep(200);
    await ev("scrollTo(0,0)");
  };
  const click = text => ev(`(() => { const e = [...document.querySelectorAll('button')].sort((a,b) => Number(b.getAttribute('role') === 'tab') - Number(a.getAttribute('role') === 'tab')).find(e => e.textContent.trim() === ${JSON.stringify(text)}); if (!e) throw Error('Button missing'); e.click(); })()`);
  const routes = ["overview", "connections", "connections/new", "connections/build-host", "clients", "clients/connect", "approvals", "approvals/channels", "hosts", "credentials", "access", "audit", "schedules", "settings"];
  for (const width of [1440, 1024, 820, 768, 390, 320]) {
    await send("Emulation.setDeviceMetricsOverride", { width, height: width === 1440 ? 900 : width <= 390 ? 844 : 1024, deviceScaleFactor: 1, mobile: false });
    for (const route of routes) { await navigate(route); await check(`${width}-${route.replaceAll("/", "-")}`); }
    for (const scenario of ["login", "bootstrap", "tamper", "empty", "error", "loading"]) { await navigate("connections", scenario); await check(`${width}-${scenario}`); }
    await navigate("connections/new");
    await ev(`document.querySelector('.types button').click()`); await sleep(100); await check(`${width}-ssh-host`);
    await ev(`(() => { const set = (label, value) => { const e = document.querySelector('[aria-label="' + label + '"]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,value); e.dispatchEvent(new Event('input', { bubbles:true })); }; set('Name','Preview host'); set('IP address','192.0.2.20'); set('User on the host','brig'); set('Host key fingerprint','SHA256:' + 'F'.repeat(43)); })()`); await sleep(100);
    await click("Continue"); await sleep(100); await check(`${width}-ssh-authentication`);
    await click("Continue"); await sleep(100); await check(`${width}-ssh-access`);
    await click("Continue"); await sleep(100); await check(`${width}-ssh-review`);
    await navigate("connections/build-host"); await click("Test"); await sleep(200); await check(`${width}-test-failure`);
    for (const tab of ["Permissions", "Settings", "Activity", "Rule tester"]) { await click(tab); await sleep(200); await check(`${width}-detail-${tab.replaceAll(" ", "-")}`); }
    await navigate("connections");
    if (width <= 860) { await ev(`document.querySelector('[aria-label="Menu"]').click()`); await sleep(200); await check(`${width}-navigation`); await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" }); await sleep(100); }
    await ev(`localStorage.setItem('piratebrig.theme','light')`); await navigate("overview"); await check(`${width}-light-overview`);
    await ev(`localStorage.setItem('piratebrig.theme','dark')`);
    console.log(`Checked ${width}px`);
  }
  fs.writeFileSync(path.join(output, "report.json"), JSON.stringify(report, null, 2));
  console.log(`${report.checks.length} rendered states; ${report.errors.length} errors`);
  if (report.errors.length) { console.log(report.errors.join("\n")); process.exitCode = 1; }
} finally { ws?.close(); proc.kill(); }
