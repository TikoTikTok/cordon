// Records one real session of Cordon for the README film, and the README stills.
//
//   node docs/media/film/record.mjs [--out <file.mp4>] [--slow 2] [--probe] [--port 7911] [--exe cordon.exe]
//
// Run it from the repository root after `go build -o cordon.exe .`. Needs ffmpeg on PATH, Chrome, and
// puppeteer-core, which comes with the HyperFrames CLI (npm i -g hyperframes).
// CHROME_PATH and PUPPETEER_CORE_DIR override where Chrome and puppeteer-core are looked for.
//
// What it does:
//   1. starts `cordon.exe -dry-run -headless` with a fresh data folder (film/assets/data): dry-run makes no
//      system changes, and its rule engine judges the simulated traffic with the real firewall rules;
//   2. creates the Lab network through the API, the same call the New network button makes, and starts it;
//   3. joins four clients with real DHCP exchanges against Cordon's DHCP server (127.0.0.1:6767 in dry-run);
//   4. opens the interface in headless Chrome and, with real mouse and keyboard input sent through the DevTools
//      protocol, opens the uplink, turns on the "Web out" rule, saves, watches the Traffic page, filters the
//      packets, and opens one in the inspector.
//
// --probe runs the same session without recording and saves stills of each moment to qa/ (2880 x 1800).
//
// Slow motion: the page's clocks, timers and animations run SLOW times slower than real time and the footage is
// written SLOW times faster, so a 2880x1800 capture that manages only a few frames a second still gives every
// frame of 30. Cordon itself runs at normal speed, so its traffic plays SLOW times faster than real time.
// The pointer is not in the frames (headless Chrome draws none): its path and clicks go to a JSON log.
import { execSync, spawn } from 'node:child_process';
import dgram from 'node:dgram';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const puppeteerFrom = process.env.PUPPETEER_CORE_DIR ?? join(execSync('npm root -g', { encoding: 'utf8' }).trim(), 'hyperframes');
const puppeteer = createRequire(join(puppeteerFrom, 'package.json'))('puppeteer-core');

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : fallback;
};
const flag = (name) => process.argv.includes(`--${name}`);

const W = 1440;
const H = 900;
const DSF = 2;
const SLOW = Number(arg('slow', 2));
const FPS = 30;
const probe = flag('probe');
const PORT = Number(arg('port', 7911));
const EXE = resolve(arg('exe', 'cordon.exe'));
const out = arg('out', join(here, 'assets', 'take.mp4'));
const DATA = join(here, 'assets', 'data');
mkdirSync(dirname(out), { recursive: true });
mkdirSync(join(here, 'qa'), { recursive: true });

const rawSleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Sleep in footage time. */
const sleep = (ms) => rawSleep(ms * SLOW);

// ---- Cordon, in dry-run, with a fresh data folder ----
rmSync(DATA, { recursive: true, force: true });
mkdirSync(DATA, { recursive: true });
const cordon = spawn(EXE, ['-dry-run', '-headless', '-no-elevate', '-port', String(PORT), '-data', DATA], { stdio: 'ignore' });
process.on('exit', () => cordon.kill());
const base = `http://127.0.0.1:${PORT}`;
let token = '';
for (let i = 0; i < 100 && !token; i++) {
  await rawSleep(150);
  try {
    token = /name="cordon-token" content="([0-9a-f]+)"/.exec(await (await fetch(base + '/')).text())?.[1] ?? '';
  } catch {
    // not up yet
  }
}
if (!token) {
  console.error('Cordon did not start on ' + base);
  cordon.kill();
  process.exit(1);
}
const api = async (method, path, body) => {
  const r = await fetch(base + path, { method, headers: { 'X-Cordon-Token': token, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${await r.text()}`);
  return r.status === 204 ? null : r.json();
};

// The first start creates a default network; use it (or create one, as the New network button does).
const st0 = await api('GET', '/api/state');
const net = st0.networks.length ? st0.networks[0].config : await api('POST', '/api/networks');
for (const n of st0.networks.slice(1)) await api('DELETE', `/api/networks/${n.config.id}`);
Object.assign(net, { name: 'Lab network', enabled: true, adapter: 'VMware Network Adapter VMnet1', hostIP: '10.77.0.1', prefix: 24 });
net.uplink.enabled = false;
net.dhcp.poolStart = '10.77.0.100';
net.dhcp.poolEnd = '10.77.0.200';
net.dhcp.domain = 'lab';
net.devices = [
  { mac: '00:0c:29:4a:10:01', name: 'kali-vm', ip: '', blocked: false, note: 'pentest box' },
  { mac: '00:0c:29:4a:10:02', name: 'win11-lab', ip: '', blocked: false, note: '' },
];
await api('PUT', `/api/networks/${net.id}`, net);
console.log(`network ${net.id} started on ${base}`);

// ---- four clients join with real DHCP exchanges ----
function dhcpMsg(type, mac, xid, host, want, server) {
  const b = Buffer.alloc(300);
  b[0] = 1; b[1] = 1; b[2] = 6;
  b.writeUInt32BE(xid, 4);
  b.writeUInt16BE(0x8000, 10);
  mac.split(':').forEach((h, i) => (b[28 + i] = parseInt(h, 16)));
  b.writeUInt32BE(0x63825363, 236);
  let o = 240;
  const opt = (code, data) => { b[o++] = code; b[o++] = data.length; Buffer.from(data).copy(b, o); o += data.length; };
  opt(53, [type]);
  opt(61, [1, ...mac.split(':').map((h) => parseInt(h, 16))]);
  opt(12, Buffer.from(host));
  if (want) opt(50, want.split('.').map(Number));
  if (server) opt(54, server);
  opt(55, [1, 3, 6, 15]);
  b[o++] = 255;
  return b.subarray(0, Math.max(o, 244));
}
function optOf(b, code) {
  for (let o = 240; o < b.length && b[o] !== 255;) {
    if (b[o] === 0) { o++; continue; }
    if (b[o] === code) return b.subarray(o + 2, o + 2 + b[o + 1]);
    o += 2 + b[o + 1];
  }
}
async function join_(mac, host) {
  const s = dgram.createSocket('udp4');
  await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const ask = (msg) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error('no DHCP answer for ' + host)), 3000);
    s.once('message', (m) => { clearTimeout(t); res(m); });
    s.send(msg, 6767, '127.0.0.1');
  });
  const xid = (Math.random() * 2 ** 32) >>> 0;
  const offer = await ask(dhcpMsg(1, mac, xid, host));
  const ip = [...offer.subarray(16, 20)].join('.');
  const ack = await ask(dhcpMsg(3, mac, xid, host, ip, [...optOf(offer, 54)]));
  s.close();
  console.log(`dhcp: ${host} ${mac} -> ${[...ack.subarray(16, 20)].join('.')} (${optOf(ack, 53)[0] === 5 ? 'ACK' : 'NAK'})`);
}
await rawSleep(1500);
for (const [mac, host] of [['00:0c:29:4a:10:01', 'kali-vm'], ['00:0c:29:4a:10:02', 'win11-lab'], ['b8:27:eb:3c:51:07', 'raspberrypi'], ['52:54:00:9e:22:4d', 'ubuntu-srv']]) {
  await join_(mac, host);
}
// Let traffic build up so the charts have a history.
await rawSleep(Number(arg('warm', 25)) * 1000);

// ---- the browser ----
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME_PATH ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe',
  headless: true,
  args: [`--window-size=${W},${H}`, '--hide-scrollbars', '--force-color-profile=srgb', `--force-device-scale-factor=${DSF}`],
  defaultViewport: { width: W, height: H, deviceScaleFactor: 0 },
});
const page = await browser.newPage();
await page.evaluateOnNewDocument((k) => {
  const realNow = performance.now.bind(performance);
  const realDate = Date.now.bind(Date);
  const p0 = realNow();
  const d0 = realDate();
  const slow = (t) => p0 + (t - p0) / k;
  performance.now = () => slow(realNow());
  Date.now = () => Math.round(d0 + (realDate() - d0) / k);
  const st = window.setTimeout;
  const si = window.setInterval;
  const raf = window.requestAnimationFrame;
  window.setTimeout = (fn, ms = 0, ...rest) => st(fn, ms * k, ...rest);
  window.setInterval = (fn, ms = 0, ...rest) => si(fn, ms * k, ...rest);
  window.requestAnimationFrame = (cb) => raf((t) => cb(slow(t)));
  localStorage.setItem('cordon.hex', '1');
}, SLOW);
await page.goto(base + '/#overview', { waitUntil: 'load' });
const cdp = await page.createCDPSession();
await cdp.send('Animation.enable');
await cdp.send('Animation.setPlaybackRate', { playbackRate: 1 / SLOW });
await rawSleep(2500 * SLOW);

// ---- the log ----
let t0 = 0;
const events = [];
const at = () => Number(((Date.now() - t0) / 1000 / SLOW).toFixed(3));
const mark = (name, data = {}) => {
  events.push({ t: at(), name, ...data });
  console.log(`${at().toFixed(2).padStart(6)}  ${name} ${Object.keys(data).length ? JSON.stringify(data) : ''}`);
};
const shot = async (name) => {
  if (probe) {
    await rawSleep(400 * SLOW);
    await page.screenshot({ path: join(here, 'qa', `probe-${name}.png`) });
    mark('still', { name });
  }
};

// ---- finding things ----
async function box(selector, { timeout = 6000, text } = {}) {
  const until = Date.now() + timeout * SLOW;
  for (;;) {
    const b = await page.evaluate((sel, text) => {
      const els = [...document.querySelectorAll(sel)].filter((e) => !text || e.textContent.includes(text));
      const el = els.find((e) => e.getBoundingClientRect().width > 0);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) };
    }, selector, text ?? '');
    if (b) return b;
    if (Date.now() > until) {
      await page.screenshot({ path: join(here, 'qa', `fail-${Date.now()}.png`) });
      throw new Error(`nothing on screen matches ${selector}${text ? ` with "${text}"` : ''}`);
    }
    await rawSleep(80);
  }
}

// ---- the person's pointer: real mouse input ----
const mouse = { x: W - 40, y: H - 40 };
const ease = (k) => (k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2);
async function glide(to, ms = 700) {
  const from = { ...mouse };
  mark('pointer.move', { from: { x: Math.round(from.x), y: Math.round(from.y) }, to: { x: Math.round(to.x), y: Math.round(to.y) }, ms });
  const started = Date.now();
  for (;;) {
    const k = Math.min(1, (Date.now() - started) / (ms * SLOW));
    mouse.x = from.x + (to.x - from.x) * ease(k);
    mouse.y = from.y + (to.y - from.y) * ease(k);
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: mouse.x, y: mouse.y });
    if (k >= 1) break;
    await rawSleep(12);
  }
}
async function press(label) {
  mark('pointer.click', { label, x: Math.round(mouse.x), y: Math.round(mouse.y) });
  await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: mouse.x, y: mouse.y, button: 'left', clickCount: 1 });
  await sleep(70);
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: mouse.x, y: mouse.y, button: 'left', clickCount: 1 });
}
const centre = (b) => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 });
async function click(selector, label, opts = {}) {
  const b = await box(selector, opts);
  await glide(centre(b), opts.ms ?? 700);
  await sleep(120);
  await press(label);
  mark('box', { label, ...b });
}
/** Scrolls the page smoothly until the element sits near the top of the window, below the header. */
async function scrollTo(selector, top = 130) {
  const b = await box(selector);
  mark('scroll', { selector, dy: b.y - top });
  await page.evaluate((sel, top) => {
    const el = document.querySelector(sel);
    let p = el.parentElement;
    while (p && p !== document.body && !(p.scrollHeight > p.clientHeight && /(auto|scroll)/.test(getComputedStyle(p).overflowY))) p = p.parentElement;
    const sc = p && p !== document.body ? p : document.scrollingElement;
    sc.scrollBy({ top: el.getBoundingClientRect().top - top, behavior: 'smooth' });
  }, selector, top);
  await sleep(1400);
}
async function type(text) {
  mark('keys', { text });
  for (const ch of text) {
    await page.keyboard.type(ch);
    await sleep(85);
  }
}

// ---- the recording: screencast frames, re-timed to a constant frame rate, into ffmpeg ----
let ffmpeg;
let ticker;
const queue = [];
let last;
let written = 0;
async function startRecording() {
  ffmpeg = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', String(FPS), '-c:v', 'mjpeg', '-i', '-',
    '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '14', '-pix_fmt', 'yuv420p', '-g', String(FPS), '-movflags', '+faststart', out],
  { stdio: ['pipe', 'inherit', 'inherit'] });
  cdp.on('Page.screencastFrame', (frame) => {
    queue.push({ ts: frame.metadata.timestamp * 1000, buf: Buffer.from(frame.data, 'base64') });
    cdp.send('Page.screencastFrameAck', { sessionId: frame.sessionId }).catch(() => {});
  });
  await cdp.send('Page.startScreencast', { format: 'jpeg', quality: 92, maxWidth: W * DSF, maxHeight: H * DSF, everyNthFrame: 1 });
  while (queue.length === 0) await rawSleep(10);
  t0 = Date.now();
  const lag = 250;
  ticker = setInterval(() => {
    const upTo = Math.floor(((Date.now() - lag - t0) * FPS) / 1000 / SLOW);
    while (written <= upTo) {
      const due = t0 + (written * 1000 * SLOW) / FPS;
      while (queue.length && queue[0].ts <= due) last = queue.shift();
      if (!last) last = queue[0];
      ffmpeg.stdin.write(last.buf);
      written++;
    }
  }, 10);
}
async function stopRecording() {
  await rawSleep(600);
  clearInterval(ticker);
  await cdp.send('Page.stopScreencast');
  ffmpeg.stdin.end();
  await new Promise((r) => ffmpeg.on('close', r));
}

// ---- the take ----
if (!probe) await startRecording();
else t0 = Date.now();
mark('start', { w: W, h: H, dsf: DSF, fps: FPS, slow: SLOW });
try {
  // 1. The overview: four clients, this PC, and the outside unreachable.
  await sleep(2600);
  await shot('overview');

  // 2. Open the uplink. Cordon asks first.
  await click('[data-act="uplink"]', 'Network out');
  await box('#modal-root .btn.danger');
  await sleep(1300);
  await shot('uplink-confirm');
  await click('#modal-root .btn.danger', 'Open the uplink', { ms: 600 });
  await sleep(2200);
  await shot('overview-open');

  // 3. The firewall: turn on "Web out" and save.
  await click('a[href="#firewall"]', 'Firewall');
  await sleep(1600);
  const sw = await page.evaluate(() => {
    const row = [...document.querySelectorAll('tr')].find((r) => r.textContent.includes('Web out'));
    const s = row?.querySelector('.switch');
    const r = s?.getBoundingClientRect();
    return r && { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) };
  });
  await glide(centre(sw), 400);
  await sleep(100);
  await press('Web out on');
  mark('box', { label: 'Web out on', ...sw });
  await sleep(900);
  await click('[data-act="save"]', 'Save');
  await sleep(2600);
  await shot('firewall');

  // 4. The traffic page.
  await click('a[href="#traffic"]', 'Traffic');
  await sleep(3200);
  await shot('traffic');

  // 5. Filter the packets and open one.
  await scrollTo('#tr-pf', 150);
  await click('#tr-pf', 'Packet filter');
  await type('json');
  await sleep(1800);
  await shot('traffic-filter');
  // The list is live and newest-first: pause it, as a person would, so the row stays put.
  await click('[data-act="tr-pause"]', 'Pause', { ms: 600 });
  await sleep(900);
  await click('[data-act="tr-pkt"]', 'A packet', { text: 'HTTP' });
  await sleep(2400);
  await shot('inspector-packet');

  // 6. The connection: the HTTP exchange rebuilt, the JSON body as a tree.
  await click('[data-act="in-tab"][data-v="conn"]', 'Connection');
  await sleep(3400);
  await shot('inspector-connection');
  await sleep(1200);
  mark('end');
} finally {
  if (!probe) await stopRecording();
  writeFileSync(probe ? join(here, 'qa', 'probe.json') : out.replace(/\.mp4$/, '.json'), JSON.stringify({ w: W, h: H, dsf: DSF, fps: FPS, slow: SLOW, events }, null, 1));
  await browser.close();
  cordon.kill();
}
console.log(probe ? 'stills in ' + join(here, 'qa') : `footage ${out} (${(written / FPS).toFixed(1)} s)`);
