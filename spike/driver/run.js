// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

// Replay spike driver (docs/PLAN.md step 0b).
//
// For each site in corpus.json: record it through `fv-spike record`, then
// open it again through `fv-spike replay`: now, 30 days later (browser
// clock moved ahead), and 30 days later with --freeze,
// with name resolution disabled in the browser, and compare screenshot and
// text with the recorded visit.
//
// usage: node run.js OUTDIR [site-id ...]

'use strict';
const { chromium } = require('playwright');
const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const path = require('path');
const crypto = require('crypto');
const { PNG } = require('pngjs');
const pixelmatch = require('pixelmatch').default || require('pixelmatch');

const SPIKE = path.join(__dirname, '..', 'proxy', 'target', 'release', 'fv-spike');
const CORPUS = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'corpus.json')));
const PORT = 8901;
const VIEW = { width: 1280, height: 900 };
// Offline browser: it may only talk to the proxy and cannot resolve names.
const OFFLINE_ARGS = ['--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1'];

const mv = (a, b) => { if (fs.existsSync(a)) fs.renameSync(a, b); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitPort(port) {
  for (let i = 0; i < 100; i++) {
    const ok = await new Promise((res) => {
      const s = net.connect(port, '127.0.0.1', () => { s.end(); res(true); });
      s.on('error', () => res(false));
    });
    if (ok) return;
    await sleep(100);
  }
  throw new Error('proxy did not start');
}

async function withProxy(args, fn) {
  const p = spawn(SPIKE, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  let err = '';
  p.stderr.on('data', (d) => { err += d; });
  try {
    await waitPort(PORT);
    return await fn();
  } finally {
    p.kill('SIGTERM');
    await new Promise((r) => { p.on('exit', r); setTimeout(r, 5000); });
    if (err.length) fs.appendFileSync(path.join(args[1], `proxy-${args[0]}.log`), err);
  }
}

async function visit(offline, site, shot, clockOffsetMs = 0, dpr = 1) {
  const browser = await chromium.launch({ args: offline ? OFFLINE_ARGS : [] });
  const ctx = await browser.newContext({
    proxy: { server: `http://127.0.0.1:${PORT}` },
    ignoreHTTPSErrors: true,
    viewport: dpr === 1 ? VIEW : { width: 1440, height: 900 },
    deviceScaleFactor: dpr,
    serviceWorkers: 'block',
    locale: 'en-GB',
    timezoneId: 'Europe/Brussels',
  });
  if (clockOffsetMs) {
    // Replay "later": the browser clock runs this far ahead of real time.
    await ctx.addInitScript((off) => {
      const D = Date;
      class S extends D {
        constructor(...a) { if (a.length) super(...a); else super(D.now() + off); }
        static now() { return D.now() + off; }
      }
      window.Date = S;
    }, clockOffsetMs);
  }
  const page = await ctx.newPage();
  const st = { requests: 0, failed: 0, misses: 0, errors: [] };
  page.on('request', () => st.requests++);
  page.on('requestfailed', () => st.failed++);
  page.on('response', (r) => { if (r.headers()['x-spike-miss']) st.misses++; });
  page.on('pageerror', (e) => st.errors.push(String(e).slice(0, 160)));
  const t0 = Date.now();
  try {
    const r = await page.goto(site.url, { waitUntil: 'load', timeout: 45000 });
    st.mainStatus = r ? r.status() : null;
  } catch (e) {
    st.navError = String(e).split('\n')[0].slice(0, 200);
  }
  try { await page.waitForLoadState('networkidle', { timeout: 10000 }); } catch {}
  for (let i = 0; i < 8; i++) { await page.mouse.wheel(0, 900); await sleep(400); }
  await sleep(1500);
  await page.evaluate(() => window.scrollTo(0, 0)).catch(() => {});
  await sleep(1000);
  st.loadMs = Date.now() - t0;
  await page.screenshot({ path: shot }).catch((e) => { st.shotError = String(e).slice(0, 120); });
  st.text = await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => '');
  st.title = await page.title().catch(() => '');
  st.fetch = {};
  for (const u of site.fetch || []) {
    try {
      const r = await ctx.request.get(u, { timeout: 60000 });
      const b = await r.body();
      st.fetch[u] = { status: r.status(), sha: crypto.createHash('sha256').update(b).digest('hex'), size: b.length };
    } catch (e) {
      st.fetch[u] = { error: String(e).slice(0, 120) };
    }
  }
  await browser.close();
  return st;
}

function pixelDiff(a, b) {
  try {
    const A = PNG.sync.read(fs.readFileSync(a));
    const B = PNG.sync.read(fs.readFileSync(b));
    if (A.width !== B.width || A.height !== B.height) return 1;
    const n = pixelmatch(A.data, B.data, null, A.width, A.height, { threshold: 0.1 });
    return n / (A.width * A.height);
  } catch {
    return 1;
  }
}

function textSim(a, b) {
  const words = (s) => s.toLowerCase().split(/\s+/).filter(Boolean);
  const wa = words(a), wb = words(b);
  if (!wa.length && !wb.length) return 1;
  const m = new Map();
  for (const w of wa) m.set(w, (m.get(w) || 0) + 1);
  let common = 0;
  for (const w of wb) { const c = m.get(w) || 0; if (c > 0) { common++; m.set(w, c - 1); } }
  return (2 * common) / (wa.length + wb.length);
}

function tiers(file) {
  const out = {}, missHosts = {};
  let leaks = 0;
  if (!fs.existsSync(file)) return { tiers: out, missHosts, leaks };
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line) continue;
    const e = JSON.parse(line);
    if (e.event && e.event.startsWith('LEAK')) leaks++;
    if (!e.tier) continue;
    out[e.tier] = (out[e.tier] || 0) + 1;
    if (e.tier === 'miss') {
      let h = '?';
      try { h = new URL(e.url).host; } catch {}
      missHosts[h] = (missHosts[h] || 0) + 1;
    }
  }
  return { tiers: out, missHosts, leaks };
}

function verdict(text, pix, rec) {
  // The first response may be a 403 challenge that the page then solves,
  // so only the final title counts.
  if (/just a moment|attention required|access denied|are you a robot/i.test(rec.title)) return 'bot-wall';
  if (rec.navError || !rec.text || rec.text.length < 50) return 'record-failed';
  if (text >= 0.95 && pix <= 0.05) return 'pass';
  if (text >= 0.8) return 'partial';
  return 'fail';
}

function recordLog(file) {
  const ev = {};
  if (!fs.existsSync(file)) return ev;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line) continue;
    const e = JSON.parse(line);
    if (e.event) ev[e.event] = (ev[e.event] || 0) + 1;
  }
  return ev;
}

async function runSite(out, site) {
  const dir = path.join(out, site.id);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const rec = await withProxy(['record', dir, String(PORT)], () => visit(false, site, path.join(dir, 'record.png')));
  const rep = await withProxy(['replay', dir, String(PORT)], () => visit(true, site, path.join(dir, 'replay.png')));
  mv(path.join(dir, 'replay.jsonl'), path.join(dir, 'replay-now.jsonl'));
  const LATER = 30 * 24 * 3600 * 1000;
  const lat = await withProxy(['replay', dir, String(PORT)], () => visit(true, site, path.join(dir, 'later.png'), LATER));
  mv(path.join(dir, 'replay.jsonl'), path.join(dir, 'replay-later.jsonl'));
  mv(path.join(dir, 'replay-now.jsonl'), path.join(dir, 'replay.jsonl'));
  const frz = await withProxy(['replay', dir, String(PORT), '--freeze'], () => visit(true, site, path.join(dir, 'freeze.png'), LATER));
  const index = fs.existsSync(path.join(dir, 'index.jsonl'))
    ? fs.readFileSync(path.join(dir, 'index.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
    : [];
  const result = { id: site.id, cat: site.cat, url: site.url };
  result.record = {
    status: rec.mainStatus, navError: rec.navError, title: rec.title, requests: rec.requests,
    failed: rec.failed, exchanges: index.length,
    bytes: index.reduce((s, e) => s + e.size, 0),
    statuses: index.reduce((m, e) => { m[e.status] = (m[e.status] || 0) + 1; return m; }, {}),
    events: recordLog(path.join(dir, 'record.jsonl')), errors: rec.errors.length, textLen: rec.text.length,
  };
  for (const [name, r, log] of [['replay', rep, 'replay.jsonl'], ['later', lat, 'replay-later.jsonl'], ['freeze', frz, 'replay-freeze.jsonl']]) {
    const t = textSim(rec.text, r.text);
    const p = pixelDiff(path.join(dir, 'record.png'), path.join(dir, `${name}.png`));
    result[name] = {
      status: r.mainStatus, navError: r.navError, requests: r.requests, misses: r.misses,
      failed: r.failed, errors: r.errors.length, firstErrors: r.errors.slice(0, 3),
      textSim: +t.toFixed(3), pixelDiff: +p.toFixed(3), verdict: verdict(t, p, rec), loadMs: r.loadMs,
      ...tiers(path.join(dir, log)),
    };
    if (site.fetch) {
      result[name].fetch = Object.fromEntries(Object.keys(rec.fetch).map((u) => [u, {
        record: rec.fetch[u], same: !!(rec.fetch[u].sha && r.fetch[u] && rec.fetch[u].sha === r.fetch[u].sha),
      }]));
    }
  }
  fs.writeFileSync(path.join(dir, 'result.json'), JSON.stringify(result, null, 2));
  fs.writeFileSync(path.join(dir, 'text-record.txt'), rec.text);
  fs.writeFileSync(path.join(dir, 'text-replay.txt'), rep.text);
  return result;
}

// HIDPI=1: replay an existing run on a 1440x900 screen at 2x, to see
// which responsive images and media queries pick resources never recorded.
async function hidpi(out, site) {
  const dir = path.join(out, site.id);
  const r = await withProxy(['replay', dir, String(PORT)], () => visit(true, site, path.join(dir, 'hidpi.png'), 0, 2));
  mv(path.join(dir, 'replay.jsonl'), path.join(dir, 'replay-hidpi.jsonl'));
  const rec = fs.readFileSync(path.join(dir, 'text-record.txt'), 'utf8');
  const res = { textSim: +textSim(rec, r.text).toFixed(3), requests: r.requests, ...tiers(path.join(dir, 'replay-hidpi.jsonl')) };
  fs.writeFileSync(path.join(dir, 'result-hidpi.json'), JSON.stringify(res, null, 2));
  return res;
}

(async () => {
  const out = path.resolve(process.argv[2] || 'runs/latest');
  const only = process.argv.slice(3);
  fs.mkdirSync(out, { recursive: true });
  if (process.env.HIDPI) {
    for (const site of CORPUS) {
      if (only.length && !only.includes(site.id)) continue;
      const r = await hidpi(out, site);
      console.log(`${site.id.padEnd(14)} hidpi text=${r.textSim} miss=${r.tiers.miss || 0}/${r.requests} ${JSON.stringify(r.missHosts)}`);
    }
    return;
  }
  for (const site of CORPUS) {
    if (only.length && !only.includes(site.id)) continue;
    const t0 = Date.now();
    try {
      const r = await runSite(out, site);
      console.log(`${site.id.padEnd(14)} now=${r.replay.verdict.padEnd(13)} later=${r.later.verdict.padEnd(13)} later+freeze=${r.freeze.verdict.padEnd(13)} ` +
        `text=${r.replay.textSim}|${r.later.textSim}|${r.freeze.textSim} pix=${r.replay.pixelDiff}|${r.later.pixelDiff}|${r.freeze.pixelDiff} miss=${r.replay.tiers.miss || 0}|${r.later.tiers.miss || 0}|${r.freeze.tiers.miss || 0}/${r.record.exchanges} ` +
        `leaks=${r.replay.leaks + r.later.leaks + r.freeze.leaks} (${Math.round((Date.now() - t0) / 1000)}s)`);
    } catch (e) {
      console.log(`${site.id.padEnd(14)} ERROR ${String(e).slice(0, 200)}`);
    }
  }
})();
