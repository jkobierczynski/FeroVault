// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

// Summarise a spike run as a Markdown table.
// usage: node report.js RUNDIR

'use strict';
const fs = require('fs');
const path = require('path');

const dir = path.resolve(process.argv[2]);
const corpus = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'corpus.json')));
const rows = [];
const tierTotals = {};
const missHosts = {};
for (const site of corpus) {
  const f = path.join(dir, site.id, 'result.json');
  if (!fs.existsSync(f)) { rows.push(`| ${site.id} | ${site.cat} | no result | | | | | |`); continue; }
  const r = JSON.parse(fs.readFileSync(f));
  const v = (x) => `${x.verdict} (${x.textSim} / ${x.pixelDiff})`;
  for (const k of ['replay', 'later', 'freeze']) {
    for (const [t, n] of Object.entries(r[k].tiers)) {
      tierTotals[k] = tierTotals[k] || {};
      tierTotals[k][t] = (tierTotals[k][t] || 0) + n;
    }
  }
  for (const [h, n] of Object.entries(r.later.missHosts)) missHosts[`${site.id}: ${h}`] = n;
  const mb = (r.record.bytes / 1e6).toFixed(1);
  const leaks = r.replay.leaks + r.later.leaks + r.freeze.leaks;
  const ws = r.record.events.websocket || 0;
  rows.push(`| ${site.id} | ${site.cat} | ${r.record.exchanges} / ${mb} MB | ${v(r.replay)} | ${v(r.later)} | ${v(r.freeze)} | ` +
    `${r.replay.tiers.miss || 0} / ${r.later.tiers.miss || 0} / ${r.freeze.tiers.miss || 0} | ${ws} | ${leaks} |`);
}
console.log('| Site | Category | Exchanges / size | Now | +30 days | +30 days, frozen | Misses (now / later / frozen) | WebSockets | Leaks |');
console.log('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
console.log(rows.join('\n'));
console.log('\nVerdict (text similarity / pixel difference).\n');
console.log('Matching tiers:\n');
for (const [k, t] of Object.entries(tierTotals)) console.log(`- ${k}: ${JSON.stringify(t)}`);
console.log('\nMisses at +30 days by host:\n');
for (const [h, n] of Object.entries(missHosts).sort((a, b) => b[1] - a[1])) console.log(`- ${h}: ${n}`);
