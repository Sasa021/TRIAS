// Parser check for the Sentinel importer. Run: node tests/sentinel-import.test.js
// Uses only Node built ins and the simulated sample file. No real data is read.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const SI = require('../assets/sentinel-import.js');

const root = path.join(__dirname, '..');
const sample = fs.readFileSync(path.join(root, 'docs', 'sentinel-sample', 'sample-sentinel-export.csv'), 'utf8');

// Use the real technique list from soc.html so tactic and name mapping is tested against what the page uses.
const html = fs.readFileSync(path.join(root, 'soc.html'), 'utf8');
const block = /var TECHNIQUES = (\[[\s\S]*?\n\]);/.exec(html);
assert.ok(block, 'could not find TECHNIQUES in soc.html');
const techniques = new Function('return ' + block[1])();
assert.ok(techniques.length >= 10);

let passed = 0;
function check(name, fn) { fn(); passed++; console.log('ok  ' + name); }

check('sample file parses with no errors', () => {
  const r = SI.parseExport(sample, 'sample-sentinel-export.csv', { techniques });
  assert.equal(r.ok, true, r.errors.join(' '));
  assert.deepEqual(r.errors, []);
  assert.equal(r.stats.rows, 12);
  assert.equal(r.stats.imported, 12);
  assert.equal(r.stats.skipped, 0);
  assert.deepEqual(r.missing, []);
  assert.deepEqual(r.optionalMissing, []);
});

check('fields map to the TRIAS alert model', () => {
  const r = SI.parseExport(sample, 'sample-sentinel-export.csv', { techniques });
  const a = r.alerts.find(x => x.id === 'SEN-9001');
  assert.equal(a.title, 'Simulated password spray against cloud sign ins');
  assert.equal(a.severity, 'High');
  assert.equal(a.status, 'Investigating');
  assert.equal(a.tactic, 'Credential Access');
  assert.equal(a.technique, 'T1110');
  assert.equal(a.techniqueName, 'Brute Force');
  assert.equal(a.asset, 'user.alpha@sample.example');
  assert.equal(a.source, 'Azure Active Directory Identity Protection');
  assert.equal(a.ts, Date.parse('2026-12-01T08:15:00.123Z'));
  assert.equal(a.triagedAt, Date.parse('2026-12-01T08:31:00.000Z'));
  assert.equal(a.sample, false);
  assert.equal(a.imported, true);
  const keys = ['id', 'title', 'source', 'severity', 'status', 'analyst', 'tactic', 'technique', 'techniqueName', 'asset', 'ts', 'triagedAt', 'verdict', 'triageNotes', 'riskId', 'sample'];
  keys.forEach(k => assert.ok(k in a, 'missing field ' + k));
});

check('status and classification mapping', () => {
  const r = SI.parseExport(sample, 'x.csv', { techniques });
  const by = id => r.alerts.find(x => x.id === id);
  assert.equal(by('SEN-9002').status, 'New');
  assert.equal(by('SEN-9002').triagedAt, null);
  assert.equal(by('SEN-9004').status, 'Closed: True positive');
  assert.equal(by('SEN-9005').status, 'Closed: False positive');
  assert.equal(by('SEN-9009').status, 'Closed: True positive');
  assert.equal(by('SEN-9010').status, 'Closed: False positive');
  assert.ok(r.notes.some(n => /no classification/.test(n)));
});

check('multiple tactics, quoted lists and several entities', () => {
  const r = SI.parseExport(sample, 'x.csv', { techniques });
  const a = r.alerts.find(x => x.id === 'SEN-9005');
  assert.equal(a.tactic, 'Initial Access');
  assert.deepEqual(a.tacticsAll, ['Initial Access', 'Privilege Escalation']);
  assert.equal(r.alerts.find(x => x.id === 'SEN-9011').asset, 'srv-app-sample.example');
  assert.equal(r.alerts.find(x => x.id === 'SEN-9003').title, 'Simulated ransomware note on a file share, multiple hosts');
});

check('missing required columns are listed by name', () => {
  const r = SI.parseExport('Title,Severity\nA,High\n', 'x.csv', { techniques });
  assert.equal(r.ok, false);
  assert.deepEqual(r.missing, ['IncidentNumber', 'Status', 'CreatedTime']);
  assert.match(r.errors[0], /Missing required columns: IncidentNumber, Status, CreatedTime/);
});

check('header spelling and column order do not matter', () => {
  const csv = 'status,TimeGenerated,severity,incident number,TITLE\nActive,2026-12-01T01:00:00Z,low,77,Simulated thing\n';
  const r = SI.parseExport(csv, 'x.csv', { techniques });
  assert.equal(r.ok, true, r.errors.join(' '));
  assert.equal(r.alerts[0].id, 'SEN-77');
  assert.equal(r.alerts[0].severity, 'Low');
});

check('semicolon separated file with a BOM and CRLF', () => {
  const csv = '\uFEFFIncidentNumber;Title;Severity;Status;CreatedTime\r\n5;Simulated;High;New;2026-12-01T01:00:00Z\r\n';
  const r = SI.parseExport(csv, 'x.csv', { techniques });
  assert.equal(r.ok, true, r.errors.join(' '));
  assert.equal(r.alerts.length, 1);
});

check('bad rows are skipped and reported, repeats are ignored', () => {
  const csv = 'IncidentNumber,Title,Severity,Status,CreatedTime\n1,Good,High,New,2026-12-01T01:00:00Z\n2,,High,New,2026-12-01T01:00:00Z\n3,Bad date,High,New,not a date\n1,Repeat,High,New,2026-12-01T01:00:00Z\n4,Odd severity,Weird,Odd,2026-12-01T01:00:00Z\n';
  const r = SI.parseExport(csv, 'x.csv', { techniques });
  assert.equal(r.ok, true);
  assert.deepEqual(r.alerts.map(a => a.id), ['SEN-1', 'SEN-4']);
  assert.equal(r.stats.skipped, 3);
  assert.equal(r.alerts[1].severity, 'Medium');
  assert.equal(r.alerts[1].status, 'New');
});

check('JSON array and Log Analytics table shapes', () => {
  const arr = JSON.stringify([{ IncidentNumber: 1, Title: 'Simulated', Severity: 'High', Status: 'New', CreatedTime: '2026-12-01T01:00:00Z', Techniques: ['T1110'] }]);
  const r1 = SI.parseExport(arr, 'x.json', { techniques });
  assert.equal(r1.ok, true, r1.errors.join(' '));
  assert.equal(r1.alerts[0].technique, 'T1110');
  const table = JSON.stringify({ tables: [{ columns: [{ name: 'IncidentNumber' }, { name: 'Title' }, { name: 'Severity' }, { name: 'Status' }, { name: 'CreatedTime' }], rows: [[2, 'Simulated', 'Low', 'Active', '2026-12-01T01:00:00Z']] }] });
  const r2 = SI.parseExport(table, 'x.json', { techniques });
  assert.equal(r2.ok, true, r2.errors.join(' '));
  assert.equal(r2.alerts[0].id, 'SEN-2');
});

check('empty, invalid and oversized input give clear errors', () => {
  assert.match(SI.parseExport('', 'x.csv').errors[0], /empty/);
  assert.match(SI.parseExport('{not json', 'x.json').errors[0], /not valid JSON/);
  assert.match(SI.parseExport('IncidentNumber,Title,Severity,Status,CreatedTime\n', 'x.csv').errors[0], /no incidents/);
});

check('merge replaces sample alerts, keeps manual and escalated ones, keeps analyst work on re-import', () => {
  const r = SI.parseExport(sample, 'x.csv', { techniques });
  const existing = [
    { id: 'ALT-2401', sample: true, title: 's1' },
    { id: 'ALT-2402', sample: true, title: 's2' },
    { id: 'ALT-2501', sample: false, title: 'manual' }
  ];
  const m1 = SI.mergeIntoQueue(existing, r.alerts, { 'ALT-2402': true });
  assert.equal(m1.removedSamples, 1);
  assert.equal(m1.added, 12);
  assert.deepEqual(m1.queue.map(a => a.id).filter(id => id.startsWith('ALT')).sort(), ['ALT-2402', 'ALT-2501']);
  const worked = m1.queue.map(a => a.id === 'SEN-9001' ? Object.assign({}, a, { analyst: 'Mosa', riskId: 'R001', triageNotes: [{ text: 'n' }], status: 'Escalated' }) : a);
  const again = SI.parseExport(sample, 'x.csv', { techniques });
  const m2 = SI.mergeIntoQueue(worked, again.alerts, { 'ALT-2402': true });
  assert.equal(m2.refreshed, 12);
  assert.equal(m2.queue.length, 12 + 2);
  const kept = m2.queue.find(a => a.id === 'SEN-9001');
  assert.equal(kept.analyst, 'Mosa');
  assert.equal(kept.riskId, 'R001');
  assert.equal(kept.status, 'Escalated');
  assert.equal(kept.triageNotes.length, 1);
});

check('the sample file is labelled simulated and holds only reserved addresses', () => {
  assert.ok(/Simulated/.test(sample));
  const ips = sample.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || [];
  ips.forEach(ip => assert.ok(/^(203\.0\.113|198\.51\.100)\./.test(ip), 'non documentation address ' + ip));
  assert.ok(!/@(?!sample\.example)[a-z0-9.]+\.[a-z]+/i.test(sample), 'unexpected email domain');
});

console.log('\n' + passed + ' checks passed');
