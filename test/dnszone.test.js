'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseDnsZone,
  parseTtlSeconds,
  decodeSpf,
  decodeDmarc,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildZoneSummaryMarkdown,
} = require('../src/dnszone');
const { DnsZoneViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample example.com.zone and flags SPF >10 lookups, +all, weak DMARC, CNAME at apex, low TTL and single NS', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'example.com.zone'));
  const parsed = parseDnsZone(buf, 'example.com.zone');
  assert.equal(parsed.origin, 'example.com.');
  assert.equal(parsed.defaultTtl, 3600);
  assert.equal(parsed.stats.emailAuthCount, 3);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('spf-too-many-lookups'));
  assert.ok(rules.has('spf-permissive-all'));
  assert.ok(rules.has('dmarc-weak-policy'));
  assert.ok(rules.has('cname-at-apex'));
  assert.ok(rules.has('ttl-anomaly'));
  assert.ok(rules.has('single-ns'));
});

test('passes hardened.zone with zero findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'hardened.zone'));
  const parsed = parseDnsZone(buf, 'hardened.zone');
  assert.equal(parsed.findings.length, 0);
  assert.equal(parsed.stats.emailAuthCount, 3);
  assert.equal(parsed.typeCounts.NS, 2);
});

test('parses BIND TTL shorthand units and decodes SPF/DMARC accurately', () => {
  assert.equal(parseTtlSeconds('1d'), 86400);
  assert.equal(parseTtlSeconds('2h30m'), 9000);
  assert.equal(parseTtlSeconds('3600'), 3600);
  const spf = decodeSpf('v=spf1 include:_spf.a.test mx a ptr -all');
  assert.equal(spf.lookupCount, 4);
  assert.equal(spf.hasPtr, true);
  assert.equal(spf.allQualifier, '-');
  const dmarc = decodeDmarc('v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:sec@example.com');
  assert.equal(dmarc.policy, 'reject');
  assert.equal(dmarc.subPolicy, 'quarantine');
  assert.equal(dmarc.pct, 50);
});

test('DnsZoneViewModel filters by record type, low TTL, status and search text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'example.com.zone'));
  const parsed = parseDnsZone(buf, 'example.com.zone');
  const vm = new DnsZoneViewModel(parsed, 'example.com.zone', buf.length);
  assert.equal(vm.setFilter({ text: '', status: 'TXT' }), 3);
  assert.equal(vm.setFilter({ text: '', status: 'low_ttl' }), 1);
  assert.ok(vm.setFilter({ text: '', status: 'error' }) >= 2);
  assert.equal(vm.setFilter({ text: 'dmarc', status: 'TXT' }), 1);
  const det = vm.detail(1);
  assert.ok(det && det.kind === 'SOA');
});

test('Pro report builders produce audit, diff, CSV and zone summary', () => {
  const leftBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'example.com.zone'));
  const rightBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'hardened.zone'));
  const left = parseDnsZone(leftBuf, 'example.com.zone');
  const right = parseDnsZone(rightBuf, 'hardened.zone');
  const audit = buildAuditMarkdown([{ fileName: 'example.com.zone', parsed: left }]);
  assert.match(audit, /DNS Zone & SPF\/DMARC Security Audit/);
  assert.match(audit, /spf-too-many-lookups/);
  const diff = buildDiffMarkdown('example.com.zone', left, 'hardened.zone', right);
  assert.match(diff, /BIND DNS Zone File Comparison/);
  const csv = buildInventoryCsv(left);
  assert.match(csv, /^line,owner,fqdn,ttl_seconds,class,type,rdata,status/);
  const summary = buildZoneSummaryMarkdown(left, 'example.com.zone');
  assert.match(summary, /DNS Zone Record Inventory: example\.com\.zone/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'example.com.zone', nonce: 'dns123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-dns123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'dns123'), /unsafe-inline/);
});
