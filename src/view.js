'use strict';
// View model for DNS Zone & SPF/DMARC Viewer: pagination, record-type/TTL/status filter, email auth and findings.

class DnsZoneViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      origin: p.origin,
      defaultTtl: p.defaultTtl,
      totalLines: p.totalLines,
      rowCount: s.rowCount,
      recordCount: s.recordCount,
      emailAuthCount: s.emailAuthCount,
      typeVariety: s.typeVariety,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      emailAuth: p.emailAuth,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.rows.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.rows.filter((r) => {
      if (status === 'error' && r.status !== 'error') return false;
      if (status === 'warning' && r.status !== 'warning') return false;
      if (status === 'ok' && r.status !== 'ok') return false;
      if (status === 'low_ttl' && !(r.ttl !== null && r.ttl < 60)) return false;
      if (/^(SOA|NS|A|AAAA|CNAME|MX|TXT|SRV|CAA)$/.test(status) && r.kind !== status) return false;
      if (text) {
        const hay = `${r.kind} ${r.name} ${r.scope} ${r.detailText}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((r) => ({
      index: r.index,
      line: r.line,
      kind: r.kind,
      name: r.name,
      scope: r.scope,
      detailText: r.detailText,
      targetCount: r.targetCount,
      depth: r.depth,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
      status: r.status,
    }));
  }

  detail(index) {
    const r = this.parsed.rows.find((x) => x.index === index) || this.parsed.rows[0] || null;
    if (!r) return null;
    return {
      index: r.index,
      line: r.line,
      kind: r.kind,
      name: r.name.trim(),
      scope: r.scope,
      detailText: r.detailText,
      targetCount: r.targetCount,
      depth: r.depth,
      status: r.status,
      findings: r.findings,
      attrs: r.attrs,
    };
  }
}

module.exports = { DnsZoneViewModel };
