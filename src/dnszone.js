'use strict';
// Offline BIND DNS zone file parser, SPF/DKIM/DMARC TXT decoder, static security checks and Pro report builders.
// Pure JavaScript, zero external dependencies, zero live DNS queries or cloud calls.

const RECORD_TYPES = new Set([
  'SOA', 'NS', 'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'PTR', 'NAPTR', 'TLSA', 'DNSKEY', 'DS', 'SSHFP', 'SPF', 'HTTPS', 'SVCB',
]);
const CLASSES = new Set(['IN', 'CH', 'HS', 'CS', 'ANY']);

function parseTtlSeconds(tok) {
  if (typeof tok !== 'string') return null;
  if (/^\d+$/.test(tok)) return Number(tok);
  const m = tok.match(/^(\d+[wdhms])+$/i);
  if (!m) return null;
  const units = { w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
  let total = 0;
  const re = /(\d+)([wdhms])/gi;
  let match;
  while ((match = re.exec(tok)) !== null) {
    total += Number(match[1]) * units[match[2].toLowerCase()];
  }
  return total;
}

function stripZoneComment(line) {
  let inQuote = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"' && line[i - 1] !== '\\') inQuote = !inQuote;
    else if (ch === ';' && !inQuote) return line.slice(0, i);
  }
  return line;
}

function tokenizeRecordText(text) {
  const tokens = [];
  let i = 0;
  while (i < text.length) {
    while (i < text.length && /\s/.test(text[i])) i += 1;
    if (i >= text.length) break;
    if (text[i] === '"') {
      i += 1;
      let val = '';
      while (i < text.length && text[i] !== '"') {
        if (text[i] === '\\' && i + 1 < text.length) {
          val += text[i + 1];
          i += 2;
        } else {
          val += text[i];
          i += 1;
        }
      }
      if (i < text.length && text[i] === '"') i += 1;
      tokens.push({ value: val, quoted: true });
    } else {
      let val = '';
      while (i < text.length && !/\s/.test(text[i])) {
        val += text[i];
        i += 1;
      }
      if (val) tokens.push({ value: val, quoted: false });
    }
  }
  return tokens;
}

function splitLogicalEntries(rawText) {
  const lines = String(rawText || '').replace(/\r\n/g, '\n').split('\n');
  const entries = [];
  let acc = '';
  let startLine = 0;
  let leadingSpace = false;
  let parenDepth = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripZoneComment(lines[i]);
    if (!clean.trim() && parenDepth === 0) continue;
    if (parenDepth === 0) {
      startLine = i + 1;
      leadingSpace = /^\s/.test(clean);
      acc = '';
    }
    let inQ = false;
    let seg = '';
    for (let j = 0; j < clean.length; j += 1) {
      const ch = clean[j];
      if (ch === '"' && clean[j - 1] !== '\\') {
        inQ = !inQ;
        seg += ch;
      } else if (!inQ && ch === '(') {
        parenDepth += 1;
        seg += ' ';
      } else if (!inQ && ch === ')') {
        parenDepth = Math.max(0, parenDepth - 1);
        seg += ' ';
      } else {
        seg += ch;
      }
    }
    acc += (acc ? ' ' : '') + seg;
    if (parenDepth === 0 && acc.trim()) {
      entries.push({ line: startLine, leadingSpace, text: acc.trim() });
      acc = '';
    }
  }
  if (acc.trim()) entries.push({ line: startLine, leadingSpace, text: acc.trim() });
  return { entries, totalLines: lines.length };
}

function decodeSpf(txt) {
  const parts = txt.trim().split(/\s+/);
  const mechanisms = [];
  let lookupCount = 0;
  let allQualifier = null;
  let hasPtr = false;
  let redirect = null;

  for (const part of parts.slice(1)) {
    const low = part.toLowerCase();
    if (low.startsWith('redirect=')) {
      lookupCount += 1;
      redirect = part.slice(9);
      mechanisms.push({ term: part, lookup: true });
      continue;
    }
    if (low.startsWith('exp=')) {
      mechanisms.push({ term: part, lookup: false });
      continue;
    }
    let qual = '+';
    let body = part;
    if (/^[+\-~?]/.test(part)) {
      qual = part[0];
      body = part.slice(1);
    }
    const bLow = body.toLowerCase();
    if (bLow === 'all') {
      allQualifier = qual;
      mechanisms.push({ term: part, lookup: false });
    } else if (/^(include:|a($|[:/])|mx($|[:/])|ptr($|:)|exists:)/.test(bLow)) {
      lookupCount += 1;
      if (bLow === 'ptr' || bLow.startsWith('ptr:')) hasPtr = true;
      mechanisms.push({ term: part, lookup: true });
    } else {
      mechanisms.push({ term: part, lookup: false });
    }
  }
  return { kind: 'SPF', lookupCount, allQualifier, hasPtr, redirect, mechanisms };
}

function decodeDmarc(txt) {
  const tags = {};
  for (const seg of txt.split(';')) {
    const t = seg.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    if (eq > 0) {
      tags[t.slice(0, eq).trim().toLowerCase()] = t.slice(eq + 1).trim();
    }
  }
  return {
    kind: 'DMARC',
    policy: (tags.p || '').toLowerCase(),
    subPolicy: (tags.sp || '').toLowerCase(),
    pct: tags.pct != null ? Number(tags.pct) : 100,
    rua: tags.rua || '',
    ruf: tags.ruf || '',
    adkim: tags.adkim || 'r',
    aspf: tags.aspf || 'r',
    tags,
  };
}

function decodeDkim(txt) {
  const tags = {};
  for (const seg of txt.split(';')) {
    const t = seg.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    if (eq > 0) {
      tags[t.slice(0, eq).trim().toLowerCase()] = t.slice(eq + 1).trim();
    }
  }
  return {
    kind: 'DKIM',
    keyType: tags.k || 'rsa',
    hasPublicKey: Boolean(tags.p && tags.p.length > 0),
    keyLength: tags.p ? tags.p.length : 0,
    testing: tags.t === 'y',
    tags,
  };
}

function resolveOwner(owner, origin) {
  const cleanOrigin = origin || '';
  if (!owner || owner === '@') return cleanOrigin || '@';
  if (owner.endsWith('.')) return owner;
  return cleanOrigin ? `${owner}.${cleanOrigin}` : owner;
}

function parseDnsZone(bufOrStr, fileName = 'example.com.zone') {
  const raw = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  if (!raw.trim()) throw new Error('Empty DNS zone file.');

  const { entries, totalLines } = splitLogicalEntries(raw);
  let origin = '';
  let defaultTtl = null;
  let lastOwner = '@';

  const records = [];
  const findings = [];
  const emailAuth = [];
  const typeCounts = {};

  function addFinding(severity, category, rule, line, section, message, rowIndex) {
    const f = { severity, category, rule, line, section, message, rowIndex };
    findings.push(f);
    return f;
  }

  for (const entry of entries) {
    const toks = tokenizeRecordText(entry.text);
    if (!toks.length) continue;

    const first = toks[0].value;
    if (first.toUpperCase() === '$ORIGIN' && toks[1]) {
      origin = toks[1].value;
      continue;
    }
    if (first.toUpperCase() === '$TTL' && toks[1]) {
      const secs = parseTtlSeconds(toks[1].value);
      if (secs !== null) defaultTtl = secs;
      continue;
    }
    if (first.startsWith('$')) continue;

    let pos = 0;
    let rawOwner = lastOwner;
    if (!entry.leadingSpace) {
      rawOwner = toks[0].value;
      lastOwner = rawOwner;
      pos = 1;
    }

    let ttl = defaultTtl;
    let rclass = 'IN';
    let rtype = null;

    while (pos < toks.length && !rtype) {
      const v = toks[pos].value;
      const u = v.toUpperCase();
      if (CLASSES.has(u)) {
        rclass = u;
        pos += 1;
      } else if (RECORD_TYPES.has(u)) {
        rtype = u;
        pos += 1;
      } else {
        const parsedTtl = parseTtlSeconds(v);
        if (parsedTtl !== null) {
          ttl = parsedTtl;
          pos += 1;
        } else {
          break;
        }
      }
    }

    if (!rtype) continue;

    const rdataToks = toks.slice(pos);
    let rdata = '';
    if (rtype === 'TXT' || rtype === 'SPF') {
      rdata = rdataToks.map((t) => t.value).join('');
    } else {
      rdata = rdataToks.map((t) => t.value).join(' ');
    }

    const fqdn = resolveOwner(rawOwner, origin);
    const isApex = rawOwner === '@' || (origin && fqdn.toLowerCase() === origin.toLowerCase());
    const idx = records.length + 1;
    const rowFindings = [];
    const attrs = [
      { line: entry.line, key: 'owner', value: rawOwner },
      { line: entry.line, key: 'fqdn', value: fqdn },
      { line: entry.line, key: 'ttl', value: ttl != null ? `${ttl}s` : '(unset)' },
      { line: entry.line, key: 'class', value: rclass },
      { line: entry.line, key: 'type', value: rtype },
      { line: entry.line, key: 'rdata', value: rdata },
    ];

    if (ttl === null) {
      rowFindings.push(addFinding('warning', 'TTL', 'ttl-anomaly', entry.line, `${rtype} ${rawOwner}`,
        `Record ${rawOwner} ${rtype} has no explicit TTL and no $TTL directive was set.`, idx));
    } else if (ttl === 0 || ttl < 60) {
      rowFindings.push(addFinding('warning', 'TTL', 'ttl-anomaly', entry.line, `${rtype} ${rawOwner}`,
        `Record ${rawOwner} ${rtype} has very low/zero TTL (${ttl}s), which can increase resolver load.`, idx));
    }

    if (rtype === 'SOA' && rdataToks.length >= 7) {
      attrs.push({ line: entry.line, key: 'mname', value: rdataToks[0].value });
      attrs.push({ line: entry.line, key: 'rname', value: rdataToks[1].value });
      attrs.push({ line: entry.line, key: 'serial', value: rdataToks[2].value });
      attrs.push({ line: entry.line, key: 'refresh', value: rdataToks[3].value });
      attrs.push({ line: entry.line, key: 'retry', value: rdataToks[4].value });
      attrs.push({ line: entry.line, key: 'expire', value: rdataToks[5].value });
      attrs.push({ line: entry.line, key: 'minimum', value: rdataToks[6].value });
    } else if (rtype === 'MX' && rdataToks.length >= 2) {
      attrs.push({ line: entry.line, key: 'priority', value: rdataToks[0].value });
      attrs.push({ line: entry.line, key: 'exchange', value: rdataToks[1].value });
    } else if (rtype === 'SRV' && rdataToks.length >= 4) {
      attrs.push({ line: entry.line, key: 'priority', value: rdataToks[0].value });
      attrs.push({ line: entry.line, key: 'weight', value: rdataToks[1].value });
      attrs.push({ line: entry.line, key: 'port', value: rdataToks[2].value });
      attrs.push({ line: entry.line, key: 'target', value: rdataToks[3].value });
    } else if (rtype === 'CAA' && rdataToks.length >= 3) {
      attrs.push({ line: entry.line, key: 'flags', value: rdataToks[0].value });
      attrs.push({ line: entry.line, key: 'tag', value: rdataToks[1].value });
      attrs.push({ line: entry.line, key: 'value', value: rdataToks[2].value });
    }

    let authInfo = null;
    if (rtype === 'TXT' || rtype === 'SPF') {
      const lowTxt = rdata.trim().toLowerCase();
      if (lowTxt.startsWith('v=spf1')) {
        const spf = decodeSpf(rdata);
        authInfo = spf;
        attrs.push({ line: entry.line, key: 'spf.lookups', value: `${spf.lookupCount} / 10` });
        attrs.push({ line: entry.line, key: 'spf.all', value: spf.allQualifier ? `${spf.allQualifier}all` : (spf.redirect ? `redirect=${spf.redirect}` : '(missing)') });
        attrs.push({ line: entry.line, key: 'spf.mechanisms', value: spf.mechanisms.map((m) => m.term).join(' ') });

        if (spf.lookupCount > 10) {
          rowFindings.push(addFinding('error', 'Email Auth', 'spf-too-many-lookups', entry.line, `SPF ${rawOwner}`,
            `SPF record requires ${spf.lookupCount} DNS lookups, exceeding RFC 7208 limit of 10 (causes PermError).`, idx));
        }
        if (spf.allQualifier === '+') {
          rowFindings.push(addFinding('error', 'Email Auth', 'spf-permissive-all', entry.line, `SPF ${rawOwner}`,
            'SPF record uses "+all", allowing any host on the internet to spoof mail for this domain.', idx));
        } else if (spf.allQualifier === '?' || (!spf.allQualifier && !spf.redirect)) {
          rowFindings.push(addFinding('warning', 'Email Auth', 'spf-weak-all', entry.line, `SPF ${rawOwner}`,
            `SPF record ends with ${spf.allQualifier ? '"?all"' : 'no explicit all/redirect'} instead of "~all" or "-all".`, idx));
        }
        if (spf.hasPtr) {
          rowFindings.push(addFinding('warning', 'Email Auth', 'spf-ptr-deprecated', entry.line, `SPF ${rawOwner}`,
            'SPF record uses deprecated "ptr" mechanism (RFC 7208 section 5.5).', idx));
        }
        emailAuth.push({
          line: entry.line,
          kind: 'SPF',
          owner: rawOwner,
          summary: `${spf.lookupCount}/10 lookups · ${spf.allQualifier ? `${spf.allQualifier}all` : (spf.redirect ? `redirect=${spf.redirect}` : 'no all')}`,
          status: rowFindings.some((f) => f.severity === 'error') ? 'error' : (rowFindings.length ? 'warning' : 'ok'),
        });
      } else if (lowTxt.startsWith('v=dmarc1')) {
        const dmarc = decodeDmarc(rdata);
        authInfo = dmarc;
        attrs.push({ line: entry.line, key: 'dmarc.policy', value: dmarc.policy || '(missing)' });
        if (dmarc.subPolicy) attrs.push({ line: entry.line, key: 'dmarc.sp', value: dmarc.subPolicy });
        attrs.push({ line: entry.line, key: 'dmarc.pct', value: `${dmarc.pct}%` });
        if (dmarc.rua) attrs.push({ line: entry.line, key: 'dmarc.rua', value: dmarc.rua });
        attrs.push({ line: entry.line, key: 'dmarc.alignment', value: `adkim=${dmarc.adkim}, aspf=${dmarc.aspf}` });

        if (!dmarc.policy || dmarc.policy === 'none') {
          rowFindings.push(addFinding('warning', 'Email Auth', 'dmarc-weak-policy', entry.line, `DMARC ${rawOwner}`,
            `DMARC policy is "${dmarc.policy || 'missing'}" (monitoring only). Use p=quarantine or p=reject for enforcement.`, idx));
        }
        emailAuth.push({
          line: entry.line,
          kind: 'DMARC',
          owner: rawOwner,
          summary: `p=${dmarc.policy || 'missing'} · pct=${dmarc.pct}% · ${dmarc.rua ? `rua=${dmarc.rua}` : 'no rua'}`,
          status: rowFindings.some((f) => f.severity === 'error') ? 'error' : (rowFindings.length ? 'warning' : 'ok'),
        });
      } else if (lowTxt.startsWith('v=dkim1')) {
        const dkim = decodeDkim(rdata);
        authInfo = dkim;
        attrs.push({ line: entry.line, key: 'dkim.keyType', value: dkim.keyType });
        attrs.push({ line: entry.line, key: 'dkim.publicKey', value: dkim.hasPublicKey ? `present (${dkim.keyLength} chars)` : 'REVOKED (empty p=)' });
        emailAuth.push({
          line: entry.line,
          kind: 'DKIM',
          owner: rawOwner,
          summary: `k=${dkim.keyType} · ${dkim.hasPublicKey ? `key present (${dkim.keyLength} chars)` : 'revoked (empty p=)'}`,
          status: dkim.hasPublicKey ? 'ok' : 'warning',
        });
      }
    }

    typeCounts[rtype] = (typeCounts[rtype] || 0) + 1;
    records.push({
      index: idx,
      line: entry.line,
      kind: rtype,
      name: rawOwner,
      fqdn,
      isApex,
      ttl,
      rclass,
      rdata,
      authInfo,
      findings: rowFindings,
      attrs,
    });
  }

  // Zone-wide static checks
  const byOwner = new Map();
  for (const rec of records) {
    const k = rec.fqdn.toLowerCase();
    if (!byOwner.has(k)) byOwner.set(k, []);
    byOwner.get(k).push(rec);
  }

  // CNAME at apex or CNAME coexisting with other records
  for (const rec of records) {
    if (rec.kind === 'CNAME') {
      const siblings = byOwner.get(rec.fqdn.toLowerCase()) || [];
      if (rec.isApex) {
        const f = addFinding('error', 'Zone Integrity', 'cname-at-apex', rec.line, `CNAME ${rec.name}`,
          `CNAME record at zone apex "${rec.name}" violates RFC 1034 (cannot coexist with SOA/NS).`, rec.index);
        rec.findings.push(f);
      } else if (siblings.length > 1) {
        const otherTypes = [...new Set(siblings.filter((s) => s.index !== rec.index).map((s) => s.kind))];
        const f = addFinding('error', 'Zone Integrity', 'cname-coexistence', rec.line, `CNAME ${rec.name}`,
          `CNAME at "${rec.name}" conflicts with sibling record(s): ${otherTypes.join(', ')}.`, rec.index);
        rec.findings.push(f);
      }
    }
  }

  const soaCount = typeCounts.SOA || 0;
  const apexNsCount = records.filter((r) => r.kind === 'NS' && r.isApex).length;
  const hasMail = (typeCounts.MX || 0) > 0 || emailAuth.some((e) => e.kind === 'SPF');
  const hasDmarc = emailAuth.some((e) => e.kind === 'DMARC');

  if (soaCount === 0) {
    addFinding('error', 'Zone Integrity', 'missing-soa', 1, 'zone', 'Zone file does not contain an SOA record.', 0);
  }
  if (apexNsCount < 2) {
    addFinding('warning', 'Zone Integrity', 'single-ns', 1, 'zone',
      `Zone apex has ${apexNsCount} NS record(s); RFC 2182 recommends at least 2 independent nameservers.`, 0);
  }
  if (hasMail && !hasDmarc) {
    addFinding('warning', 'Email Auth', 'dmarc-missing', 1, '_dmarc',
      'Zone defines MX or SPF records but has no _dmarc TXT record (p=quarantine or p=reject recommended).', 0);
  }

  const rows = records.map((rec) => {
    const errC = rec.findings.filter((f) => f.severity === 'error').length;
    const warnC = rec.findings.filter((f) => f.severity === 'warning').length;
    const status = errC ? 'error' : (warnC ? 'warning' : 'ok');
    const authTag = rec.authInfo ? `[${rec.authInfo.kind}] ` : '';
    return {
      index: rec.index,
      line: rec.line,
      kind: rec.kind,
      name: rec.name,
      scope: rec.ttl != null ? `${rec.ttl}s ${rec.rclass}` : rec.rclass,
      detailText: `${authTag}${rec.rdata}`,
      ttl: rec.ttl,
      targetCount: 1,
      depth: 0,
      errorCount: errC,
      warningCount: warnC,
      status,
      findings: rec.findings,
      attrs: rec.attrs,
    };
  });

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    fileName,
    origin: origin || '(unset)',
    defaultTtl,
    totalLines,
    records,
    emailAuth,
    typeCounts,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      recordCount: records.length,
      emailAuthCount: emailAuth.length,
      typeVariety: Object.keys(typeCounts).length,
      errorCount,
      warningCount,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const out = ['# DNS Zone & SPF/DMARC Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.errorCount;
    totalWarnings += e.parsed.stats.warningCount;
  }
  out.push(`- **Zones audited:** ${entries.length}`);
  out.push(`- **Total errors:** ${totalErrors}`);
  out.push(`- **Total warnings:** ${totalWarnings}`);
  out.push('');

  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName} (Origin: ${parsed.origin})`);
    out.push('');
    out.push(`- **Records:** ${parsed.stats.recordCount} | **Default TTL:** ${parsed.defaultTtl != null ? `${parsed.defaultTtl}s` : 'unset'} | **Email Auth Records:** ${parsed.stats.emailAuthCount}`);
    out.push('');
    if (parsed.emailAuth.length) {
      out.push('### Email Authentication (SPF / DKIM / DMARC)');
      out.push('');
      out.push('| Line | Protocol | Owner | Summary | Status |');
      out.push('| ---: | --- | --- | --- | --- |');
      for (const ea of parsed.emailAuth) {
        out.push(`| ${ea.line} | \`${ea.kind}\` | \`${ea.owner}\` | ${ea.summary} | ${ea.status.toUpperCase()} |`);
      }
      out.push('');
    }
    if (!parsed.findings.length) {
      out.push('All static DNS zone and email-authentication checks passed.');
      out.push('');
      continue;
    }
    out.push('### Static Findings');
    out.push('');
    out.push('| Severity | Category | Rule | Line | Scope | Finding |');
    out.push('| --- | --- | --- | ---: | --- | --- |');
    for (const f of parsed.findings) {
      out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.section}\` | ${f.message} |`);
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# BIND DNS Zone File Comparison',
    '',
    `- **Baseline:** \`${leftName}\` (origin \`${left.origin}\`, ${left.stats.recordCount} records)`,
    `- **Target:** \`${rightName}\` (origin \`${right.origin}\`, ${right.stats.recordCount} records)`,
    '',
  ];

  const sig = (r) => `${r.fqdn.toLowerCase()}|${r.kind}|${r.rdata}`;
  const leftMap = new Map(left.records.map((r) => [sig(r), r]));
  const rightMap = new Map(right.records.map((r) => [sig(r), r]));

  const removed = [...leftMap.entries()].filter(([k]) => !rightMap.has(k)).map(([, r]) => r);
  const added = [...rightMap.entries()].filter(([k]) => !leftMap.has(k)).map(([, r]) => r);
  const ttlChanged = [];
  for (const [k, lr] of leftMap.entries()) {
    const rr = rightMap.get(k);
    if (rr && lr.ttl !== rr.ttl) ttlChanged.push({ left: lr, right: rr });
  }

  out.push('## Record Changes');
  out.push('');
  if (!removed.length && !added.length && !ttlChanged.length) {
    out.push('No DNS record or TTL changes detected.');
  } else {
    for (const r of removed) out.push(`- **Removed:** \`${r.name} ${r.ttl != null ? `${r.ttl}s` : ''} ${r.kind} ${r.rdata}\``);
    for (const r of added) out.push(`- **Added:** \`${r.name} ${r.ttl != null ? `${r.ttl}s` : ''} ${r.kind} ${r.rdata}\``);
    for (const c of ttlChanged) out.push(`- **TTL changed:** \`${c.left.name} ${c.left.kind} ${c.left.rdata}\` (${c.left.ttl}s -> ${c.right.ttl}s)`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = ['line', 'owner', 'fqdn', 'ttl_seconds', 'class', 'type', 'rdata', 'status'];
  const lines = [header.join(',')];
  for (let i = 0; i < parsed.records.length; i += 1) {
    const rec = parsed.records[i];
    const row = parsed.rows[i];
    lines.push([
      csvCell(rec.line),
      csvCell(rec.name),
      csvCell(rec.fqdn),
      csvCell(rec.ttl != null ? rec.ttl : ''),
      csvCell(rec.rclass),
      csvCell(rec.kind),
      csvCell(rec.rdata),
      csvCell(row ? row.status : 'ok'),
    ].join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildZoneSummaryMarkdown(parsed, fileName) {
  const out = [
    `# DNS Zone Record Inventory: ${fileName}`,
    '',
    `- **Origin:** \`${parsed.origin}\``,
    `- **Default TTL:** ${parsed.defaultTtl != null ? `${parsed.defaultTtl}s` : 'unset'}`,
    `- **Total Records:** ${parsed.stats.recordCount} | **Errors:** ${parsed.stats.errorCount} | **Warnings:** ${parsed.stats.warningCount}`,
    '',
    '| Line | Owner | TTL | Type | Value | Status |',
    '| ---: | --- | ---: | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | \`${r.name}\` | ${r.ttl != null ? `${r.ttl}s` : '-'} | \`${r.kind}\` | \`${r.detailText.replace(/\|/g, '\\|')}\` | ${r.status.toUpperCase()} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  parseDnsZone,
  parseTtlSeconds,
  decodeSpf,
  decodeDmarc,
  decodeDkim,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildZoneSummaryMarkdown,
};
