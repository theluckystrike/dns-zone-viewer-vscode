# DNS Zone & SPF/DMARC Viewer for VS Code

Inspect BIND `*.zone`, `*.db`, `db.*` and `*.dns` zone files right in VS Code without running `named-checkzone` or making live DNS queries. Zone files accumulate `$ORIGIN` overrides, inherited owner names, multi-line SOA and TXT records, and email authentication policies where an SPF record over the 10-lookup limit, a `+all` qualifier, a missing DMARC `p=reject` policy, a CNAME at the zone apex or a zero TTL is easy to miss. This extension parses BIND zone files locally in plain JavaScript with zero DNS lookups or cloud calls.

![DNS Zone & SPF/DMARC Viewer showing BIND records, SPF/DKIM/DMARC posture and static findings](images/screenshot.png)

## What it opens

- `*.zone`, `*.db`, `db.*` and `*.dns` BIND zone files.
- Any open zone file via the Command Palette or Explorer context menu (Open in DNS Zone & SPF/DMARC Viewer).
- Nothing to install, no live DNS queries or external binaries required, nothing uploaded.

## The free part

- BIND record explorer: lists every `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `CAA` and `PTR` record with resolved owner names, TTLs and record-type filters.
- SPF, DKIM and DMARC decoder: breaks down `v=spf1` mechanisms and DNS lookup counts, `v=DMARC1` policy and reporting tags (`p=`, `sp=`, `pct=`, `rua=`), and `v=DKIM1` key records.
- Record detail pane: click any record to inspect its parsed fields, effective TTL, decoded email-auth tags and any static findings on that line.
- Static security checks: flags SPF records with more than 10 DNS lookups, `+all` permissive SPF rules, missing or `p=none` DMARC records, CNAME-at-apex or CNAME coexistence conflicts, zero or very low TTL anomalies and single-NS zones.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown DNS and SPF/DMARC security audit for one zone file or a folder, compare two BIND zone files in Markdown showing added, removed and changed records or TTLs, or export a CSV DNS record inventory and Markdown zone summary locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a long BIND zone file as raw text makes it easy to miss that an SPF TXT record hits 11 DNS lookups, that a CNAME sits at `@` alongside SOA and NS, or that `_dmarc` is still stuck on `p=none`. A local viewer puts records, TTLs, decoded email authentication and static findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-dns-zone-viewer/](https://vscode.zovo.one/extensions/zovo-dns-zone-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
