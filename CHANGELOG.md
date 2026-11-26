# Changelog

## 0.1.0

- First release: `*.zone`, `*.db`, `db.*` and `*.dns` BIND zone files in a read-only offline viewer, parsed locally with plain JavaScript and zero DNS or cloud calls.
- Resource record explorer (`SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `CAA`), TTL and record-type filters, SPF/DKIM/DMARC TXT record decoder, and static findings (SPF >10 DNS lookups, `+all` permissive SPF, missing or `p=none` DMARC policy, CNAME-at-apex conflicts, low/zero TTL anomalies and single-NS warnings).
- Zovo Pro tools with 1 free try each: Markdown DNS and SPF/DMARC security audit, two-file BIND zone Markdown diff, and CSV DNS record inventory plus Markdown zone summary export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
