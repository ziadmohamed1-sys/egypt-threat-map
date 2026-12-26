# Egypt Threat Map · خريطة التهديدات

A static page that shows **which Egyptian networks appear in public attack feeds right now**, drawn on a map of Egypt's 27 governorates, with every number traced back to a named source.

No backend, no hosting cost, no API keys. A GitHub Action refreshes one JSON file every hour.

---

## What this page measures, and what it does not

This is the part that matters most, so it is first.

**It measures:** IP addresses registered to Egyptian networks (ASNs) that appear in public blocklists and sensor feeds. In other words, *attack sources located in Egypt*.

**It does not measure:** attacks that land *on* Egypt. No free, key-less public feed publishes attack data by destination country. Every feed used here describes the sender, never the victim. The page says this in a dedicated panel instead of filling the gap with a plausible number.

The other honest caveats, all of which appear on the page itself:

- **A listing is not a packet count.** Being on blocklist.de means a sensor saw that address doing something. It is not "N attacks". Only SANS ISC publishes counts (`reports`, `targets`), and no Egyptian address appeared in the ISC top 2000 at the time of writing, so those fields are zero here.
- **Egyptian network = registration country.** Determined from the iptoasn routing table, which maps every routed IPv4 range to its ASN and the ASN's registered country. It is not a live geo-IP lookup.
- **Governorate is ISP-level.** The governorate label comes from ip-api.com per address. Most Egyptian consumer addresses resolve to the ISP's hub city (Cairo), so the map shows network geography, not attacker geography. The marker sits at the governorate centroid, never at a precise location.
- **The port breakdown is global.** SANS ISC publishes top targeted ports worldwide, not per country. It is on the page because it is real and useful, and it is labelled global.
- **The timeline is real history.** Every run appends one point to `data/history.json`. Nothing is backfilled, so the chart starts flat and grows.

---

## Sources, checked on 2026-12-26

Every row was called directly and inspected. "Egypt slice" = can the feed be narrowed to Egypt.

| Feed | Exact URL | What it actually returns | Key | CORS | Egypt slice | Cadence |
|---|---|---|---|---|---|---|
| Blocklist.de | `https://lists.blocklist.de/lists/all.txt` (+ `ssh`, `mail`, `imap`, `bots`, `apache`, `bruteforcelogin`, `sip`, `ftp`) | plain IP list, one per line. Per-service lists say what kind of activity was seen | none | no | yes, after geo lookup | refreshed continuously by the operator; polled hourly |
| CINSscore CI Army | `https://cinsscore.com/list/ci-badguys.txt` | plain IP list, ~15k entries | none | no | yes, after geo lookup | operator-defined; polled hourly |
| SANS ISC / DShield top IPs | `https://isc.sans.edu/api/topips/records/2000?json` | JSON: `source`, `reports`, `targets` per attacking IP | none | **yes** (`access-control-allow-origin: *`) | yes, after geo lookup | rolling |
| SANS ISC / DShield top ports | `https://isc.sans.edu/api/topports/records/10/{YYYY-MM-DD}?json` | JSON per destination port: `records`, `targets`, `sources` | none | **yes** | no, global only | one day at a time; the current day is empty until it closes, so the builder walks back up to 4 days |
| abuse.ch Feodo Tracker | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` | JSON: botnet C2 `ip_address`, `port`, `malware`, `country`, `as_name` | none | no | yes, `country` field | rolling; only 5 entries when checked |
| iptoasn.com | `https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz` | gzipped TSV: every routed IPv4 range, its ASN, ASN country, ASN name | none | n/a | reference table | periodic |
| ip-api.com | `http://ip-api.com/batch` (100 IPs per POST) | JSON per IP: `countryCode`, `regionName`, `city`, `as` | none | n/a | yes, this is what produces governorates | live lookup, cached per IP |

**Checked and rejected:**

| Candidate | Result |
|---|---|
| URLhaus (`https://urlhaus.abuse.ch/downloads/json_recent/`) | **HTTP 410.** Since 21 Oct 2026 abuse.ch file exports need an Auth-Key from `https://auth.abuse.ch/`. |
| ThreatFox (`https://threatfox.abuse.ch/export/json/recent/`) | **HTTP 410.** Same Auth-Key requirement. |
| GreyNoise community (`https://api.greynoise.io/v3/community/{ip}`) | Works with no key, but it answers per IP (noise / riot / classification) and publishes no country aggregate. Nothing to plot. |
| Cloudflare Radar (`https://api.cloudflare.com/client/v4/radar/attacks/layer3/summary/location/EG`) | Endpoint exists but returns `400 · Missing X-Auth-Key`. It would be the only real *target-side* source, and it needs a free Cloudflare token. Not wired up, because an unverified code path that reports numbers is worse than an honest gap. |
| NETSCOUT Cyber Threat Horizon (`https://horizon.netscout.com/`) | Serves a JavaScript app; no documented API. Not used. |
| Search-result "threat map APIs" (mirage.offseq.com, whatoblock.com, sitmap.live, lurescope.com) | Unknown operators, no stated methodology. Rejected: a portfolio that claims real data cannot rest on an anonymous aggregator. |

---

## How it works

```
GitHub Action (hourly, :17 UTC)
  └─ scripts/build-data.mjs
       ├─ fetch 6 feeds ................ failures recorded, not hidden
       ├─ download iptoasn routing table
       ├─ attribute every IP to a country + ASN (offline binary search)
       ├─ keep the Egyptian ones
       ├─ ask ip-api for a governorate, cached in data/geo-cache.json
       └─ write data/egypt-threat.json  +  append data/history.json

index.html  (one file, no build step, no dependencies)
  └─ fetch("data/egypt-threat.json") → render
```

- **Zero dependencies.** `scripts/build-data.mjs` uses only `node:` builtins. No `npm install` in the Action.
- **Failures stay visible.** A dead feed becomes `ok:false` in `sources[]`, the page marks the row FAIL, the status pill says PARTIAL, and the affected panel drops out instead of showing a zero.
- **Staleness is declared.** Over 90 minutes old → `DELAYED`; over 6 hours → `DATA OLD` in red, with the age spelled out.
- **CORS note:** most of these feeds send no CORS header, so a browser cannot read them directly. That is exactly why the aggregation happens in the Action and the page only ever reads its own JSON.

## Files

```
index.html                      the whole page: CSS, JS, map geometry, inlined
data/egypt-threat.json          generated, the only thing the page reads
data/history.json               generated, one point per run (capped at 720)
data/geo-cache.json             generated, IP → governorate cache
scripts/build-data.mjs          the builder
scripts/make-geo.py             geojson → inline `const EGY` block (run once)
scripts/egy_adm1.geojson        geoBoundaries EGY ADM1, ODbL 1.0
honeypot/server.mjs             optional own sensor (see below)
honeypot/aggregate.mjs          folds sensor events into data/honeypot.json
.github/workflows/threatmap.yml hourly refresh + commit
```

## Running it

```bash
node scripts/build-data.mjs          # writes data/egypt-threat.json
python3 -m http.server 8000          # then open http://localhost:8000
```

The page must be served over HTTP, not opened as a `file://` path, because it uses `fetch`.

Publishing: enable GitHub Pages on the repository root. The Action commits the refreshed JSON and Pages serves it. Nothing else to configure.

## The target-side layer (the honest fallback)

`target_side.available` is `false` and the page says so, with the reason. Two ways to close it properly, in order of cost:

1. **Own honeypot.** `honeypot/server.mjs` listens on a few high ports and records source address, destination port and time for every connection. It runs no service and stores no payload. Deploy it on any free-tier VM, run `node honeypot/aggregate.mjs`, and `scripts/build-data.mjs` merges the result into `target_side.honeypot` (adding a country per source address). The page then swaps the "empty" panel for a real sensor panel. This path was tested end to end with a temporary fixture and then removed, so no sample numbers are committed.
2. **Cloudflare Radar with a free token.** The endpoint that reports layer-3 attacks by target location exists and is documented; it needs a Cloudflare API token stored as a GitHub secret. It is deliberately not wired up yet, because the response shape was not verified without a token.

## Verification status

- All six feeds returned live data on 2026-12-26 and are counted in `sources[]`.
- The stale state, the partial-feed state, the honeypot state and the no-data state were each rendered and inspected.
- Not verified: Cloudflare Radar's response shape (no token available); Blocklist.de and CINSscore internal update cadence (not published, polled hourly instead); ip-api's accuracy inside Egypt beyond "it resolves to the ISP hub".

## Credits

- Governorate boundaries: geoBoundaries `EGY-ADM1`, built from OpenStreetMap, ODbL 1.0.
- All telemetry: the feeds named in the table above. None of it is mine, and the page says which feed produced which number.
