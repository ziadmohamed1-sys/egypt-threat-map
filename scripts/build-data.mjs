#!/usr/bin/env node
/**
 * Egypt Threat Map — data builder.
 *
 * Runs in GitHub Actions (Node 20+, no dependencies).
 * Pulls public feeds, keeps only what can be verified, and writes
 * data/egypt-threat.json which the static page reads.
 *
 * Rules this file follows, by design:
 *  - Every number is counted from a named feed response. Nothing is synthesised.
 *  - A feed that fails is recorded as failed. The page shows the gap.
 *  - GeoIP is used to decide "is this IP in Egypt", nothing else.
 *  - Governorate labels come from the geolocation provider and are marked as such.
 */

import { gunzipSync } from "node:zlib";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";

const ROOT = process.cwd();
const DATA_DIR = join(ROOT, "data");
const OUT_FILE = join(DATA_DIR, "egypt-threat.json");
const HIST_FILE = join(DATA_DIR, "history.json");
const CACHE_FILE = join(DATA_DIR, "geo-cache.json");

const UA = "EgyptThreatMap/1.0 (+portfolio project; contact: ziadmohwe@gmail.com)";
const TIMEOUT_MS = 45_000;

mkdirSync(DATA_DIR, { recursive: true });

/* ------------------------------------------------------------------ utils */

const now = new Date();
const iso = now.toISOString();

async function fetchText(url, init = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      ...init,
      signal: ctrl.signal,
      headers: { "user-agent": UA, ...(init.headers || {}) },
      redirect: "follow",
    });
    const buf = Buffer.from(await res.arrayBuffer());
    return { ok: res.ok, status: res.status, text: buf.toString("utf8"), bytes: buf.length, buf };
  } finally {
    clearTimeout(t);
  }
}

async function fetchJson(url) {
  const r = await fetchText(url);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return JSON.parse(r.text);
}

function readJsonSafe(path, fallback) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return fallback;
  }
}

/** Parse a plain-text IP list (one per line, # comments, optional "; tag"). */
function parseIpList(text) {
  const out = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const ip = line.split(/[;,\s]/)[0].trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) out.push(ip);
  }
  return out;
}

/* --------------------------------------------------------------- geoip db */

/**
 * iptoasn.com publishes a free, key-less TSV of routed IPv4 ranges with the
 * AS number and the AS's registered country. It is a routing table, not a
 * "where is this attacker" service: the country is the network's registration,
 * which is the honest granularity for "Egyptian network".
 */
async function loadGeoIp() {
  const url = "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz";
  const r = await fetchText(url);
  if (!r.ok) throw new Error(`iptoasn HTTP ${r.status}`);
  const text = gunzipSync(r.buf).toString("utf8");
  const starts = [];
  const ends = [];
  const asns = [];
  const ccs = [];
  const names = [];
  for (const line of text.split("\n")) {
    if (!line) continue;
    const p = line.split("\t");
    if (p.length < 5) continue;
    const s = Number(p[0]);
    const e = Number(p[1]);
    if (!Number.isFinite(s) || !Number.isFinite(e)) continue;
    starts.push(s);
    ends.push(e);
    asns.push(p[2] === "0" ? null : p[2]);
    ccs.push(p[3] === "None" || p[3] === "None\t" ? null : p[3]);
    names.push(p[4] || "");
  }
  const S = Uint32Array.from(starts);
  const E = Uint32Array.from(ends);
  const A = asns;
  const C = ccs;
  const N = names;

  function ipToInt(ip) {
    const o = ip.split(".");
    if (o.length !== 4) return -1;
    const a = Number(o[0]), b = Number(o[1]), c = Number(o[2]), d = Number(o[3]);
    if ([a, b, c, d].some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return -1;
    return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  }

  function lookup(ip) {
    const n = ipToInt(ip);
    if (n < 0) return null;
    let lo = 0, hi = S.length - 1, idx = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (S[mid] <= n) { idx = mid; lo = mid + 1; } else { hi = mid - 1; }
    }
    if (idx < 0 || n > E[idx]) return null;
    return { asn: A[idx], cc: C[idx], asName: N[idx] };
  }

  return { lookup, rows: S.length };
}

/* ------------------------------------------------- governorate name mapping */

const GOV_ALIASES = {
  cairo: "Cairo", "al qahirah": "Cairo", "al qahira": "Cairo", "cairo governorate": "Cairo",
  giza: "Giza", "al jizah": "Giza", "al jizah governorate": "Giza", gizah: "Giza",
  alexandria: "Alexandria", "al iskandariyah": "Alexandria", iskandariyah: "Alexandria",
  dakahlia: "Dakahlia", "ad daqahliyah": "Dakahlia", "ad daqahliyah governorate": "Dakahlia", dakahleya: "Dakahlia", "el dakahlia": "Dakahlia",
  "al sharqia": "Al Sharqia", sharqia: "Al Sharqia", sharkia: "Al Sharqia", "ash sharqiyah": "Al Sharqia", "al sharkia": "Al Sharqia",
  beheira: "Beheira", "al buhayrah": "Beheira", behira: "Beheira", "el beheira": "Beheira",
  gharbiyya: "Gharbiyya", gharbia: "Gharbiyya", "al gharbiyah": "Gharbiyya", "el gharbia": "Gharbiyya",
  monufia: "Monufia", menofia: "Monufia", menoufia: "Monufia", "al minufiyah": "Monufia", minufiya: "Monufia",
  qalyubia: "Qalyubia", "al qalyubiyah": "Qalyubia", kalyoubia: "Qalyubia", "qalyubiya": "Qalyubia",
  "kafr el-sheikh": "Kafr el-Sheikh", "kafr el sheikh": "Kafr el-Sheikh", "kafr ash shaykh": "Kafr el-Sheikh", kafrelsheikh: "Kafr el-Sheikh",
  damietta: "Damietta", dumyat: "Damietta", "dumyat governorate": "Damietta",
  "port said": "Port Said", "bur said": "Port Said", portsait: "Port Said",
  ismailia: "Ismailia", "al ismailiyah": "Ismailia", ismailiya: "Ismailia",
  suez: "Suez", "as suways": "Suez", suways: "Suez",
  "north sinai": "North Sinai", "shamal sina": "North Sinai", "shamal sina'": "North Sinai",
  "south sinai": "South Sinai", "janub sina": "South Sinai", "janub sina'": "South Sinai",
  faiyum: "Faiyum", fayoum: "Faiyum", fayyum: "Faiyum", "al fayyum": "Faiyum",
  "beni suef": "Beni Suef", "bani suwayf": "Beni Suef", banisuef: "Beni Suef",
  minya: "Minya", minia: "Minya", "al minya": "Minya", "al minya governorate": "Minya",
  asyut: "Asyut", assiut: "Asyut", "asyut governorate": "Asyut",
  sohag: "Sohag", suhaj: "Sohag", "suhaj governorate": "Sohag",
  qena: "Qena", qina: "Qena", "qina governorate": "Qena",
  luxor: "Luxor", "al uqsur": "Luxor", uqsur: "Luxor",
  aswan: "Aswan", "aswan governorate": "Aswan",
  "red sea": "Red Sea", "al bahr al ahmar": "Red Sea", "bahr al ahmar": "Red Sea",
  "new valley": "New Valley", "al wadi al jadid": "New Valley", "wadi al jadid": "New Valley", "wadi el gedid": "New Valley",
  matrouh: "Matrouh", matruh: "Matrouh", "matruh governorate": "Matrouh", "marsa matrouh": "Matrouh",
};

function normGov(name) {
  if (!name) return null;
  const k = name
    .toLowerCase()
    .replace(/mu[ḥh]afazat|muhafazat|governorate|governate/g, "")
    .replace(/[’'`ʿ]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  return GOV_ALIASES[k] || null;
}

/* --------------------------------------------------------- city geolocation */

/**
 * Governorate labels are the one field no key-less bulk database gives us, so
 * they come from ip-api.com's free batch endpoint (100 IPs per request, HTTP
 * only on the free tier). Results are cached in data/geo-cache.json so a run
 * only asks about IPs it has not seen. If the call fails, IPs keep their
 * country-level entry and are counted as "governorate unknown" rather than
 * being placed somewhere plausible.
 */
async function geolocateBatch(ips) {
  const out = {};
  const CHUNK = 100;
  for (let i = 0; i < ips.length; i += CHUNK) {
    const chunk = ips.slice(i, i + CHUNK);
    try {
      const res = await fetch("http://ip-api.com/batch?fields=status,countryCode,regionName,city,as", {
        method: "POST",
        headers: { "content-type": "application/json", "user-agent": UA },
        body: JSON.stringify(chunk),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rows = await res.json();
      chunk.forEach((ip, k) => {
        const row = rows[k] || {};
        if (row.status === "success") {
          out[ip] = { gov: normGov(row.regionName), region: row.regionName || null, city: row.city || null, at: iso };
        } else {
          out[ip] = { gov: null, region: null, city: null, at: iso };
        }
      });
    } catch (e) {
      for (const ip of chunk) out[ip] = { gov: null, region: null, city: null, at: iso, error: String(e.message || e) };
    }
    if (i + CHUNK < ips.length) await new Promise((r) => setTimeout(r, 4200)); // 15 req/min limit
  }
  return out;
}

/* ---------------------------------------------------------------- collectors */

const sources = [];
function recordSource(s) {
  sources.push(s);
}

async function collectBlocklistDe() {
  const services = [
    ["ssh", "ssh"], ["mail", "mail"], ["imap", "imap"], ["bots", "bots"],
    ["apache", "apache"], ["bruteforcelogin", "bruteforcelogin"], ["sip", "sip"], ["ftp", "ftp"],
  ];
  const perService = {};
  const ipToServices = new Map();
  let total = 0;
  let failed = [];

  for (const [key, path] of services) {
    const url = `https://lists.blocklist.de/lists/${path}.txt`;
    try {
      const r = await fetchText(url);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const ips = parseIpList(r.text);
      perService[key] = ips.length;
      total += ips.length;
      for (const ip of ips) {
        if (!ipToServices.has(ip)) ipToServices.set(ip, []);
        ipToServices.get(ip).push(key);
      }
    } catch (e) {
      failed.push(`${key}: ${e.message || e}`);
      perService[key] = null;
    }
  }

  // The combined list is the widest net; use it for "is this IP listed at all".
  let allIps = [];
  try {
    const r = await fetchText("https://lists.blocklist.de/lists/all.txt");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    allIps = parseIpList(r.text);
    recordSource({
      id: "blocklistde", name: "Blocklist.de", url: "https://lists.blocklist.de/lists/all.txt",
      kind: "blocklist", ok: true, http_status: r.status, bytes: r.bytes, items: allIps.length,
      note: "IPs their sensors saw attacking, refreshed continuously. Membership is a listing, not a packet count.",
      services: perService, failed_services: failed,
    });
  } catch (e) {
    recordSource({
      id: "blocklistde", name: "Blocklist.de", url: "https://lists.blocklist.de/lists/all.txt",
      kind: "blocklist", ok: false, error: String(e.message || e),
      note: "IPs their sensors saw attacking, refreshed continuously.",
      services: perService, failed_services: failed,
    });
  }
  return { allIps, perService, ipToServices };
}

async function collectCins() {
  const url = "https://cinsscore.com/list/ci-badguys.txt";
  try {
    const r = await fetchText(url);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const ips = parseIpList(r.text);
    recordSource({
      id: "cins", name: "CINSscore CI Army", url, kind: "blocklist", ok: true,
      http_status: r.status, bytes: r.bytes, items: ips.length,
      note: "Scored list of IPs seen attacking, from CINSscore's sensor network.",
    });
    return ips;
  } catch (e) {
    recordSource({ id: "cins", name: "CINSscore CI Army", url, kind: "blocklist", ok: false, error: String(e.message || e) });
    return [];
  }
}

async function collectIsc() {
  const out = { topIps: [], topPorts: [], portsDate: null, sources: [] };

  try {
    const rows = await fetchJson("https://isc.sans.edu/api/topips/records/2000?json");
    out.topIps = (Array.isArray(rows) ? rows : []).map((r) => ({
      ip: r.source, reports: Number(r.reports) || 0, targets: Number(r.targets) || 0,
    })).filter((r) => r.ip);
    recordSource({
      id: "isc-topips", name: "SANS ISC / DShield — top attacking IPs",
      url: "https://isc.sans.edu/api/topips/records/2000?json", kind: "sensor", ok: true, items: out.topIps.length,
      note: "DShield sensor network: reports = packets blocked from that IP, targets = distinct destination IPs.",
    });
  } catch (e) {
    recordSource({
      id: "isc-topips", name: "SANS ISC / DShield — top attacking IPs",
      url: "https://isc.sans.edu/api/topips/records/2000?json", kind: "sensor", ok: false, error: String(e.message || e),
    });
  }

  // ISC publishes a day's top targeted ports only after the day closes, so ask
  // for the newest date that actually has rows (today is normally empty).
  for (let back = 0; back <= 4; back++) {
    const d = new Date(now.getTime() - back * 86400000);
    const day = d.toISOString().slice(0, 10);
    const url = `https://isc.sans.edu/api/topports/records/10/${day}?json`;
    try {
      const j = await fetchJson(url);
      const rows = Object.values(j || {}).filter((x) => x && x.targetport !== undefined);
      if (rows.length) {
        out.topPorts = rows.map((r) => ({
          port: Number(r.targetport), records: Number(r.records) || 0,
          targets: Number(r.targets) || 0, sources: Number(r.sources) || 0, rank: Number(r.rank) || 0,
        })).sort((a, b) => a.rank - b.rank);
        out.portsDate = day;
        recordSource({
          id: "isc-topports", name: "SANS ISC / DShield — top targeted ports",
          url: `https://isc.sans.edu/api/topports/records/10/{date}?json`, kind: "sensor", ok: true,
          items: out.topPorts.length, day,
          note: "Global top 10 destination ports from the DShield sensor network. Not Egypt-specific.",
        });
        break;
      }
    } catch (e) {
      if (back === 4) {
        recordSource({
          id: "isc-topports", name: "SANS ISC / DShield — top targeted ports",
          url: "https://isc.sans.edu/api/topports/records/10/{date}?json", kind: "sensor", ok: false,
          error: String(e.message || e),
        });
      }
    }
  }
  if (!out.topPorts.length && !sources.some((s) => s.id === "isc-topports")) {
    recordSource({
      id: "isc-topports", name: "SANS ISC / DShield — top targeted ports",
      url: "https://isc.sans.edu/api/topports/records/10/{date}?json", kind: "sensor", ok: false,
      error: "no day with data in the last 5 days",
    });
  }

  try {
    const rows = await fetchJson("https://isc.sans.edu/api/sources/attacks/100?json");
    out.sources = (Array.isArray(rows) ? rows : []).map((r) => ({
      ip: r.ip, attacks: Number(r.attacks) || 0, count: Number(r.count) || 0,
    })).filter((r) => r.ip);
  } catch {
    out.sources = [];
  }
  return out;
}

async function collectFeodo() {
  const url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";
  try {
    const rows = await fetchJson(url);
    const list = (Array.isArray(rows) ? rows : []).map((r) => ({
      ip: r.ip_address, port: r.port, status: r.status, malware: r.malware,
      asn: r.as_number, asName: r.as_name, country: r.country,
      firstSeen: r.first_seen, lastOnline: r.last_online,
    }));
    recordSource({
      id: "feodo", name: "abuse.ch Feodo Tracker — botnet C2 list", url, kind: "c2", ok: true, items: list.length,
      note: "Command-and-control servers of known botnets. The country field is the C2 host's location, not the victim's.",
    });
    return list;
  } catch (e) {
    recordSource({ id: "feodo", name: "abuse.ch Feodo Tracker — botnet C2 list", url, kind: "c2", ok: false, error: String(e.message || e) });
    return [];
  }
}

/* --------------------------------------------------------------------- main */

async function main() {
  console.log("fetching feeds…");
  const [blocklist, cins, isc, feodo, geo] = await Promise.all([
    collectBlocklistDe(),
    collectCins(),
    collectIsc(),
    collectFeodo(),
    loadGeoIp().catch((e) => {
      recordSource({
        id: "iptoasn", name: "iptoasn.com IPv4 routing table (ASN + country)", url: "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz",
        kind: "reference", ok: false, error: String(e.message || e),
      });
      return null;
    }),
  ]);

  if (!geo) {
    console.error("fatal: no geoip database, cannot attribute anything to Egypt");
    process.exit(1);
  }
  recordSource({
    id: "iptoasn", name: "iptoasn.com IPv4 routing table (ASN + country)",
    url: "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz", kind: "reference", ok: true, items: geo.rows,
    note: "Used to decide which IPs belong to Egyptian networks, and to name the ASN. Country = network registration.",
  });

  // ---- which IPs are Egyptian, and where did we see them
  const egyptIps = new Map(); // ip -> {feeds:Set, services:Set, reports, targets, asn, asName}
  const touch = (ip) => {
    if (!egyptIps.has(ip)) egyptIps.set(ip, { feeds: new Set(), services: new Set(), reports: 0, targets: 0 });
    return egyptIps.get(ip);
  };

  const globalCountries = new Map();
  let globalCounted = 0;
  const countCountry = (cc) => {
    if (!cc) return;
    globalCounted++;
    globalCountries.set(cc, (globalCountries.get(cc) || 0) + 1);
  };

  for (const ip of blocklist.allIps) {
    const g = geo.lookup(ip);
    countCountry(g && g.cc);
    if (g && g.cc === "EG") {
      const e = touch(ip);
      e.feeds.add("blocklistde");
      for (const s of blocklist.ipToServices.get(ip) || []) e.services.add(s);
    }
  }
  for (const ip of cins) {
    const g = geo.lookup(ip);
    countCountry(g && g.cc);
    if (g && g.cc === "EG") touch(ip).feeds.add("cins");
  }
  for (const r of isc.topIps) {
    const g = geo.lookup(r.ip);
    countCountry(g && g.cc);
    if (g && g.cc === "EG") {
      const e = touch(r.ip);
      e.feeds.add("isc-topips");
      e.reports += r.reports;
      e.targets += r.targets;
    }
  }
  for (const r of feodo) {
    if (r.country === "EG") {
      const e = touch(r.ip);
      e.feeds.add("feodo");
      e.services.add("c2");
    }
  }

  const egyptIpList = [...egyptIps.keys()];

  // ---- governorate labels (cached)
  const cache = readJsonSafe(CACHE_FILE, {});
  const need = egyptIpList.filter((ip) => !cache[ip]);
  if (need.length) {
    console.log(`geolocating ${need.length} new Egyptian IP(s)…`);
    const fresh = await geolocateBatch(need);
    Object.assign(cache, fresh);
    writeFileSync(CACHE_FILE, JSON.stringify(cache, null, 0));
  }

  const byGov = new Map();
  const byAsn = new Map();
  const byService = new Map();
  const ips = [];
  let unknownGov = 0;

  for (const ip of egyptIpList) {
    const e = egyptIps.get(ip);
    const g = geo.lookup(ip) || {};
    const c = cache[ip] || {};
    const gov = c.gov || null;
    if (!gov) unknownGov++;
    else byGov.set(gov, (byGov.get(gov) || 0) + 1);

    const asnKey = g.asn || "unknown";
    if (!byAsn.has(asnKey)) byAsn.set(asnKey, { asn: asnKey, name: g.asName || "", count: 0 });
    byAsn.get(asnKey).count++;

    for (const s of e.services) byService.set(s, (byService.get(s) || 0) + 1);

    ips.push({
      ip,
      asn: g.asn || null,
      asName: g.asName || null,
      feeds: [...e.feeds],
      services: [...e.services],
      gov,
      region: c.region || null,
      city: c.city || null,
      reports: e.reports || 0,
      targets: e.targets || 0,
    });
  }

  ips.sort((a, b) => b.reports - a.reports || a.ip.localeCompare(b.ip));

  const egyptShareOfAttackers = globalCounted ? (100 * egyptIpList.length) / globalCounted : null;

  const prev = readJsonSafe(OUT_FILE, null);
  const prevIps = new Set((prev?.egypt?.ips || []).map((x) => x.ip));
  const newIps = egyptIpList.filter((ip) => !prevIps.has(ip));

  // Real accumulated history: every run appends one point, capped in history.json.
  const hist = readJsonSafe(HIST_FILE, { points: [] });
  hist.points.push({
    t: iso,
    egypt_ips: egyptIpList.length,
    scanned_pool: globalCounted,
    feeds_ok: sources.filter((s) => s.ok).length,
    feeds_total: sources.length,
  });
  hist.points = hist.points.slice(-720);
  writeFileSync(HIST_FILE, JSON.stringify(hist, null, 0));

  // Optional own sensor. Nothing is shown for this layer unless a honeypot
  // actually wrote data/honeypot.json; there is no placeholder number.
  const hpRaw = readJsonSafe(join(DATA_DIR, "honeypot.json"), null);
  let targetSide;
  if (hpRaw && hpRaw.events > 0) {
    const hpCountries = new Map();
    for (const s of hpRaw.sources || []) {
      const g = geo.lookup(s.ip);
      const cc = (g && g.cc) || "??";
      hpCountries.set(cc, (hpCountries.get(cc) || 0) + s.count);
    }
    targetSide = {
      available: true,
      kind: "own-sensor",
      reason: "Counted by a honeypot this project runs. Connections only, no payloads.",
      honeypot: {
        deployed: true,
        last_seen: hpRaw.last_seen,
        window_hours: hpRaw.window_hours,
        events: hpRaw.events,
        unique_sources: hpRaw.unique_sources,
        by_port: (hpRaw.by_port || []).slice(0, 8),
        by_country: [...hpCountries.entries()].map(([cc, count]) => ({ cc, count }))
          .sort((a, z) => z.count - a.count).slice(0, 8),
      },
    };
  } else {
    targetSide = {
      available: false,
      reason:
        "No free, key-less public feed reports attacks by destination country. Every feed used here describes attackers (source), not victims (target).",
      honeypot: { deployed: false, last_seen: null },
    };
  }

  const data = {
    schema: 1,
    generated_at: iso,
    window: "hourly snapshot",
    sources,
    egypt: {
      unique_ips: egyptIpList.length,
      unknown_governorate: unknownGov,
      by_asn: [...byAsn.values()].sort((a, b) => b.count - a.count).slice(0, 10),
      by_governorate: [...byGov.entries()].map(([gov, count]) => ({ gov, count })).sort((a, b) => b.count - a.count),
      by_service: [...byService.entries()].map(([service, count]) => ({ service, count })).sort((a, b) => b.count - a.count),
      share_of_scanned_pool_pct: egyptShareOfAttackers === null ? null : Number(egyptShareOfAttackers.toFixed(3)),
      scanned_pool: globalCounted,
      new_since_last_run: newIps,
      ips: ips.slice(0, 400),
      ips_truncated: Math.max(0, ips.length - 400),
    },
    global: {
      top_source_countries: [...globalCountries.entries()]
        .map(([cc, count]) => ({ cc, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 12),
      top_ports: isc.topPorts,
      top_ports_day: isc.portsDate,
      isc_top_attacking: isc.sources.slice(0, 10),
    },
    target_side: targetSide,
    series: hist.points.slice(-168),
    honesty: {
      governorate_precision:
        "Governorate labels come from ip-api.com for each IP; the provider resolves most Egyptian addresses to the ISP's hub city, so counts are ISP-level, not street-level.",
      country_precision:
        "Egyptian networks are identified from the iptoasn routing table (network registration), not from a live geo-IP lookup.",
      listings_vs_events:
        "Blocklist membership is a listing, not an attack count. Only the SANS ISC fields 'reports' and 'targets' are event counts.",
    },
  };

  writeFileSync(OUT_FILE, JSON.stringify(data, null, 1));
  console.log(
    `wrote ${OUT_FILE}: ${data.egypt.unique_ips} Egyptian IPs, ` +
    `${sources.filter((s) => s.ok).length}/${sources.length} feeds ok`
  );
}

main().catch((e) => {
  console.error("build failed:", e);
  process.exit(1);
});
