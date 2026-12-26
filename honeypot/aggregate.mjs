#!/usr/bin/env node
/**
 * Fold honeypot/events.ndjson into data/honeypot.json.
 * Keeps the last 24 hours, counts by destination port and by source address.
 * scripts/build-data.mjs then adds the country for each source address.
 */

import { readFileSync, writeFileSync, existsSync } from "node:fs";

const IN = process.env.HONEYPOT_OUT || "honeypot/events.ndjson";
const OUT = "data/honeypot.json";
const WINDOW_MS = 24 * 3600 * 1000;

if (!existsSync(IN)) {
  console.log("no honeypot events yet; nothing written");
  process.exit(0);
}

const cutoff = Date.now() - WINDOW_MS;
const events = [];
for (const line of readFileSync(IN, "utf8").split("\n")) {
  if (!line.trim()) continue;
  try {
    const e = JSON.parse(line);
    if (Date.parse(e.ts) >= cutoff) events.push(e);
  } catch {}
}

const byPort = new Map();
const bySrc = new Map();
for (const e of events) {
  byPort.set(e.port, (byPort.get(e.port) || 0) + 1);
  bySrc.set(e.src, (bySrc.get(e.src) || 0) + 1);
}

writeFileSync(OUT, JSON.stringify({
  generated_at: new Date().toISOString(),
  window_hours: 24,
  events: events.length,
  unique_sources: bySrc.size,
  by_port: [...byPort.entries()].map(([port, n]) => ({ port, count: n })).sort((a, b) => b.count - a.count),
  sources: [...bySrc.entries()].map(([ip, n]) => ({ ip, count: n })).sort((a, b) => b.count - a.count).slice(0, 200),
  last_seen: events.length ? events[events.length - 1].ts : null,
}, null, 1));

console.log(`wrote ${OUT}: ${events.length} events from ${bySrc.size} sources in the last 24h`);
