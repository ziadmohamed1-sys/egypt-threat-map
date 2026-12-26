#!/usr/bin/env node
/**
 * Egypt-facing honeypot.
 *
 * This is the only honest way to get "attacks against Egypt" numbers: run a
 * sensor inside Egypt and count what arrives. It records the source address,
 * the destination port and the time of every connection. It records no
 * payload and runs no service, so nothing is exploitable on it.
 *
 * Deploy on any free-tier VM (Oracle Cloud free tier, Fly.io, a spare Pi on a
 * home line). Bind high ports, or use iptables to forward 22/23/80/443 to them
 * so the common scanners find it.
 *
 *   HONEYPOT_PORTS=2222,2323,8080,8443 node honeypot/server.mjs
 *   node honeypot/aggregate.mjs          # writes data/honeypot.json
 *
 * The aggregator output is merged by scripts/build-data.mjs into
 * target_side.honeypot, which the page shows as a separate, clearly-labelled
 * layer. Without it, the page states plainly that the layer is empty.
 */

import net from "node:net";
import fs from "node:fs";
import { dirname } from "node:path";
import { mkdirSync } from "node:fs";

const PORTS = (process.env.HONEYPOT_PORTS || "2222,2323,8080,8443")
  .split(",").map((p) => Number(p.trim())).filter(Boolean);
const OUT = process.env.HONEYPOT_OUT || "honeypot/events.ndjson";

mkdirSync(dirname(OUT), { recursive: true });

function log(obj) {
  fs.appendFile(OUT, JSON.stringify(obj) + "\n", () => {});
}

for (const port of PORTS) {
  const server = net.createServer((sock) => {
    const ev = {
      ts: new Date().toISOString(),
      src: (sock.remoteAddress || "").replace(/^::ffff:/, ""),
      sport: sock.remotePort,
      port,
    };
    log(ev);
    // A short, static banner. Nothing interactive, nothing that can be used.
    try { sock.write("SSH-2.0-OpenSSH_9.6\r\n"); } catch {}
    setTimeout(() => sock.destroy(), 1200);
    sock.on("error", () => {});
  });
  server.on("error", (e) => console.error(`port ${port}: ${e.message}`));
  server.listen(port, () => console.log(`listening on ${port}`));
}

process.on("SIGTERM", () => process.exit(0));
