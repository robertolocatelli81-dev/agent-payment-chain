// Many questions to js/apc_read.mjs and js/apc_bank.mjs in one process, for tests/test_js_reader.py and tests/test_bank_js.py: one JSON array on standard input, one on standard output.
import crypto from "node:crypto";
import fs from "node:fs";
import { Bad, canonical, ed25519, extends_, includes, reason, run, strictJson, verifyTwo } from "../js/apc_read.mjs";
import { run as bank } from "../js/apc_bank.mjs";

const b = (x) => Buffer.from(x, "hex");
const asked = {
  run: (argv, of = run, ...more) => {
    const lines = [], log = console.log;
    console.log = (x) => lines.push(x + "\n");
    console.error = () => {};
    try { return [of(argv, ...more), lines.join("")]; } catch (e) { reason(e); return [64, lines.join("")]; } finally { console.log = log; }
  },
  bank: (argv, now) => asked.run(argv, bank, now),
  json: (path) => {
    let doc;
    try { doc = strictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(path))); } catch (e) { reason(e); return "refused"; }
    try { return crypto.createHash("sha256").update(canonical(doc)).digest("hex"); } catch (e) { if (!(e instanceof Bad)) throw e; return "not canonical"; }
  },
  signed: (path, key) => verifyTwo(strictJson(fs.readFileSync(path, "utf8")), key, null),
  ed25519: (k, m, s) => ed25519(b(k), b(m), b(s)),
  includes: (i, n, leaf, path, top) => includes(BigInt(i), BigInt(n), b(leaf), path.map(b), b(top)),
  extends: (m, n, path, old, top) => extends_(BigInt(m), BigInt(n), path.map(b), b(old), b(top)),
};
const out = JSON.parse(fs.readFileSync(0, "utf8")).map(([what, ...args]) => {
  try { return asked[what](...args); } catch (e) { return "crash: " + e.stack; }
});
fs.writeFileSync(1, JSON.stringify(out));
