#!/usr/bin/env node
/* apc_read.mjs: a second reader, in JavaScript, of the records apc_guard.py --sign makes (SPEC 32.44). Offline, Node alone, no package.

  node js/apc_read.mjs decisions PUBLIC_KEY RECORDS.jsonl [--head SHA256] [--ml-dsa-key FILE] [--risk FILE --risk-key KEY [--risk-ml-dsa-key FILE]]
                                       [--closure FILE --closure-key KEY [--closure-ml-dsa-key FILE] [--closure-acts FILE --closure-acts-key KEY [--closure-acts-ml-dsa-key FILE]]]
  node js/apc_read.mjs check KEY HEAD.json RECORD.json PROOF.json [--ml-dsa-key FILE]
  node js/apc_read.mjs grown KEY OLD_HEAD.json HEAD.json PROOF.json [--ml-dsa-key FILE]

`decisions` is apc_decisions.py; `check` and `grown` are those of apc_log.py: the same arguments, the same lines on standard output, byte for byte, and
the same exit codes (0 every record holds, or shown; 1 one does not, or not shown; 64 usage, or a file outside the grammar). What the answers mean, and
what they do not show, is written in those two programs. The words on standard error are this program's own.
It signs nothing and reads no payment: a bundle is verified by apc_verify.py, in Python only.
Node 20 or later; for --ml-dsa-key one whose `node -p process.versions.openssl` says 3.5 or later, and exit 64 with an older one. */
import crypto from "node:crypto";
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const MAX_DEPTH = 64, MAX_BYTES = 64 * 2 ** 20, MAX_DIGITS = 4300;
const RECORD = "apc-guard-decision/3", RISK = "apc-risk-acceptance/1", HEAD = "apc-decision-head/1", PROOF = "apc-decision-proof/1";
const PAY_DOES_NOT_SHOW = "that the payment was within the mandate's total: only what this guard allowed is counted";

export class Bad extends Error {}
const need = (ok, why) => { if (!ok) throw new Bad(why); };

// ---------------------------------------------------------------- JSON: an object is a Map, a whole number a number or a bigint, any other number FLOAT
const FLOAT = Symbol("a number that is not whole");
const ESCAPES = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };

/** SPEC 1 and 29.1: one JSON text, or Bad. Not JSON.parse, which keeps the last of two members with one name and rounds a long number in silence. */
export function strictJson(text) {
  let i = 0;
  const space = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  const string = () => {
    let out = "";
    for (i++; ;) {
      need(i < text.length, "not JSON: a string without its end");
      const c = text[i++];
      if (c === '"') { need(out.isWellFormed(), "a string holds an unpaired UTF-16 surrogate"); return out; }
      need(c >= " ", "not JSON: a control character in a string");
      if (c !== "\\") { out += c; continue; }
      const e = text[i++];
      if (e === "u") {
        const hex = text.slice(i, i + 4);
        need(/^[0-9a-fA-F]{4}$/.test(hex), "not JSON: an escape");
        out += String.fromCharCode(parseInt(hex, 16));
        i += 4;
      } else {
        need(e !== undefined && Object.hasOwn(ESCAPES, e), "not JSON: an escape");
        out += ESCAPES[e];
      }
    }
  };
  const number = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/y;
  const value = (depth) => {
    space();
    const c = text[i];
    if (c === '"') return string();
    if (c === "{" || c === "[") {
      need(depth < MAX_DEPTH, `JSON nested deeper than ${MAX_DEPTH}`);
      const end = c === "{" ? "}" : "]", out = c === "{" ? new Map() : [];
      i++;
      space();
      if (text[i] === end) { i++; return out; }
      for (; ;) {
        if (c === "{") {
          space();
          need(text[i] === '"', "not JSON: a member name");
          const k = string();
          need(!out.has(k), "a member name twice");
          space();
          need(text[i++] === ":", "not JSON: a colon");
          out.set(k, value(depth + 1));
        } else out.push(value(depth + 1));
        space();
        const next = text[i++];
        if (next === end) return out;
        need(next === ",", "not JSON: a comma");
      }
    }
    for (const [word, v] of [["true", true], ["false", false], ["null", null]]) if (text.startsWith(word, i)) { i += word.length; return v; }
    number.lastIndex = i;
    const m = number.exec(text);
    need(m, "not JSON: a value");
    i = number.lastIndex;
    if (m[1] !== undefined || m[2] !== undefined) { need(Number.isFinite(Number(m[0])), "a number outside the double range"); return FLOAT; }
    need(m[0].replace("-", "").length <= MAX_DIGITS, `an integer of more than ${MAX_DIGITS} digits`);
    const n = Number(m[0]);
    return Number.isSafeInteger(n) ? n : BigInt(m[0]);          // -0 is written 0 by String and by JSON
  };
  const out = value(0);
  space();
  need(i === text.length, "not JSON: more after the value");
  return out;
}

/** The value as JSON, members in order. ascii: as Python's json.dumps writes it. */
export function write(v, comma, colon, ascii) {
  if (v instanceof Map) return "{" + [...v.keys()].sort().map((k) => write(k, comma, colon, ascii) + colon + write(v.get(k), comma, colon, ascii)).join(comma) + "}";
  if (Array.isArray(v)) return "[" + v.map((x) => write(x, comma, colon, ascii)).join(comma) + "]";
  if (typeof v !== "string") return String(v);
  const s = JSON.stringify(v);
  return ascii ? s.replace(/[\x7f-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) : s;
}

/** RFC 8785 for what a record holds (apc_report.canonical), in bytes. */
export function canonical(v) {
  const look = (x) => {
    if (x instanceof Map) for (const [k, y] of x) { need(/^[\x00-\x7f]*$/.test(k), "a member name that is not ASCII"); look(y); }
    else if (Array.isArray(x)) x.forEach(look);
    else need(x !== FLOAT && typeof x !== "bigint", "a number that is not whole, or beyond 2^53");
  };
  look(v);
  return Buffer.from(write(v, ",", ":", false), "utf8");
}

// ---------------------------------------------------------------- signatures
const sha256 = (...parts) => { const h = crypto.createHash("sha256"); for (const x of parts) h.update(x); return h.digest(); };
const hex = (n) => new RegExp(`^[0-9a-f]{${n}}$`);
const HEX32 = hex(64);
const isHash = (v) => typeof v === "string" && HEX32.test(v);
const whole = (v) => typeof v === "number" || typeof v === "bigint";

const P = 2n ** 255n - 19n, L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (x) => ((x % P) + P) % P;
const pow = (b, e) => { let r = 1n; for (b = mod(b); e; e >>= 1n) { if (e & 1n) r = r * b % P; b = b * b % P; } return r; };
const D = mod(-121665n * pow(121666n, P - 2n)), ROOT = pow(2n, (P - 1n) / 4n);

/** RFC 8032 5.1.3, or null. */
function point(bytes) {
  const n = BigInt("0x" + Buffer.from(bytes).reverse().toString("hex")), sign = n >> 255n, y = n & (2n ** 255n - 1n);
  if (y >= P) return null;
  const u = mod(y * y - 1n), v = mod(D * y * y + 1n);
  let x = u * pow(v, 3n) * pow(u * pow(v, 7n), (P - 5n) / 8n) % P;
  if (mod(v * x * x) !== u) { if (mod(v * x * x) !== mod(-u)) return null; x = x * ROOT % P; }
  if (x === 0n && sign) return null;
  if ((x & 1n) !== sign) x = P - x;
  return [x, y, 1n, x * y % P];
}

function add([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = mod((y1 - x1) * (y2 - x2)), b = mod((y1 + x1) * (y2 + x2)), c = mod(2n * D * t1 * t2), d = mod(2n * z1 * z2);
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function vanishes(k, p) {       // [k]p is the neutral point
  let r = [0n, 1n, 1n, 0n];
  for (; k; k >>= 1n) { if (k & 1n) r = add(r, p); p = add(p, p); }
  return r[0] === 0n && r[1] === r[2];
}

const goodKeys = new Map();
/** RFC 8032 5.1.7, with a key in the subgroup of order L and an R not of small order (SPEC 32.29 (a)): under a key of small order anyone signs. */
export function ed25519(key, message, signature) {
  const name = key.toString("hex");
  if (!goodKeys.has(name)) { const a = point(key); goodKeys.set(name, a !== null && !vanishes(8n, a) && vanishes(L, a)); }
  const r = point(signature.subarray(0, 32));
  if (!goodKeys.get(name) || r === null || vanishes(8n, r)) return false;
  return crypto.verify(null, message, crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key]), format: "der", type: "spki" }), signature);
}

function mlDsa65(key, message, signature) {
  let k;
  try {
    k = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"), key]), format: "der", type: "spki" });
  } catch { throw new Bad("ML-DSA-65 needs a Node with OpenSSL 3.5 or later (node -p process.versions.openssl)"); }
  return crypto.verify(null, message, k, signature);
}

const closed = (v, members) => v instanceof Map && v.size === members.length && members.every((k) => v.has(k));
const ONE = ["apc_signed_report", "report", "public_key", "key_id", "signature"], THREE = [...ONE, ...["key_sha256", "signature"].map((k) => "ml_dsa_65_" + k)];

/** apc_report.verify_two: [what is said of the Ed25519 signature, what is known of the ML-DSA-65 one]. */
export function verifyTwo(signed, key, mlKey) {
  const version = signed instanceof Map ? signed.get("apc_signed_report") : null;
  need(version === 1 || version === 3, "not a signed report of version 1 or 3");
  need(closed(signed, version === 1 ? ONE : THREE), "not a signed report (closed members)");
  const is = (k, n) => typeof signed.get(k) === "string" && hex(n).test(signed.get(k)), bytes = (k) => Buffer.from(signed.get(k), "hex");
  need(is("public_key", 64) && is("signature", 128) && (version === 1 || is("key_id", 16) && is("ml_dsa_65_key_sha256", 64) && is("ml_dsa_65_signature", 6618)),
    "a key or a signature: not its bytes in lowercase hex");
  const message = (domain, body) => Buffer.concat([Buffer.from(domain), canonical(body)]), pub = bytes("public_key");
  const both = version === 1 ? null : message("apc-report-v3\n", new Map(["report", "public_key", "ml_dsa_65_key_sha256"].map((k) => [k, signed.get(k)])));
  const held = signed.get("key_id") !== sha256(pub).toString("hex").slice(0, 16) ? "failed:key_id_not_the_key" : key !== signed.get("public_key") ? "failed:signed_by_another_key"
    : ed25519(pub, both ?? message("apc-report-v1\n", signed.get("report")), bytes("signature")) ? "verified" : "failed:signature_invalid";
  if (version === 1) return [held, "absent"];
  if (mlKey === null) return [held, "key_not_given"];
  if (sha256(mlKey).toString("hex") !== signed.get("ml_dsa_65_key_sha256")) return [held, "failed:signed_by_another_key"];
  return [held, mlDsa65(mlKey, both, bytes("ml_dsa_65_signature")) ? "verified" : "failed:signature_invalid"];
}

// ---------------------------------------------------------------- the decisions (apc_decisions.py)
const FACTS = ["format", "n", "previous_sha256", "decision", "bundle_sha256", "evaluated_at", "mandate_sha256", "status", "status_max_age"];
const NEW = ["budget_unit", "payment_sha256", "evidence"], ADDED = { "apc-guard-decision/1": [], "apc-guard-decision/2": ["gap_loss"], [RECORD]: ["gap_loss", ...NEW] };
const EVIDENCE_DOES_NOT_SHOW = "that nothing else was available, that a record named is true, or that it was read at that time: it is what the signer of this record declared";
const ENTRY = ["record", "record_sha256", "source", "method", "verifier", "outcome", "observed_at", "time_token_sha256", "payment_sha256"];
const NOTHING_READ = ["not_found", "source_not_reached"], OUTCOMES = ["verified", "failed", "not_checked", "incomplete_or_conflicting", ...NOTHING_READ];
const MORE = { pay: ["amount", "currency", "executable_until"], stop: ["reason"] };
const nullOr = (test) => (v) => v === null || test(v);
const filled = (v) => typeof v === "string" && v !== "";
/** 1 to `most` characters, all of them printable (Python's str.isprintable), no space at the ends of what follows the first `start`. */
const words = (v, start = 0, most = 300) => typeof v === "string" && v.length > start && [...v].length <= most && !/[\p{C}\p{Zl}\p{Zp}]|(?! )\p{Zs}/u.test(v)
  && !v.slice(start).startsWith(" ") && !v.endsWith(" ");

/** SPEC 32.57 (b): apc_guard.entry. */
const isEntry = (e) => closed(e, ENTRY) && ["record", "source", "method", "verifier"].every((k) => words(e.get(k))) && OUTCOMES.includes(e.get("outcome"))
  && ["record_sha256", "time_token_sha256", "payment_sha256"].every((k) => e.get(k) === "none" || isHash(e.get(k))) && (e.get("record_sha256") === "none") === NOTHING_READ.includes(e.get("outcome"))
  && whole(e.get("observed_at")) && e.get("observed_at") >= 0;

/** SPEC 32.57: apc_guard.evidence and the checks beside it in apc_decisions.read. */
function readEvidence(g, d) {
  const had = g("evidence"), payment = g("payment_sha256"), why = `not ${RECORD}: evidence`;
  need(["major", "minor", "not_given"].includes(g("budget_unit")) && (isHash(payment) || payment === null && d === "stop"), why);
  if (had === "not_looked" || had === "not_stated") return;
  need(closed(had, ["authorization_nonce", "records"]) && Array.isArray(had.get("records")), why);
  const nonce = had.get("authorization_nonce"), list = had.get("records");
  need((nonce === null || typeof nonce === "string" && nonce.startsWith("0x") && isHash(nonce.slice(2)) && payment !== null) && list.length >= 1 && list.length <= 16, why);
  for (const e of list) {
    need(isEntry(e) && e.get("observed_at") <= g("evaluated_at") && ["none", payment].includes(e.get("payment_sha256")), why);
  }
  need(new Set(list.map((e) => JSON.stringify([e.get("record"), e.get("record_sha256"), e.get("source")]))).size === list.length, why);
}

function shownEvidence(r) {
  const out = Object.fromEntries(NEW.map((k) => [k, r.has(k) ? r.get(k) : "not_in_format_" + r.get("format").at(-1)]));
  if (out.evidence instanceof Map) {
    out.evidence = map({ authorization_nonce: out.evidence.get("authorization_nonce"),
      records: out.evidence.get("records").map((e) => new Map([...e, ["time_is", e.get("time_token_sha256") === "none" ? "the_signer_s_word" : "a_time_stamp_is_named_and_not_checked_here"]])) });
  }
  return r.has("evidence") && r.get("evidence") !== "not_stated" ? { ...out, evidence_does_not_show: EVIDENCE_DOES_NOT_SHOW } : out;
}

function readRecord(r) {
  const d = r instanceof Map ? r.get("decision") : null, f = d === "pay" || d === "stop" ? r.get("format") : null;
  need(typeof f === "string" && Object.hasOwn(ADDED, f) && closed(r, [...FACTS, ...ADDED[f], ...MORE[d]]), "not " + RECORD);
  const g = (k) => r.get(k);
  need(["n", "evaluated_at", "status_max_age"].every((k) => whole(g(k))) && g("n") >= 1 && g("status_max_age") >= 0 && g("evaluated_at") >= 0
    && isHash(g("bundle_sha256")) && [g("previous_sha256"), g("mandate_sha256")].every(nullOr(isHash)) && (g("n") === 1) === (g("previous_sha256") === null) && Array.isArray(g("status"))
    && (d === "stop" ? filled(g("reason")) : whole(g("amount")) && g("amount") >= 1 && filled(g("currency")) && g("mandate_sha256") !== null && nullOr(whole)(g("executable_until"))), "not " + RECORD);
  if (r.has("evidence")) readEvidence(g, d);
  if (r.has("gap_loss")) need(["not_stated", "no_rule_found"].includes(g("gap_loss")) || words(g("gap_loss"), 5) && g("gap_loss").startsWith("rule:"), "gap_loss");
  for (const h of g("status")) need(closed(h, ["artifact", "status_as_of", "status_snapshot_sha256"]) && filled(h.get("artifact")) && nullOr(whole)(h.get("status_as_of"))
    && nullOr(isHash)(h.get("status_snapshot_sha256")), `not ${RECORD}: status`);
  need(new Set(g("status").map((h) => h.get("artifact"))).size === g("status").length, `not ${RECORD}: status names a hop twice`);
  return r;
}

function judge(r) {
  if (r.get("decision") === "stop") return ["refused", r.get("reason")];
  const at = r.get("evaluated_at"), hops = r.get("status").map((h) => [h.get("status_snapshot_sha256"), h.get("status_as_of")]), until = r.get("executable_until");
  if (hops.some(([shot, t]) => shot !== null && t !== null && at - t > r.get("status_max_age"))) return ["stale", "status_too_old"];
  if (until !== null && until < at) return ["unresolved", "payment_window_closed_before_the_decision"];
  for (const [shot, t] of hops) {
    if (shot === null) return ["unresolved", "status_snapshot_missing"];
    if (t === null) return ["unresolved", "status_time_missing"];
    if (t > at) return ["unresolved", "status_later_than_the_decision"];
  }
  return ["allowed", null];
}

const map = (o) => new Map(Object.entries(o));

function decisions(docs, key, risks, mlKey, closing) {
  const out = [];
  let good = true, last = null;
  for (const signed of docs) {
    let [held, ml] = verifyTwo(signed, key, mlKey);
    if (held === "verified" && mlKey !== null && ml !== "verified") held = "ml_dsa_65:" + ml;
    const r = readRecord(signed.get("report")), guards = held === "verified", name = sha256(canonical(signed)).toString("hex");
    let [verdict, reason] = guards ? judge(r) : ["not_the_guard_s", held];
    if (last !== null && guards && (r.get("n") !== last[0] || r.get("previous_sha256") !== last[1])) [verdict, reason] = ["a_record_is_missing_or_changed_before_this_one", null];
    last = [r.get("n") + 1, name];
    good &&= verdict === "allowed" || verdict === "refused";
    out.push(map({
      n: r.get("n"), verdict, reason, bundle_sha256: r.get("bundle_sha256"), status_named: r.get("status").length > 0,
      status: r.get("status").map((h) => map({ artifact: h.get("artifact"), age: h.get("status_as_of") === null ? null : r.get("evaluated_at") - h.get("status_as_of"),
        snapshot_named: h.get("status_snapshot_sha256") !== null })),
      gap_loss: r.get("gap_loss") ?? "not_in_format_1", record_sha256: last[1], ml_dsa_65: ml, ...shownEvidence(r), ...(r.get("decision") === "pay" ? { pay_does_not_show: PAY_DOES_NOT_SHOW } : {}),
      ...(risks === undefined ? {} : { ...beside(last[1], r.get("bundle_sha256"), r.get("evaluated_at"), guards, risks), ...besideClosure(r, last[1], guards, closing) }),
    }));
  }
  return [out, good];
}

// ---------------------------------------------------------------- the risk records (apc_risk.py)
const WHO = ["organisation", "role"];
const SHAPE = { format: null, bearer: WHO, authority: ["act", "act_sha256"], decision: ["risk", "payments", "accepted_at", "conditions"],
  limits: ["suspend", "restrict", "approve_beyond"], review: ["review", "disputes", "close"], loss: null };

function readRisk(r) {
  need(closed(r, Object.keys(SHAPE)) && Object.entries(SHAPE).every(([k, members]) => members === null || closed(r.get(k), members)), "not " + RISK);
  const who = [r.get("bearer"), ...r.get("limits").values(), ...r.get("review").values()], d = r.get("decision"), a = r.get("authority"), loss = r.get("loss"), paid = d.get("payments");
  need(r.get("format") === RISK && who.every((w) => closed(w, WHO) && WHO.every((k) => words(w.get(k)))) && words(a.get("act")) && nullOr(isHash)(a.get("act_sha256")) && words(d.get("risk"))
    && Array.isArray(paid) && paid.length > 0 && paid.every(isHash) && new Set(paid).size === paid.length && nullOr((x) => whole(x) && x >= 0)(d.get("accepted_at"))
    && Array.isArray(d.get("conditions")) && d.get("conditions").every((x) => words(x))
    && (loss === "not_established" || ["rule:", "contract:"].some((k) => words(loss, k.length) && loss.startsWith(k))), "not " + RISK);
  return r;
}

function signedRecords(path, key, mlKey, read) {
  const good = [], bad = [];
  let lines, more = 0;       // as apc_risk.py: the lines that cannot be read are said up to 100, then counted
  try { lines = linesOf(file(path)); } catch (e) { return [good, ["the file: " + reason(e)]]; }
  lines.forEach((line, n) => {
    try {
      need(line !== "", "an empty line");
      const signed = strictJson(line), [held, ml] = verifyTwo(signed, key, mlKey);
      good.push([read(signed.get("report")), held === "verified" && (mlKey === null || ml === "verified"), sha256(canonical(signed)).toString("hex")]);
    } catch (e) { if (bad.length < 100) bad.push(`line ${n + 1}: ${reason(e)}`); else more++; }
  });
  if (more) bad.push(`${more} more lines cannot be read`);
  return [good, bad];
}

function timing(byRecord, accepted, at) {
  if (byRecord) return map({ finding: "after_the_decision", shown_by: "the_record_it_names" });
  if (accepted === null || accepted === at) return map({ finding: "not_established", reason: accepted === null ? "no_time_given" : "the_same_second" });
  return map({ finding: accepted < at ? "before_the_decision" : "after_the_decision", shown_by: "accepted_at_only" });
}

function beside(record, bundle, at, guards, given) {
  const no = (why) => ({ risk_acceptance: map({ state: "not_established", reason: why }), loss_allocation: "not_established" });
  if (given === null) return no("no_risk_record_given");
  if (!guards) return no("the_decision_is_not_the_guard_s");
  const here = given[0].filter(([r]) => r.get("decision").get("payments").some((x) => x === record || x === bundle)), mine = here.filter((x) => x[1]);
  if (mine.length > 1) return no("more_than_one_risk_record");
  if (mine.length === 0) return no(here.length ? "not_signed_by_that_key" : given[1].length ? "a_risk_record_cannot_be_read" : "no_risk_record_names_this_decision");
  const [r, , name] = mine[0];
  const accepted = r.get("decision").get("accepted_at"), byRecord = r.get("decision").get("payments").includes(record);
  if (byRecord && accepted !== null && accepted < at) return no("accepted_before_the_record_it_names");
  return { risk_acceptance: new Map([["state", "accepted"], ["risk_record_sha256", name], ["timing", timing(byRecord, accepted, at)], ...[...r].filter(([k]) => k !== "format" && k !== "loss")]), loss_allocation: r.get("loss") };
}

// ---------------------------------------------------------------- the closures (apc_closure.py)
const CLOSURE = "apc-closure/1", ACT = "apc-closure-authority/1", NOT_STATED = "not_stated";
const STEPS = { checked: ["by", "means"], reconciled: ["responsible", "by", "found"], escalation: ["by", "decision"], residual: ["uncertain", "decision", "by", "basis", "considered"],
  closed: ["by", "at", "reason"] };
const INSTEAD = ["not_looked", NOT_STATED, "not_in_format_1", "not_in_format_2"], OPEN = [...OUTCOMES.filter((x) => x !== "verified"), ...INSTEAD];
const CLOSURE_DOES_NOT_SHOW = "that the gap is filled, that these steps were taken or that the documents exist: it is what the signer of the closure declared";
const ACT_DOES_NOT_SHOW = "that the act is still in force, that who signed it could give that power, that the basis is a good one, or that the mandate was read as far as the act says: that is the word of who signed it";
const EXCLUSION_DOES_NOT_SHOW = "that the act is still in force, that who signed it could set that limit, that the mandate was read as far as the act says, or that the clause says what the outcome beside it says: no program judges its words, and none chooses between two acts";
const READ_DOES_NOT_SHOW = "that the mandate is the one in force, that it was read as far as the act says, or that it says no more than the act reports: that is the word of who signed the act";
const NOT_READ = "; nor what a part of a mandate that is not said to be read holds: it could exclude this, or accept it";
const WORD = "the_time_is_the_closer_s_word";
const isWho = (v) => closed(v, WHO) && WHO.every((k) => words(v.get(k)));
const isTime = (v) => whole(v) && v >= 0;
const isDocument = (v) => closed(v, ["document", "sha256"]) && words(v.get("document")) && (v.get("sha256") === "none" || isHash(v.get("sha256")));
const isSet = (v, test, least) => Array.isArray(v) && v.length >= least && v.every(test) && new Set(v).size === v.length;
const isExclusion = (v) => closed(v, ["outcome", "clause"]) && OPEN.includes(v.get("outcome")) && words(v.get("clause"), 0, 2000);
const text = (v) => write(v, ",", ":", false);         // two values are the same when their JSON is
const listed = (v) => (Array.isArray(v) ? v : [v]);

function readClosure(r) {
  const why = "not " + CLOSURE;
  need(closed(r, ["format", "decision_sha256", "unresolved", ...Object.keys(STEPS)]) && Object.entries(STEPS).every(([k, members]) => closed(r.get(k), members)), why);
  const g = (k, x) => r.get(k).get(x), left = r.get("unresolved"), decision = g("escalation", "decision"), had = g("residual", "considered");
  need(r.get("format") === CLOSURE && isHash(r.get("decision_sha256")) && (INSTEAD.includes(left) || Array.isArray(left) && left.length <= 16 && left.every(isEntry) && new Set(left.map(text)).size === left.length)
    && [g("checked", "by"), g("reconciled", "responsible"), g("reconciled", "by"), g("escalation", "by")].every((x) => x === NOT_STATED || isWho(x)) && isWho(g("residual", "by")) && isWho(g("closed", "by"))
    && [g("checked", "means"), g("reconciled", "found"), g("residual", "uncertain"), g("residual", "basis"), g("closed", "reason")].every((x) => words(x))
    && ["accepted", "not_accepted"].includes(g("residual", "decision"))
    && ["not_needed", "needed", NOT_STATED].includes(decision) && (g("escalation", "by") !== NOT_STATED || decision === NOT_STATED)
    && Array.isArray(had) && had.length <= 16 && had.every(isDocument) && new Set(had.map(text)).size === had.length && isTime(g("closed", "at")), why);
  return r;
}

const isMandate = (v) => closed(v, ["document", "version", "sha256", "read", "sections"]) && words(v.get("document")) && words(v.get("version")) && (v.get("sha256") === "none" || isHash(v.get("sha256")))
  && ["all", "part", "not_stated"].includes(v.get("read")) && isSet(v.get("sections"), (x) => words(x), v.get("read") === "part" ? 1 : 0) && v.get("sections").length <= (v.get("read") === "not_stated" ? 0 : 64);

function readAct(r) {
  const out = r instanceof Map ? r.get("excludes") : null;
  need(closed(r, ["format", "issued_by", "act", "may_accept", "mandate", "outcomes", "excludes", "decisions", "from", "until"]) && r.get("format") === ACT && isWho(r.get("issued_by")) && words(r.get("act"))
    && closed(r.get("may_accept"), [...WHO, "public_key"]) && WHO.every((k) => words(r.get("may_accept").get(k))) && isHash(r.get("may_accept").get("public_key"))
    && isMandate(r.get("mandate")) && Array.isArray(out) && out.every(isExclusion) && new Set(out.map((x) => x.get("outcome"))).size === out.length && isSet(r.get("outcomes"), (x) => OPEN.includes(x), out.length ? 0 : 1) && (r.get("decisions") === "any" || isSet(r.get("decisions"), isHash, 1))
    && isTime(r.get("from")) && nullOr((x) => isTime(x) && x >= r.get("from"))(r.get("until")), "not " + ACT);
  return r;
}

function closureOf(r, left, record, given) {
  const here = given[0].filter(([c]) => c.get("decision_sha256") === record), mine = here.filter((x) => x[1]);
  if (mine.length !== 1) {
    return [map({ state: "not_established", reason: mine.length ? "more_than_one_closure_record" : here.length ? "not_signed_by_that_key" : given[1].length ? "a_closure_record_cannot_be_read"
      : "no_closure_record_names_this_decision" }), null];
  }
  const [c, , name] = mine[0], said = listed(c.get("unresolved")), without = (a, b) => a.filter((x) => !b.map(text).includes(text(x)));
  const gone = without(left, said), added = without(said, left);
  const against = Object.entries({ an_unresolved_entry_is_omitted_or_changed: gone.length, an_entry_is_not_in_the_decision: added.length, closed_before_the_decision: c.get("closed").get("at") < r.get("evaluated_at"),
    closed_while_more_investigation_was_needed: c.get("escalation").get("decision") === "needed" }).filter((x) => x[1]).map((x) => x[0]);
  return [map({ state: against.length ? "contradicted" : "closed", closure_record_sha256: name, ...Object.fromEntries(Object.keys(STEPS).map((k) => [k, c.get(k)])), does_not_show: CLOSURE_DOES_NOT_SHOW,
    ...(against.length ? { contradictions: against } : {}), ...(gone.length ? { omitted_or_changed: gone } : {}), ...(added.length ? { not_in_the_decision: added } : {}) }), c];
}

/** All that the act does not cover of this closure. No time stamp is read here (SPEC 32.44 (c)), so an act with an end never covers, and its exclusion is never proven in time. */
function short(act, c, kinds, key) {
  const at = c.get("closed").get("at"), end = act.get("until");
  return [...(act.get("may_accept").get("public_key") !== key ? ["the_key"] : []), ...kinds.filter((k) => !act.get("outcomes").includes(k)).map((k) => "the_outcome:" + k),
    ...(act.get("decisions") !== "any" && !act.get("decisions").includes(c.get("decision_sha256")) ? ["the_decision"] : []), ...(at < act.get("from") || end !== null && at > end ? ["the_time"] : []),
    ...(end !== null ? [WORD] : [])];
}

function authority(state, c, left, { key, acts, actsKey }) {
  const no = (reason, more) => map({ finding: "not_established", reason, ...more });
  if (state !== "closed") return no(state === "contradicted" ? "the_closure_is_contradicted" : "no_closure_established");
  if (left.length === 0) return no("nothing_unresolved_to_accept");
  const by = text(c.get("closed").get("by"));
  if (c.get("residual").get("decision") !== "accepted") return no("what_stays_unknown_was_not_accepted");
  if (text(c.get("residual").get("by")) !== by) return no("who_accepted_is_not_who_closed");
  if (acts === null) return no("no_act_given");
  if (actsKey === key) return no("the_act_has_the_key_of_who_closes");
  const held = acts[0].filter((x) => x[1]);
  const names = ([a]) => text(new Map(WHO.map((k) => [k, a.get("may_accept").get(k)]))) === by;
  const apart = [...(acts[1].length ? ["an_act_cannot_be_read"] : []), ...(held.length < acts[0].length ? ["not_signed_by_that_key"] : []),
    ...(held.some((x) => !names(x) && x[0].get("may_accept").get("public_key") === key) ? ["the_key_under_another_role"] : [])];
  const notUsed = apart.length ? { acts_not_used: apart } : {};        // any of them may hold an exclusion
  if (held.length === 0) return no(acts[0].length ? "not_signed_by_that_key" : "an_act_cannot_be_read", notUsed);
  const kinds = [...new Set(left.map((e) => (typeof e === "string" ? e : e.get("outcome"))))].sort();
  const named = held.filter(names).map(([a, , name]) => [a, name, short(a, c, kinds, key)]);
  if (named.length === 0) return no("no_act_names_who_closed", notUsed);
  const lacks = named.map(([a, name, what]) => map({ act_record_sha256: name, mandate: a.get("mandate"), does_not_cover: what })), excluded = [], unproven = [], accepted = [], excludedBy = [], notShown = [], acceptedBy = [];
  for (const [a, name, all] of named) {
    const out = a.get("excludes").filter((e) => kinds.includes(e.get("outcome"))), why = all.filter((x) => !x.startsWith("the_outcome:")), takes = kinds.filter((k) => a.get("outcomes").includes(k));
    const what = (more) => map({ act_record_sha256: name, act: a.get("act"), issued_by: a.get("issued_by"), ...more });
    if (out.length) (why.length ? notShown : excludedBy).push(what({ exclusions: out, ...(why.length ? { does_not_apply: why } : {}) }));
    if (why.length === 0) excluded.push(...out.map((e) => e.get("outcome")));
    else if (why.every((x) => x === WORD || x === "the_time" && c.get("closed").get("at") < a.get("from"))) unproven.push(...out);        // a time can be written back
    if (why.length === 0 && takes.length) { accepted.push(...takes); acceptedBy.push(what({ outcomes: takes })); }
  }
  const partly = named.filter(([a]) => a.get("mandate").get("read") !== "all"), doubt = partly.length ? NOT_READ : "";
  const aside = { ...notUsed, ...(partly.length ? { not_read_whole: partly.map((x) => x[1]) } : {}), ...(notShown.length ? { not_shown_to_exclude: notShown } : {}) }, said = { ...aside, ...(acceptedBy.length ? { accepted_by: acceptedBy } : {}) };
  if (excluded.length) return map({ finding: excluded.every((k) => accepted.includes(k)) ? "conflicting" : "excluded", excluded_by: excludedBy, ...said, acts: lacks, does_not_show: EXCLUSION_DOES_NOT_SHOW + doubt });
  if (unproven.length) return no("the_time_of_an_exclusion_is_not_proven", { acts: lacks, does_not_show: READ_DOES_NOT_SHOW + doubt, ...said });
  const good = named.find((x) => x[2].length === 0);       // `covered` names the act, and `does_not_cover` says the rest
  // it says nothing of an outcome, and not all of it was read: no silence
  const unread = partly.some(([a]) => kinds.some((k) => !a.get("outcomes").includes(k) && !a.get("excludes").some((e) => e.get("outcome") === k)));
  if (!good) return no(unread ? "a_mandate_was_not_read_whole" : "no_act_covers_it", { acts: lacks, does_not_show: READ_DOES_NOT_SHOW + doubt, ...aside });
  return map({ finding: "covered", act_record_sha256: good[1], act: good[0].get("act"), issued_by: good[0].get("issued_by"), acts: lacks, does_not_show: ACT_DOES_NOT_SHOW + doubt, ...aside });
}

function besideClosure(r, record, guards, closing) {
  const notHis = map({ state: "not_established", reason: "the_decision_is_not_the_guard_s" }), had = r.get("evidence") ?? "not_in_format_" + r.get("format").at(-1);
  const open = had instanceof Map ? had.get("records").filter((e) => e.get("outcome") !== "verified") : had, left = listed(open);
  const [closure, c] = closing.closures === null ? [map({ state: "not_established", reason: "no_closure_record_given" }), null] : guards ? closureOf(r, left, record, closing.closures) : [notHis, null];
  return { evidence_gap: !guards ? notHis : left.length ? map({ state: "open", unresolved: open }) : map({ state: "no_unresolved_entry" }), closure, closure_authority: authority(closure.get("state"), c, left, closing) };
}

// ---------------------------------------------------------------- one decision among all of them (apc_log.py, RFC 9162 2.1)
const node = (left, right) => sha256(Buffer.from([1]), left, right);

/** Steps 4 of 2.1.3.2 and 4 to 6 of 2.1.4.2; null when the path is not as long as the tree is deep. */
function walk(fn, sn, path, start, both) {
  let fr = start, sr = start;
  for (const p of path) {
    if (sn === 0n) return null;
    if (fn & 1n || fn === sn) {
      if (both) fr = node(p, fr);
      sr = node(p, sr);
      while (!(fn & 1n) && fn) { fn >>= 1n; sn >>= 1n; }
    } else sr = node(sr, p);
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n ? [fr, sr] : null;
}

const hashes = (...xs) => xs.every((x) => x.length === 32);

export function includes(index, size, leaf, path, top) {
  if (!hashes(leaf, top, ...path)) return false;
  const got = index >= 0n && index < size ? walk(index, size - 1n, path, leaf, false) : null;
  return got !== null && got[1].equals(top);
}

export function extends_(oldSize, size, path, oldTop, top) {
  if (!(oldSize > 0n && oldSize <= size)) return false;
  if (oldSize === size) return path.length === 0 && oldTop.equals(top);
  if (!hashes(oldTop, top, ...path)) return false;
  if ((oldSize & (oldSize - 1n)) === 0n) path = [oldTop, ...path];
  let fn = oldSize - 1n, sn = size - 1n;
  while (fn & 1n) { fn >>= 1n; sn >>= 1n; }
  const got = path.length ? walk(fn, sn, path.slice(1), path[0], true) : null;
  return got !== null && got[0].equals(oldTop) && got[1].equals(top);
}

function readHead(signed, key, mlKey) {
  const [held, ml] = verifyTwo(signed, key, mlKey), h = signed.get("report");
  need(closed(h, ["format", "size", "root_sha256", "at"]) && h.get("format") === HEAD && whole(h.get("size")) && whole(h.get("at")) && h.get("size") >= 1 && h.get("at") >= 0
    && isHash(h.get("root_sha256")), "not " + HEAD);
  const why = held !== "verified" ? held : mlKey !== null && ml !== "verified" ? "ml_dsa_65:" + ml : null;
  return why === null ? [h.get("size"), Buffer.from(h.get("root_sha256"), "hex"), null] : [null, null, why];
}

function readProof(p) {
  const kind = p instanceof Map ? p.get("kind") : null, member = kind === "inclusion" ? "leaf_index" : "old_size";
  need((kind === "inclusion" || kind === "consistency") && closed(p, ["format", "kind", member, "size", "path"]) && p.get("format") === PROOF
    && [member, "size"].every((k) => whole(p.get(k)) && p.get(k) >= 0) && Array.isArray(p.get("path")) && p.get("path").length <= 64 && p.get("path").every(isHash), "not " + PROOF);
  return [kind, BigInt(p.get(member)), BigInt(p.get("size")), p.get("path").map((x) => Buffer.from(x, "hex"))];
}

function check(key, head, record, proof, mlKey) {
  const [size, top, no] = readHead(head, key, mlKey), [kind, index, of, path] = readProof(proof), [d] = decisions([record], key, undefined, mlKey)[0];
  const why = no !== null ? "head:" + no : d.get("verdict") === "not_the_guard_s" ? "record:" + d.get("reason")
    : kind !== "inclusion" || index !== BigInt(d.get("n") - 1) || of !== BigInt(size) ? "the_proof_is_of_another_place"
      : !includes(index, of, sha256(Buffer.from([0]), canonical(record)), path, top) ? "the_path_does_not_give_the_root" : null;
  return map({ verdict: why === null ? "in_the_log" : "not_shown", reason: why, size, decision: d });
}

function grown(key, old, head, proof, mlKey) {
  const [oldSize, oldTop, oldNo] = readHead(old, key, mlKey), [size, top, no] = readHead(head, key, mlKey), [kind, ofOld, of, path] = readProof(proof);
  const why = oldNo !== null ? "old_head:" + oldNo : no !== null ? "head:" + no
    : kind !== "consistency" || ofOld !== BigInt(oldSize) || of !== BigInt(size) ? "the_proof_is_of_another_place"
      : !extends_(ofOld, of, path, oldTop, top) ? "the_first_list_is_not_the_start_of_the_second" : null;
  return map({ verdict: why === null ? "grown" : "not_shown", reason: why, old_size: oldSize, size });
}

// ---------------------------------------------------------------- files and the command line
/** The text of a regular file of at most MAX_BYTES (a FIFO would block, /dev/zero would never end). */
function file(path) {
  const fd = fs.openSync(path, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  try {
    need(fs.fstatSync(fd).isFile(), "not a regular file");
    const parts = [];
    for (let total = 0; ;) {
      const b = Buffer.alloc(1 << 16), n = fs.readSync(fd, b, 0, b.length, null);
      if (n === 0) break;
      need((total += n) <= MAX_BYTES, `larger than ${MAX_BYTES} bytes`);
      parts.push(b.subarray(0, n));
    }
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(parts));
  } finally { fs.closeSync(fd); }
}

const linesOf = (text) => (text.endsWith("\n") ? text.slice(0, -1) : text).split("\n");

function readMlKey(path) {
  const line = file(path).replace(/^[\t-\r\x1c-\x20]+|[\t-\r\x1c-\x20]+$/g, "");
  need(hex(3904).test(line), "the ML-DSA-65 key: not one line of 1952 bytes in lowercase hex");
  return Buffer.from(line, "hex");
}

/** What the file or the arguments are wrong in; anything else is a defect of this program and is thrown. */
export function reason(e) {
  if (e instanceof Bad || typeof e.syscall === "string" || e.code === "ERR_ENCODING_INVALID_ENCODED_DATA" || e.code === "ERR_INVALID_ARG_VALUE") return e.message;
  throw e;
}

const USAGE = "usage: node js/apc_read.mjs decisions|check|grown (--help)";
const RISKS = ["--risk", "--risk-key"], CLOSURES = ["--closure", "--closure-key"], ACTS = [...CLOSURES, "--closure-acts", "--closure-acts-key"];
/** Each option with those it does not go without. */
const OPTIONS = { decisions: { "--head": [], "--ml-dsa-key": [], "--risk": RISKS, "--risk-key": RISKS, "--risk-ml-dsa-key": RISKS, "--closure": CLOSURES, "--closure-key": CLOSURES, "--closure-ml-dsa-key": CLOSURES,
  "--closure-acts": ACTS, "--closure-acts-key": ACTS, "--closure-acts-ml-dsa-key": ACTS }, check: { "--ml-dsa-key": [] }, grown: { "--ml-dsa-key": [] } };

export function run([cmd, ...args]) {
  need(Object.hasOwn(OPTIONS, cmd ?? ""), USAGE);
  const fixed = cmd === "decisions" ? 2 : 4, a = args.slice(0, fixed), rest = args.slice(fixed), opts = new Map();
  need(a.length === fixed && rest.length % 2 === 0, USAGE);
  for (let i = 0; i < rest.length; i += 2) { need(Object.hasOwn(OPTIONS[cmd], rest[i]) && !opts.has(rest[i]) && rest[i + 1] !== "", USAGE); opts.set(rest[i], rest[i + 1]); }
  need([...opts.keys()].every((k) => OPTIONS[cmd][k].every((x) => opts.has(x))), USAGE);
  need([a[0], ...["--head", "--risk-key", "--closure-key", "--closure-acts-key"].map((k) => opts.get(k))].every((x) => x === undefined || HEX32.test(x)), "a key or a hash: not 64 lowercase hex digits");
  const mlKey = opts.has("--ml-dsa-key") ? readMlKey(opts.get("--ml-dsa-key")) : null;
  if (cmd !== "decisions") {
    const out = (cmd === "check" ? check : grown)(a[0], ...a.slice(1).map((x) => strictJson(file(x))), mlKey);
    console.log(write(out, ",", ":", true));
    return out.get("verdict") === "not_shown" || !["allowed", "refused", undefined].includes(out.get("decision")?.get("verdict")) ? 1 : 0;
  }
  const records = file(a[1]);
  const given = Object.entries({ "--risk": readRisk, "--closure": readClosure, "--closure-acts": readAct }).map(([k, read]) => [k, read, opts.has(k + "-ml-dsa-key") ? readMlKey(opts.get(k + "-ml-dsa-key")) : null])
    .map(([k, read, ml]) => (opts.has(k) ? signedRecords(opts.get(k), opts.get(k + "-key"), ml, read) : null));
  const [risks, closures, acts] = given;
  const [out, good] = decisions(linesOf(records).map(strictJson), a[0], risks, mlKey, { closures, key: opts.get("--closure-key"), acts, actsKey: opts.get("--closure-acts-key") });
  ["--risk", "--closure", "--closure-acts"].forEach((k, i) => { for (const why of given[i]?.[1] ?? []) console.error(`apc_read: ${k}: ${why}; no verdict depends on it`); });
  for (const x of out) console.log(write(x, ", ", ": ", true));
  if (opts.has("--head") && !out.some((x) => x.get("verdict") !== "not_the_guard_s" && x.get("record_sha256") === opts.get("--head"))) {
    console.error("apc_read: the record named by --head is not among those shown");
    return 1;
  }
  return good ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const argv = process.argv.slice(2);
  if (argv.length === 1 && ["-h", "--help"].includes(argv[0])) console.log(fs.readFileSync(new URL(import.meta.url), "utf8").split("*/")[0].replace(/^.*\n\/\* /, ""));
  else {
    try { process.exitCode = run(argv); } catch (e) { console.error("apc_read: nothing decided: " + reason(e)); process.exitCode = 64; }
  }
}
