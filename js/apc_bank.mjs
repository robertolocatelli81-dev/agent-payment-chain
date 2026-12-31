#!/usr/bin/env node
/* apc_bank.mjs: a second reader, in JavaScript, of what apc_bank.py reads (SPEC 32.50 (k)). Offline, Node alone, no package.

  node js/apc_bank.mjs --user-key JWK.json [--statement CAMT.xml] [--response BODY.json SIGNATURE.txt --bank-key JWK.json --bank-iss ISS --bank-tan TAN]
                       [--receipt RECEIPT.jwt --receipt-key JWK.json] [--budget-unit major|minor] MANDATE.json ...

The same arguments, the same line on standard output, byte for byte, and the same exit codes (0, 1, 2, 64). It reads the mandate from the two signed tokens of
`chain`, and asks that the pack beside them holds those two; the rest of the pack is checked in Python only. A mandate with a restriction, a status list, a term not disclosed, or a constraint other than the five common ones is
read in Python only: exit 64, nothing decided. No account, name or free text of a document is ever printed. */
import crypto from "node:crypto";
import fs from "node:fs";
import { pathToFileURL } from "node:url";
import { Bad, strictJson, write } from "./apc_read.mjs";

const need = (ok, why) => { if (!ok) throw new Bad(why); };
const ONLY_PYTHON = "a mandate that only apc_bank.py reads";
class Refused extends Error {}
const refuse = (code) => { throw new Refused(code); };
const NS = (k) => `urn:iso:std:iso:20022:tech:xsd:camt.${k}.001.08`;
const KINDS = { "053": ["BkToCstmrStmt", "Stmt", "StmtPgntn", "AddtlStmtInf"], "054": ["BkToCstmrDbtCdtNtfctn", "Ntfctn", "NtfctnPgntn", "AddtlNtfctnInf"] };
const [SIGNED, STATED, RECEIPT, NONE] = ["signed_by_the_bank", "stated_not_signed", "signed_receipt_without_an_amount", "not_established"];
const TOLERANCE = 60, DAY = 86400;
export const EXPONENT = new Map(Object.entries({
  0: "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF", 3: "BHD IQD JOD KWD LYD OMR TND", 4: "CLF UYW",
  2: "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GTQ GYD HKD HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK LBP LKR LRD LSL MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD RUB SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH USD USN UYU UZS VED VES WST XAD XCD XCG YER ZAR ZMW ZWG",
}).flatMap(([e, codes]) => codes.split(" ").map((c) => [c, Number(e)])));

// ---------------------------------------------------------------- the grammars: a string of names is known and not read; `*` more than one
const TEXT = "text", SKIP = "skip";
const skip = (names) => Object.fromEntries(names.split(" ").map((n) => [n, SKIP]));
const AMT = {}, WHEN = { Dt: TEXT, DtTm: TEXT };
const ACCT = { ...skip("Tp Ccy Nm Prxy Ownr Svcr"), Id: { IBAN: TEXT, Othr: SKIP } };
const TX = {
  ...skip("Avlbty* BkTxCd Intrst RltdAgts LclInstrm Purp RltdRmtInf* RmtInf RltdDts RltdPric RltdQties* FinInstrmId Tax CorpActn SfkpgAcct CshDpst* CardTx AddtlTxInf Chrgs RtrInf"),
  Refs: { ...skip("MsgId PmtInfId InstrId UETR TxId MndtId ChqNb ClrSysRef AcctOwnrTxId AcctSvcrTxId MktInfrstrctrTxId PrcgId Prtry*"), EndToEndId: TEXT, AcctSvcrRef: TEXT },
  Amt: AMT, CdtDbtInd: TEXT, AmtDtls: { ...skip("TxAmt CntrValAmt AnncdPstngAmt PrtryAmt*"), InstdAmt: { Amt: AMT, CcyXchg: SKIP } },
  RltdPties: { ...skip("InitgPty Dbtr DbtrAcct UltmtDbtr Cdtr UltmtCdtr TradgPty Prtry*"), CdtrAcct: ACCT },
};
const NTRY = {
  ...skip("NtryRef Avlbty* BkTxCd ComssnWvrInd AddtlInfInd AmtDtls TechInptChanl Intrst CardTx AddtlNtryInf ValDt Chrgs"),
  Amt: AMT, CdtDbtInd: TEXT, RvslInd: TEXT, Sts: { Cd: TEXT }, BookgDt: WHEN, AcctSvcrRef: TEXT, "NtryDtls*": { Btch: SKIP, "TxDtls*": TX },
};
const grammar = (kind) => {
  const [top, one, pages, more] = KINDS[kind];
  return { Document: { [top]: { GrpHdr: SKIP, [one + "*"]: {
    ...skip("Id ElctrncSeqNb RptgSeq LglSeqNb CreDtTm CpyDplctInd RptgSrc RltdAcct Intrst* TxsSummry " + more), FrToDt: { FrDtTm: TEXT, ToDtTm: TEXT }, Acct: ACCT, [pages]: { PgNb: TEXT, LastPgInd: TEXT }, "Ntry*": NTRY,
    ...(kind === "053" ? { "Bal*": { ...skip("CdtLine* Dt Avlbty*"), Tp: { CdOrPrtry: { Cd: TEXT, Prtry: SKIP }, SubTp: SKIP }, Amt: AMT, CdtDbtInd: TEXT } } : {}),
  } } } };
};

// ---------------------------------------------------------------- XML: elements, attributes, comments, CDATA, the five entities and character references; nothing else
const NAME = "[A-Za-z_][-A-Za-z0-9._]*", QNAME = `(?:(${NAME}):)?(${NAME})`;
const ENTITY = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
function plain(s) {
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]/.test(s)) refuse("xml_malformed");
  return s.replace(/&([^;&]*)(;?)/g, (_, n, end) => {
    if (end && Object.hasOwn(ENTITY, n)) return ENTITY[n];
    const c = end && (/^#x([0-9a-fA-F]{1,6})$/.exec(n) ? parseInt(n.slice(2), 16) : /^#([0-9]{1,7})$/.exec(n) ? Number(n.slice(1)) : NaN);
    if (!(c === 9 || c === 10 || c === 13 || c >= 32 && c < 0xd800 || c >= 0xe000 && c <= 0x10ffff && c !== 0xfffe && c !== 0xffff)) refuse("xml_malformed");
    return String.fromCodePoint(c);
  });
}
/** Calls start(namespace, tag, attributes), text(s), end() in the order of the document. */
function walk(t, on) {
  const open = [], bad = () => refuse("xml_malformed");
  let i = t[0] === "\ufeff" ? 1 : 0, seen = false;
  t = t.replace(/\r\n?/g, "\n");
  const head = /^<\?xml[ \t\n]+version[ \t\n]*=[ \t\n]*(?:"1\.0"|'1\.0')(?:[ \t\n]+encoding[ \t\n]*=[ \t\n]*(?:"([A-Za-z][-A-Za-z0-9._]*)"|'([A-Za-z][-A-Za-z0-9._]*)'))?(?:[ \t\n]+standalone[ \t\n]*=[ \t\n]*(?:"(?:yes|no)"|'(?:yes|no)'))?[ \t\n]*\?>/.exec(t.slice(i));
  if (head) { i += head[0].length; if ((head[1] ?? head[2] ?? "UTF-8").toUpperCase() !== "UTF-8") refuse("xml_not_utf_8"); }
  const tag = new RegExp(`<${QNAME}((?:[ \\t\\n]+(?:${NAME}:)?${NAME}[ \\t\\n]*=[ \\t\\n]*(?:"[^<"]*"|'[^<']*'))*)[ \\t\\n]*(/?)>`, "y"), close = new RegExp(`</((?:${NAME}:)?${NAME})[ \\t\\n]*>`, "y");
  while (i < t.length) {
    if (t[i] !== "<") {
      const j = t.indexOf("<", i), s = t.slice(i, j < 0 ? t.length : j);
      if (s.includes("]]>")) bad();
      if (open.length) on.text(plain(s)); else if (/[^ \t\n]/.test(s)) bad();
      i += s.length;
    } else if (t.startsWith("<!--", i)) {
      const j = t.indexOf("--", i + 4);
      if (j < 0 || t[j + 2] !== ">") bad();
      plain(t.slice(i, j).replaceAll("&", ""));
      i = j + 3;
    } else if (t.startsWith("<![CDATA[", i)) {
      const j = t.indexOf("]]>", i);
      if (j < 0 || !open.length) bad();
      on.text(plain(t.slice(i + 9, j).replaceAll("&", "&amp;")));
      i = j + 3;
    } else if (!seen && /^<!DOCTYPE[ \t\n]/.test(t.slice(i, i + 10))) refuse("xml_dtd_or_entity");
    else if (t.startsWith("<?", i)) refuse(/^<\?(?![xX][mM][lL][ \t\n?])[A-Za-z_][-A-Za-z0-9._]*(?:\?>|[ \t\n][^]*?\?>)/.test(t.slice(i)) ? "xml_processing_instruction" : "xml_malformed");
    else if (t[i + 1] === "/") {
      close.lastIndex = i;
      const m = close.exec(t);
      if (!m || !open.length || open.at(-1).name !== m[1]) bad();
      open.pop();
      on.end();
      i = close.lastIndex;
    } else {
      tag.lastIndex = i;
      const m = tag.exec(t);
      if (!m || (seen && !open.length)) bad();
      seen = true;
      const scope = new Map(open.at(-1)?.scope), attrs = new Map(), raw = [...m[3].matchAll(new RegExp(`${QNAME}[ \\t\\n]*=[ \\t\\n]*(?:"([^"]*)"|'([^']*)')`, "g"))].map((a) => [a[1], a[2], plain((a[3] ?? a[4]).replace(/[\t\n]/g, " "))]);
      if (new Set(raw.map(([p, n]) => `${p}:${n}`)).size < raw.length) bad();
      for (const [p, n, v] of raw) {
        if (p === "xmlns") { if (v === "" || v.includes(" ") || n === "xmlns" || n === "xml") bad(); scope.set(n, v); } else if (p === undefined && n === "xmlns") v.includes(" ") ? bad() : scope.set("", v);
      }
      const space = (p) => p === "xml" ? "http://www.w3.org/XML/1998/namespace" : scope.get(p) ?? bad();
      for (const [p, n, v] of raw) if (p !== "xmlns" && !(p === undefined && n === "xmlns")) attrs.set(p === undefined ? n : `${space(p)} ${n}`, v);
      on.start(m[1] === undefined ? scope.get("") ?? "" : space(m[1]), m[2], attrs);
      if (m[4]) on.end(); else open.push({ name: m[1] === undefined ? m[2] : `${m[1]}:${m[2]}`, scope });
      i = tag.lastIndex;
    }
  }
  if (!seen || open.length) bad();
}

function readXml(bytes) {
  let t;
  try { t = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { refuse("xml_not_utf_8"); }
  if (t.includes("\0")) refuse("xml_not_utf_8");
  const stack = [], notRead = new Set();
  let kind, root, count = 0;
  walk(t, {
    start(ns, tag, attrs) {
      if (stack.length > 32 || ++count > 1000000) refuse("xml_too_deep_or_too_long");
      if (!stack.length) {
        kind = Object.keys(KINDS).find((k) => NS(k) === ns) ?? refuse("namespace_not_known");
        root = new Map();
        stack.push([root, grammar(kind), ""]);
        attrs.delete("http://www.w3.org/2001/XMLSchema-instance schemaLocation");
      } else if (ns !== NS(kind)) refuse("namespace_not_known");
      const [node, form, path] = stack.at(-1);
      if (form === SKIP) { stack.push([node, SKIP, path]); return; }
      const many = typeof form === "object" && Object.hasOwn(form, tag + "*"), sub = typeof form === "object" && (many ? form[tag + "*"] : Object.hasOwn(form, tag) && form[tag]);
      if (!sub) refuse(`element_not_known:${path || "/"}`);
      if (node.has(tag) && !many) refuse(`element_twice:${path}/${tag}`);
      const here = `${path}/${tag}`;
      if (sub === SKIP) notRead.add(here);
      else if (sub === AMT ? attrs.size !== 1 || !attrs.has("Ccy") : attrs.size) refuse(`attribute_not_known:${here}`);
      const made = new Map([["", ""], ["@Ccy", attrs.get("Ccy")]]);
      node.set(tag, [...(node.get(tag) ?? []), made]);
      stack.push([made, sub, here]);
    },
    text(s) { const [node, form] = stack.at(-1); if (form !== SKIP) node.set("", node.get("") + s); },
    end() {
      const [node, form, path] = stack.pop();
      if (typeof form === "object" && form !== AMT && /[^ \t\r\n]/.test(node.get(""))) refuse(`text_not_expected:${path}`);
    },
  });
  return [kind, root, [...notRead].sort()];
}

// ---------------------------------------------------------------- amounts (bigint, minor units), dates, accounts
export function money(text, currency) {
  if (!EXPONENT.has(currency)) refuse("currency_not_known");
  const m = /^(0|[1-9][0-9]{0,17})(?:\.([0-9]{1,5}))?$/.exec(text) ?? refuse("amount_malformed"), e = EXPONENT.get(currency), part = (m[2] ?? "").padEnd(5, "0");
  if (/[1-9]/.test(part.slice(e))) refuse("amount_finer_than_its_currency");
  return BigInt(m[1] + part.slice(0, e));
}
export function when(text, exact) {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?)?(Z|[+-][0-9]{2}:[0-9]{2})?$/.exec(text), bad = () => refuse("date_malformed");
  if (!m || exact && !(m[4] && m[7])) bad();
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4] ?? "00"}:${m[5] ?? "00"}:${m[6] ?? "00"}.000Z`, ms = Date.parse(iso);
  if (m[1] === "0000" || Number.isNaN(ms) || new Date(ms).toISOString() !== iso) bad();
  const t = ms / 1000, end = m[4] ? t : t + DAY - 1;
  if (!m[7]) return [t - 14 * 3600, end + 12 * 3600];
  const [h, mi] = m[7] === "Z" ? [0, 0] : [Number(m[7].slice(1, 3)), Number(m[7].slice(4))];
  if (h > 14 || mi > 59) bad();
  const off = (h * 3600 + mi * 60) * (m[7][0] === "-" ? -1 : 1);
  return [t - off, end - off];
}
const IBAN = /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/;
const payto = (v) => typeof v === "string" ? /^payto:\/\/iban\/(?:[A-Z0-9]{8}(?:[A-Z0-9]{3})?\/)?([A-Z]{2}[0-9]{2}[A-Z0-9]{11,30})$/.exec(v)?.[1] ?? null : null;
const DOMESTIC = /^[0-9]{14}$/;
function uk(v) {
  if (DOMESTIC.test(v)) return v;
  const digits = /^GB[0-9]{2}[A-Z]{4}([0-9]{14})$/.exec(v)?.[1];
  return digits && BigInt([...v.slice(4) + v.slice(0, 4)].map((c) => parseInt(c, 36)).join("")) % 97n === 1n ? digits : null;
}
/** "" the same account, "is_another" certainly not the same, else why that cannot be told (SPEC 32.50 (c)). */
function apart(a, b) {
  if (a === b) return "";
  const x = uk(a), y = uk(b), domestic = DOMESTIC.test(a) || DOMESTIC.test(b);
  if (!x || !y) return domestic ? "cannot_be_compared" : "is_another";
  if (x.slice(6) !== y.slice(6)) return "is_another";
  return x !== y ? "has_another_sort_code" : domestic ? "" : "cannot_be_compared";
}

const get = (node, ...path) => { for (const n of path) { node = node?.get(n)?.[0]; } return node; };
const must = (node, ...path) => get(node, ...path) ?? refuse(`element_missing:${path.join("/")}`);
const word = (node, words, what) => words.includes(node.get("")) ? node.get("") : refuse(`code_not_known:${what}`);
const amount = (node) => [money(node.get(""), node.get("@Ccy")), node.get("@Ccy")];
const SIDE = ["CRDT", "DBIT"], BOOL = ["true", "false", "1", "0"];
function iban(node) {
  const v = get(node, "IBAN")?.get("").toUpperCase();
  return v === undefined ? null : IBAN.test(v) ? v : refuse("iban_malformed");
}

function readStatement(bytes) {
  const [kind, root, notRead] = readXml(bytes), [top, one, pages] = KINDS[kind], moves = [], gaps = [];
  const parts = must(root, "Document", top).get(one) ?? refuse(`element_missing:${one}`);
  for (const part of parts) {
    const payer = iban(must(part, "Acct", "Id")), mine = [], page = get(part, pages);
    let total = 0n;
    if (page) { const n = must(page, "PgNb").get(""), last = word(must(page, "LastPgInd"), BOOL, "LastPgInd"); if (n !== "1" || !["true", "1"].includes(last)) gaps.push("a_document_is_a_part"); }
    for (const e of part.get("Ntry") ?? []) {
      const [units, ccy] = amount(must(e, "Amt")), out = word(must(e, "CdtDbtInd"), SIDE, "CdtDbtInd") === "DBIT";
      const back = e.has("RvslInd") && ["true", "1"].includes(word(get(e, "RvslInd"), BOOL, "RvslInd")), state = word(must(e, "Sts", "Cd"), ["BOOK", "PDNG", "INFO", "FUTR"], "Sts");
      if (state === "BOOK") total += out ? -units : units;
      let booked = null;
      if (e.has("BookgDt")) {
        const d = get(e, "BookgDt"), [a, b] = [get(d, "Dt"), get(d, "DtTm")];
        if (!a === !b) refuse("date_malformed");
        booked = when((a ?? b).get(""), false);
      }
      const details = (e.get("NtryDtls") ?? []).flatMap((d) => d.get("TxDtls") ?? []), ref = get(e, "AcctSvcrRef")?.get("") ?? "", batch = details.length > 1, sums = [], here = [];
      (details.length ? details : [new Map()]).forEach((t, n) => {
        const own = t.has("Amt") ? amount(get(t, "Amt")) : null, asked = get(t, "AmtDtls", "InstdAmt"), returned = back || t.has("RtrInf");
        if (t.has("CdtDbtInd") && (word(get(t, "CdtDbtInd"), SIDE, "CdtDbtInd") === "DBIT") !== out) refuse("a_detail_against_its_entry");
        sums.push(own);
        const move = {
          kind: out ? (returned ? "correction" : "out") : returned ? "return" : "in", state, booked, e2e: get(t, "Refs", "EndToEndId")?.get("") ?? "",
          ref: get(t, "Refs", "AcctSvcrRef")?.get("") || (ref && batch ? `${ref}\n${n}` : ref), units: batch ? own?.[0] ?? null : units, ccy, payer,
        };
        move.asked = asked ? amount(must(asked, "Amt")) : null;
        move.payee = iban(get(t, "RltdPties", "CdtrAcct", "Id"));
        move.charges = e.has("Chrgs") || t.has("Chrgs");
        move.doubt = batch && !own ? "a_batch_without_amounts" : null;
        here.push(move);
      });
      if (sums.every(Boolean) && (sums.some(([, c]) => c !== ccy) || sums.reduce((a, [u]) => a + u, 0n) !== units)) for (const m of here) m.doubt = "the_details_do_not_give_the_entry";
      mine.push(...here);
    }
    if (kind === "053") {
      const bal = { open: new Map(), close: new Map() };
      for (const b of part.get("Bal") ?? []) {
        const code = get(b, "Tp", "CdOrPrtry", "Cd")?.get("");
        if (!["OPBD", "PRCD", "CLBD"].includes(code)) continue;
        const [u, c] = amount(must(b, "Amt")), v = word(must(b, "CdtDbtInd"), SIDE, "CdtDbtInd") === "CRDT" ? u : -u;
        bal[code === "CLBD" ? "close" : "open"].set(`${v} ${c}`, [v, c]);
      }
      if (bal.open.size !== 1 || bal.close.size !== 1) gaps.push("no_opening_and_closing_balance");
      else {
        const [[from, a]] = bal.open.values(), [[to, b]] = bal.close.values();
        if (mine.some((m) => m.ccy !== a && m.ccy !== b) || from + total !== to) { for (const m of mine) m.doubt = "the_movements_do_not_give_the_balance"; gaps.push("the_movements_do_not_give_the_balance"); }
      }
    }
    moves.push(...mine);
  }
  const refs = new Map(), key = (m) => `${m.payer}\n${m.ref}`;
  for (const m of moves) refs.set(key(m), (refs.get(key(m)) ?? 0) + 1);
  for (const m of moves) if (m.ref && refs.get(key(m)) > 1) m.doubt ||= "one_bank_reference_on_two_movements";
  return { moves, gaps, notRead };
}

// ---------------------------------------------------------------- signed JSON
const sha = (s) => crypto.createHash("sha256").update(s).digest();
const b64u = (b) => Buffer.from(b).toString("base64url");
function unb64u(s, code) {
  const b = /^[A-Za-z0-9_-]*$/.test(s) ? Buffer.from(s, "base64url") : null;
  return b && b64u(b) === s ? b : refuse(code);
}
const json = (bytes, code) => { try { return strictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes)); } catch { return refuse(code); } };
const isKey = (k) => k instanceof Map && k.get("kty") === "EC" && k.get("crv") === "P-256" && !k.has("d") && ["ES256", undefined].includes(k.get("alg"));
function p256(k) {
  need(isKey(k), "not a P-256 public key in JWK form");
  try { return crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: k.get("x"), y: k.get("y") }, format: "jwk" }); } catch { throw new Bad("not a P-256 public key in JWK form"); }
}
const es256 = (key, signed, sig) => sig.length === 64 && crypto.verify("sha256", Buffer.from(signed, "ascii"), { key, dsaEncoding: "ieee-p1363" }, sig);

const ACCOUNT = { "SchemeName!": TEXT, "Identification!": TEXT, Name: SKIP, SecondaryIdentification: SKIP, Proxy: SKIP };
const BODY = { "Data!": {
  ...skip("ConsentId! StatusReason ExpectedExecutionDateTime ExpectedSettlementDateTime Refund Charges MultiAuthorisation Debtor"), "DomesticPaymentId!": TEXT, "CreationDateTime!": TEXT, "Status!": TEXT, "StatusUpdateDateTime!": TEXT,
  "Initiation!": { ...skip("InstructionIdentification! LocalInstrument CreditorAgent CreditorPostalAddress UltimateCreditor UltimateDebtor RegulatoryReporting RemittanceInformation SupplementaryData"),
    "EndToEndIdentification!": TEXT, "InstructedAmount!": { "Amount!": TEXT, "Currency!": TEXT }, DebtorAccount: ACCOUNT, "CreditorAccount!": ACCOUNT },
}, Links: SKIP, Meta: SKIP };
function closed(v, form, path, notRead) {
  if (!(v instanceof Map)) refuse(`member_malformed:${path}`);
  const names = new Map(Object.entries(form).map(([k, sub]) => [k.replace("!", ""), [k.endsWith("!"), sub]]));
  if ([...v.keys()].some((k) => !names.has(k))) refuse(`member_not_known:${path}`);
  for (const [k, [needed, sub]] of names) {
    if (!v.has(k)) { if (needed) refuse(`member_missing:${path}/${k}`); } else if (sub === SKIP) notRead.push(`${path}/${k}`);
    else if (sub === TEXT) { if (typeof v.get(k) !== "string") refuse(`member_malformed:${path}/${k}`); } else closed(v.get(k), sub, `${path}/${k}`, notRead);
  }
}
const OB = "http://openbanking.org.uk/", CRIT = ["iat", "iss", "tan"].map((x) => OB + x);
const STATUS = { ACSC: "settled", ACCC: "settled", RJCT: "refused", ...Object.fromEntries("RCVD PDNG ACTC PATC ACCP ACFC ACSP ACWC ACWP BLCK".split(" ").map((s) => [s, "waiting"])) };

function readResponse(body, header, bank, iss, tan, now) {
  if (!bank || iss === undefined || tan === undefined) refuse("the_key_of_the_bank_is_not_given");
  const m = /^([A-Za-z0-9_-]{1,8192})\.\.([A-Za-z0-9_-]{1,2048})$/.exec(header) ?? refuse("signature_not_detached");
  const head = json(unb64u(m[1], "signature_header_malformed"), "signature_header_malformed"), sig = unb64u(m[2], "signature_header_malformed"), given = [...(head instanceof Map ? head.keys() : [])].filter((k) => k !== "typ" && k !== "cty");
  if (!(head instanceof Map) || given.length !== 6 || !["alg", "kid", "crit", ...CRIT].every((k) => head.has(k))) refuse("signature_header_not_known");
  const crit = head.get("crit");
  if (!Array.isArray(crit) || crit.length !== 3 || !CRIT.every((c) => crit.includes(c))) refuse("signature_crit_not_known");
  if (head.get("alg") !== "PS256" || head.has("typ") && head.get("typ") !== "JOSE" || head.has("cty") && !["json", "application/json"].includes(head.get("cty"))) refuse("signature_header_not_known");
  if (head.get("kid") !== bank.get("kid")) refuse("signed_with_another_key");
  if (head.get(CRIT[1]) !== iss || head.get(CRIT[2]) !== tan) refuse("signed_for_another_issuer_or_trust_anchor");
  const iat = head.get(CRIT[0]);
  if (typeof iat !== "number" || iat <= 0 || iat > now + TOLERANCE) refuse("signature_time_not_in_the_past");
  const key = crypto.createPublicKey({ key: { kty: "RSA", n: bank.get("n"), e: "AQAB" }, format: "jwk" });
  if (sig.length !== Buffer.from(bank.get("n"), "base64url").length || !crypto.verify("sha256", Buffer.from(`${m[1]}.${b64u(body)}`, "ascii"), { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig)) refuse("the_signature_does_not_verify");
  const doc = json(body, "body_malformed"), notRead = [];
  closed(doc, BODY, "", notRead);
  const d = doc.get("Data"), i = d.get("Initiation"), sum = i.get("InstructedAmount"), who = {};
  if (!Object.hasOwn(STATUS, d.get("Status"))) refuse("code_not_known:Status");
  for (const k of ["DebtorAccount", "CreditorAccount"]) {
    const a = i.get(k);
    const [form, bad] = { "UK.OBIE.IBAN": [IBAN, "iban_malformed"], "UK.OBIE.SortCodeAccountNumber": [DOMESTIC, "sort_code_account_malformed"], __proto__: null }[a?.get("SchemeName")] ?? [];
    who[k] = form ? a.get("Identification") : null;
    if (form && !form.test(who[k])) refuse(bad);
  }
  const created = when(d.get("CreationDateTime"), true)[0], updated = when(d.get("StatusUpdateDateTime"), true)[0];
  if (created > updated || created > iat + TOLERANCE) refuse("the_times_do_not_agree");
  return { id: d.get("DomesticPaymentId"), e2e: i.get("EndToEndIdentification"), state: STATUS[d.get("Status")], units: money(sum.get("Amount"), sum.get("Currency")), ccy: sum.get("Currency"), payer: who.DebtorAccount, payee: who.CreditorAccount, created, notRead };
}

function readReceipt(bytes, jwk) {
  if (!jwk) refuse("the_key_of_the_receipt_is_not_given");
  const parts = bytes.toString("latin1").replace(/^[ \r\n]+|[ \r\n]+$/g, "").split("."), bad = "receipt_malformed";
  if (parts.length !== 3 || !/^[\x00-\x7f]*$/.test(bytes.toString("latin1"))) refuse(bad);
  const [h, c] = parts.slice(0, 2).map((x) => json(unb64u(x, bad), bad)), good = es256(p256(jwk), `${parts[0]}.${parts[1]}`, unb64u(parts[2], bad));
  if (!(h instanceof Map) || h.get("alg") !== "ES256" || [...h.keys()].some((k) => !["alg", "typ", "kid"].includes(k))) refuse("receipt_header_not_known");
  if (!good) refuse("the_signature_does_not_verify");
  const text = (k) => c.has(k) && typeof c.get(k) === "string", whole = c instanceof Map && ["number", "bigint"].includes(typeof c.get("iat")), success = whole && c.get("status") === "Success";
  if (!whole || !["iss", "reference", "payment_id"].every(text) || !["Success", "Error"].includes(c.get("status")) || !(success ? ["psp_confirmation_id", "network_confirmation_id"] : ["error", "error_description"]).every((k) => text(k) && c.get(k))
    || success && (c.has("error") || c.has("error_description"))) refuse("receipt_outside_its_schema");
  return { reference: c.get("reference"), payment: c.get("payment_id"), success };
}

// ---------------------------------------------------------------- the mandate, from the two tokens of `chain`
const same = (a, b) => write(a, ",", ":", false) === write(b, ",", ":", false);
/** One token: its claims with every disclosure put in its place. A digest met twice, a disclosure of nothing, or a digest with no disclosure is not read here. */
function token(text) {
  const [jwt, ...rest] = text.split("~"), given = rest.filter(Boolean), at = new Map(), only = () => { throw new Bad(ONLY_PYTHON); };
  need(rest.length && rest.at(-1) === "" && given.length === rest.length - 1, "a token of a mandate is malformed");
  const quiet = (f) => { try { return f(); } catch (e) { if (e instanceof Refused) throw new Bad("a token of a mandate is malformed"); throw e; } };
  const parts = jwt.split("."), [head, claims] = quiet(() => parts.slice(0, 2).map((x) => json(unb64u(x, ""), ""))), sig = quiet(() => unb64u(parts[2] ?? "", ""));
  need(parts.length === 3 && head instanceof Map && head.get("alg") === "ES256" && !head.has("crit") && claims instanceof Map && ["sha-256", undefined].includes(claims.get("_sd_alg")), ONLY_PYTHON);
  for (const d of given) { const v = quiet(() => json(unb64u(d, ""), "")); need(Array.isArray(v) && [2, 3].includes(v.length), "a disclosure of a mandate is malformed"); at.set(b64u(sha(d)), v); }
  const used = new Set(), take = (digest, size) => { if (used.has(digest) || at.get(digest)?.length !== size) only(); used.add(digest); return at.get(digest); };
  const fill = (v, top) => {
    if (Array.isArray(v)) return v.map((x) => x instanceof Map && x.has("...") ? (x.size === 1 ? fill(take(x.get("..."), 2)[1], false) : only()) : fill(x, false));
    if (!(v instanceof Map)) return v;
    if (v.has("...") || !top && v.has("_sd_alg")) only();
    const out = new Map();
    for (const [k, x] of v) if (k !== "_sd" && k !== "_sd_alg") out.set(k, fill(x, false));
    for (const digest of v.get("_sd") ?? []) { const [, k, x] = take(digest, 3); if (out.has(k) || k === "_sd" || k === "...") only(); out.set(k, fill(x, false)); }
    return out;
  };
  const whole = fill(claims, true);
  if (used.size !== given.length) only();
  const inner = whole.get("delegate_payload");
  need(inner === undefined || Array.isArray(inner) && inner.length === 1 && inner[0] instanceof Map, ONLY_PYTHON);
  return { jwt, text, whole, content: inner === undefined ? whole : inner[0], verify: (key) => es256(key, `${parts[0]}.${parts[1]}`, sig), id: sha(`${parts[0]}.${parts[1]}`).toString("hex") };
}
const isText = (v) => typeof v === "string", isWhole = (v) => typeof v === "number" || typeof v === "bigint", isMerchant = (v) => v instanceof Map && isText(v.get("id")) && isText(v.get("name")) && (!v.has("website") || isText(v.get("website")));
const isInstrument = (v) => v instanceof Map && isText(v.get("id")) && isText(v.get("type")) && (!v.has("description") || isText(v.get("description")));
const only = (v, names) => [...v.keys()].every((k) => names.includes(k));

function readMandate(member, userKey) {
  need(member instanceof Map && member.size === 3 && member.get("profile") === "ap2-evidence-pack/1.7.1" && member.get("pack") instanceof Map && isText(member.get("chain")) && /^[\x00-\x7f]+$/.test(member.get("chain")) && member.get("chain").length <= 65536,
    "a mandate is not the member of SPEC 31: exactly `profile`, `pack` and `chain`");
  need(member.get("pack").get("artifacts")?.length === 2 && !member.get("pack").has("status_snapshots"), ONLY_PYTHON);
  const chain = member.get("chain"), hops = chain.split("~~");
  need(hops.length === 2, "a mandate is not a chain of two");
  const first = hops[0].endsWith("~") ? hops[0] : hops[0] + "~", packed = member.get("pack").get("artifacts").map((x) => x instanceof Map ? x.get("sd_jwt_compact") : null);
  need([first, hops[1]].every((x) => packed.includes(x)), "a token of a chain is not in its pack");
  const open = token(first), close = token(hops[1]), oc = open.content, cc = close.content;
  need(oc.get("vct") === "mandate.payment.open.1" && cc.get("vct") === "mandate.payment.1" && open.verify(p256(userKey)), "an open mandate is not signed by the user's key");
  need(isKey(oc.get("cnf")?.get?.("jwk")) && close.verify(p256(oc.get("cnf").get("jwk"))), "a closed mandate is not signed by the agent's key");
  const bySd = close.whole.has("sd_hash"), byJwt = close.whole.has("issuer_jwt_hash");
  need(bySd !== byJwt && (bySd ? [open.text, hops[0]].some((x) => close.whole.get("sd_hash") === b64u(sha(x))) : close.whole.get("issuer_jwt_hash") === b64u(sha(open.jwt))), "a closed mandate is not bound to its open one");
  need(![open, close].some((x) => x.whole.has("status") || x.content.has("status")), ONLY_PYTHON);
  const amt = cc.get("payment_amount"), pi = cc.get("payment_instrument"), cons = oc.get("constraints");
  need(amt instanceof Map && amt.size === 2 && isWhole(amt.get("amount")) && amt.get("amount") >= 0 && EXPONENT.has(amt.get("currency")), "an amount or a time of a mandate cannot be read");
  need(isText(cc.get("transaction_id")) && isMerchant(cc.get("payee")) && isInstrument(pi) && Array.isArray(cons) && [oc, cc].every((x) => !x.has("iat") || isWhole(x.get("iat"))) && !["pisp", "execution_date", "risk_data"].some((k) => oc.has(k) || cc.has(k)), ONLY_PYTHON);
  const value = BigInt(amt.get("amount")), currency = amt.get("currency"), types = cons.map((c) => c instanceof Map ? c.get("type") : null);
  let broken = false, payee = "not_stated", amount = "not_stated";      // SPEC 32.53: the three findings apart
  const price = oc.get("payment_amount"), named = (good) => { if (payee !== "differs") payee = good ? "matches" : "differs"; };
  if (oc.has("payment_amount")) amount = same(price, amt) ? "equal" : price instanceof Map && price.get("currency") === currency && isWhole(price.get("amount")) && value > BigInt(price.get("amount")) ? "over" : "differs";
  if (oc.has("payee")) named(same(oc.get("payee"), cc.get("payee")));
  for (const k of ["payee", "payment_amount", "payment_instrument"]) if (oc.has(k)) { need(k === "payee" ? isMerchant(oc.get(k)) : k !== "payment_instrument" || isInstrument(oc.get(k)), ONLY_PYTHON); broken ||= !same(oc.get(k), cc.get(k)); }
  for (const c of cons) {
    const type = c instanceof Map ? c.get("type") : null, max = c?.get?.("max"), min = c?.get?.("min");
    if (type === "payment.amount_range") {
      need(only(c, ["type", "currency", "max", "min"]) && isText(c.get("currency")) && isWhole(max) && (!c.has("min") || isWhole(min)), ONLY_PYTHON);
      const past = c.get("currency") === currency && value > BigInt(max), out = c.get("currency") !== currency || past || c.has("min") && value < BigInt(min);
      broken ||= out;
      amount = past || amount === "over" ? "over" : out || amount === "differs" ? "differs" : amount === "equal" ? "equal" : "within";
    } else if (type === "payment.allowed_payees") {
      need(only(c, ["type", "allowed"]) && Array.isArray(c.get("allowed")) && c.get("allowed").every(isMerchant), ONLY_PYTHON);
      const to = cc.get("payee"), like = (a) => a.get("id") && to.get("id") ? a.get("id") === to.get("id") : Boolean(a.get("name")) && a.get("name") === to.get("name") && Boolean(a.get("website")) && a.get("website") === to.get("website");
      named(c.get("allowed").some(like));
      broken ||= !c.get("allowed").some(like);
    } else if (type === "payment.allowed_payment_instruments") {
      need(only(c, ["type", "allowed"]) && Array.isArray(c.get("allowed")) && c.get("allowed").every(isInstrument), ONLY_PYTHON);
      broken ||= !c.get("allowed").some((a) => a.get("id") === pi.get("id"));
    } else if (type === "payment.budget") {
      need(only(c, ["type", "currency", "max"]) && EXPONENT.has(c.get("currency")) && isWhole(max) && max >= 0, ONLY_PYTHON);
      broken ||= c.get("currency") !== currency || value > readings(c).at(-1);
    } else if (type === "payment.agent_recurrence") {
      need(only(c, ["type", "frequency", "max_occurrences"]) && ["ON_DEMAND", "DAILY", "WEEKLY", "BIWEEKLY", "MONTHLY", "QUARTERLY", "ANNUALLY"].includes(c.get("frequency")) && (!c.has("max_occurrences") || typeof c.get("max_occurrences") === "number" && c.get("max_occurrences") > 0), ONLY_PYTHON);
      broken ||= !types.includes("payment.amount_range") || !types.includes("payment.budget");
    } else throw new Bad(ONLY_PYTHON);
  }
  const times = (k) => { const all = [open.whole, oc].filter((x) => x.has(k)).map((x) => x.get(k)); need(all.every((x) => typeof x === "number"), ONLY_PYTHON); return all; }, exp = times("exp"), nbf = times("nbf"), tid = cc.get("transaction_id");
  const refs = new Set(["AP2" + sha(chain).toString("hex").slice(0, 28).toUpperCase()]);
  if (tid && [...tid].length <= 35 && tid !== "NOTPROVIDED") refs.add(tid);
  return { open: open.id, use: close.id, long: [...tid].length > 31 && [...tid].length <= 35, terms: oc, cons, amount: value, currency, broken, stated: new Map(Object.entries({ purchase: "not_stated", payee, amount })), refs, reference: b64u(sha(hops[1])), payee: payto(pi.get("payee_address")), payer: payto(pi.get("id")), exp: exp.length ? Math.min(...exp) : null, nbf: nbf.length ? Math.max(...nbf) : null };
}
const readings = (b) => { const m = BigInt(b.get("max")), major = m * 10n ** BigInt(EXPONENT.get(b.get("currency"))); return major === m ? [m] : [m, major].sort((x, y) => (x < y ? -1 : 1)); };

// ---------------------------------------------------------------- the comparison
const BREACHES = ["paid_after_the_revocation", "paid_before_the_mandate", "paid_after_the_mandate", "another_payee", "another_payer_account", "another_currency", "amount_over_the_mandate", "a_term_of_the_mandate_is_broken", "paid_twice", "used_more_than_once", "max_occurrences", "budget"];
const NOT_SHOWN = ["what was asked for and what was delivered: only the payments are read", "that no other payment was made under the mandate: only the documents given are read", "who holds the keys given: that a key is the bank's, or the processor's, is the word of who gave it",
  "that a payment outside the mandate was not authorised in law, or who has to bear it: `mandate_exceeded` compares documents, and nothing else", "that the payer passed a strong customer authentication: no document read here says it"];
const NOT_SIGNED = "that the bank wrote the statement: the file carries no signature that this program reads, and whoever gave it can have changed it";

function against(m, f, signed) {
  const over = [], gaps = [];
  let { units, ccy } = f;
  if (ccy !== m.currency) {
    if (f.asked && f.asked[1] === m.currency) { [units, ccy] = f.asked; gaps.push("the_debit_is_in_another_currency"); } else if (f.asked || signed) over.push("another_currency"); else gaps.push("the_amount_is_in_another_currency");
  }
  if (ccy === m.currency) {
    if (units < m.amount) gaps.push("amount_below_the_mandate");
    else if (units > m.amount) f.charges ? gaps.push("charges_can_be_in_the_amount") : over.push("amount_over_the_mandate");
  }
  for (const [who, why] of [["payee", "another_payee"], ["payer", "another_payer_account"]]) {
    if (m[who] === null) gaps.push(`the_mandate_names_no_${who}_account`); else if (f[who] === null) gaps.push(`the_${who}_account_is_not_shown`); else { const how = apart(m[who], f[who]); if (how === "is_another") over.push(why); else if (how) gaps.push(`the_${who}_account_${how}`); }
  }
  return [over, gaps, ccy === m.currency ? units : null];
}
const eq = (a, b) => Array.isArray(a) ? a[0] === b[0] && a[1] === b[1] : a === b;
/** One movement told by more than one document is one, by the bank's own reference. */
function merge(found, told) {
  const by = new Map(), bare = new Map(), out = [];
  for (const [doc, x] of found) { const [to, k] = x.ref ? [by, `${x.payer}\n${x.ref}`] : [bare, doc]; to.set(k, [...(to.get(k) ?? []), x]); }
  for (const all of by.values()) {
    const first = all.find((x) => x.state === "BOOK") ?? all[0];
    if (all.some((x) => ["kind", "units", "ccy", "payee", "asked"].some((k) => x[k] !== null && first[k] !== null && !eq(x[k], first[k])))) told.push("the_documents_disagree");
    else out.push({ ...first, payee: all.find((x) => x.payee)?.payee ?? null });
  }
  if (bare.size + (by.size ? 1 : 0) > 1 && bare.size) told.push("two_movements_cannot_be_told_apart");
  if (bare.size && !by.size) out.push(...[...bare.values()].reduce((a, b) => (b.length > a.length ? b : a)));
  return out;
}

function judge(mandates, statements, responses, receipts, refused, unit) {
  const head = mandates[0], gaps = [...refused], breaches = new Map(), rows = [];
  need(mandates.every((m) => m.open === head.open && m.currency === head.currency), "the mandates given are not of one open mandate and one currency");
  need(new Set(mandates.map((m) => m.use)).size === mandates.length, "a mandate is given twice");
  const note = (map, why, evidence) => { if (map.get(why) !== SIGNED) map.set(why, evidence); }, owners = (e2e) => mandates.filter((m) => m.refs.has(e2e));
  const tied = new Map(mandates.map((m) => [m.use, { moves: [], signed: new Map(), receipts: new Map() }]));
  let loose = 0, held = 0n;
  statements.forEach((s, n) => {
    gaps.push(...s.gaps);
    for (const x of s.moves) {
      const mine = x.kind === "correction" ? [] : owners(x.e2e);
      if (mine.length === 1) tied.get(mine[0].use).moves.push([n, x]); else if (mine.length) gaps.push("one_reference_two_mandates"); else if (x.kind === "out" && x.state !== "INFO") loose++;
    }
  });
  for (const x of responses) {
    const mine = owners(x.e2e);
    if (mine.length === 1) { const to = tied.get(mine[0].use).signed; to.set(x.id, [...(to.get(x.id) ?? []), x]); } else gaps.push(mine.length ? "one_reference_two_mandates" : "a_response_is_of_no_mandate_given");
  }
  for (const x of receipts) {
    const m = mandates.find((y) => y.reference === x.reference);
    if (m) { const to = tied.get(m.use).receipts; to.set(x.payment, (to.get(x.payment) ?? new Set()).add(x.success)); } else gaps.push("a_receipt_is_of_no_mandate_given");
  }
  for (const m of [...mandates].sort((a, b) => (a.use < b.use ? -1 : 1))) {
    const t = tied.get(m.use), over = new Map(), why = [], broke = (b, evidence) => { note(over, b, evidence); note(breaches, b, evidence); };
    const moves = merge(t.moves, why), clear = moves.filter((x) => !x.doubt), booked = (kind) => clear.filter((x) => x.kind === kind && x.state === "BOOK");
    why.push(...moves.filter((x) => x.doubt).map((x) => x.doubt));
    const outs = booked("out"), backs = booked("return"), settled = [], waiting = clear.filter((x) => x.kind === "out" && x.state !== "BOOK"), facts = [];
    if (clear.some((x) => x.kind === "in")) why.push("a_credit_names_the_mandate");
    let refusals = 0;
    for (const all of t.signed.values()) {
      const states = new Set(all.map((x) => x.state));
      if (all.some((x) => ["units", "ccy", "payee", "payer", "created", "e2e"].some((k) => x[k] !== all[0][k])) || states.has("settled") && states.has("refused")) why.push("the_documents_disagree");
      else if (states.has("settled")) settled.push(all[0]); else if (states.has("refused")) refusals++; else waiting.push(all[0]);
    }
    for (const x of settled) {
      const [o, g, units] = against(m, x, true);
      why.push(...g);
      o.forEach((b) => broke(b, SIGNED));
      facts.push(units);
      for (const [d, b] of [[m.exp === null ? 0 : x.created - m.exp, "paid_after_the_mandate"], [m.nbf === null ? 0 : m.nbf - x.created, "paid_before_the_mandate"]]) if (d > TOLERANCE) broke(b, SIGNED); else if (d > 0) why.push("the_clocks_can_differ");
    }
    const told = [];
    for (const x of outs) {
      const [o, g, units] = against(m, x, false), how = settled.flatMap((s, n) => [units === facts[n] ? "" : "units", ...["payee", "payer"].map((k) => x[k] === null || s[k] === null ? "" : apart(x[k], s[k]))]).filter(Boolean);
      told.push(units);
      if (how.length) { why.push(how.every((h) => h === "cannot_be_compared") ? "the_documents_cannot_be_compared" : "the_documents_disagree"); continue; }
      o.forEach((b) => broke(b, STATED));
      if (settled.length) continue;
      why.push(...g);
      if (!x.booked) { why.push("the_booking_is_not_dated"); continue; }
      if (m.nbf !== null && x.booked[1] < m.nbf) broke("paid_before_the_mandate", STATED);
      if (m.exp !== null && x.booked[1] > m.exp) why.push("the_order_is_not_shown_in_time");
    }
    if (backs.length && !outs.length && !settled.length) why.push("a_return_without_its_payment");
    const words = [...t.receipts.values()], good = words.filter((s) => s.size === 1 && s.has(true)).length;
    if (words.some((s) => s.size > 1) || words.length && !good && (settled.length || outs.length) || refusals && (outs.length || good) && !settled.length) why.push("the_documents_disagree");
    const count = Math.max(settled.length, outs.length), proof = settled.length ? SIGNED : outs.length ? STATED : good ? RECEIPT : NONE;
    // a return of a part hides no payment: the returns give back whole payments, the smallest first (SPEC 32.50 (g))
    const amounts = settled.length >= outs.length ? facts : told, less = backs.filter((x) => x.ccy === m.currency).reduce((a, x) => a + x.units, 0n);
    let undone = 0;
    if (amounts.some((u) => u === null || u === undefined)) undone = backs.length;      // shortcut: as in apc_bank.py
    else for (let left = less, sorted = [...amounts].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)); undone < sorted.length && undone < backs.length && sorted[undone] <= left; undone += 1) left -= sorted[undone];
    if (settled.length > 1) { if (settled.length - undone > 1) broke("paid_twice", SIGNED); } else if (count - undone > 1) broke("paid_twice", STATED); else if (good > 1) broke("paid_twice", RECEIPT);
    if (count > 1 && count - undone <= 1) why.push("paid_again_after_a_return"); else if (count && backs.length) why.push("a_payment_came_back");
    if (good && !count) why.push("the_receipt_has_no_amount");
    if ((count || good) && m.broken) broke("a_term_of_the_mandate_is_broken", proof);
    const paid = amounts.reduce((a, u) => a + (u ?? 0n), 0n), net = paid > less ? paid - less : 0n;
    const state = count ? "paid" : good ? "receipt_only" : waiting.length ? "accepted_not_settled" : refusals || words.length ? "refused" : "not_shown";
    if (waiting.length && !count || state === "not_shown") why.push(waiting.length ? "an_accepted_payment_is_not_settled" : "no_document_shows_the_payment");
    if (["receipt_only", "accepted_not_settled", "not_shown"].includes(state)) held += m.amount; else if (waiting.length) why.push("another_payment_can_still_be_settled");
    if (proof === STATED) why.push("the_statement_is_not_signed");
    rows.push({ m, state, proof, paid, net, over: BREACHES.filter((b) => over.has(b)), reasons: [...new Set(why)], live: count ? count > undone : good > 0 });
    gaps.push(...why);
  }
  const of = (type) => head.cons.filter((c) => c.get("type") === `payment.${type}`), budgets = of("budget"), uses = of("agent_recurrence");
  const used = rows.filter((r) => r.state === "paid" || r.state === "receipt_only"), live = rows.filter((r) => r.live), weakest = [RECEIPT, STATED, SIGNED].find((e) => live.some((r) => r.proof === e)) ?? NONE;
  for (const [most, name] of uses.length ? uses.filter((r) => r.has("max_occurrences")).map((r) => [r.get("max_occurrences"), "max_occurrences"]) : [[1, "used_more_than_once"]]) if (live.length > most) note(breaches, name, weakest); else if (used.length > most) gaps.push("over_unless_a_return_counts");
  const sum = (k) => rows.reduce((a, r) => a + r[k], 0n), total = sum("paid"), net = sum("net");
  for (const b of budgets) {
    const all = readings(b), most = unit === "minor" ? all[0] : all.at(-1);
    if (net > most) note(breaches, "budget", weakest); else if (total > most) gaps.push("over_unless_a_return_counts"); else if (unit === undefined && total > all[0]) gaps.push("budget_unit_ambiguous");
  }
  if (budgets.length || uses.length) gaps.push("other_payments_of_the_mandate_are_not_shown");
  if (uses.some((r) => r.get("frequency") !== "ON_DEMAND") && used.length > 1) gaps.push("the_frequency_is_not_checked");
  if (!head.terms.has("payment_amount") && !of("amount_range").length && !budgets.length) gaps.push("mandate_without_an_amount_limit");
  if (loose) gaps.push("movements_of_no_mandate_given");
  if (!used.length) gaps.push("no_payment_is_shown");
  const found = BREACHES.filter((b) => breaches.has(b)), said = [...found, ...new Set(gaps)], map = (o) => new Map(Object.entries(o));
  return map({
    verdict: found.length ? "mandate_exceeded" : gaps.length ? "not_established" : "payment_within_the_mandate", also: said.slice(1), breaches: found.map((b) => map({ breach: b, evidence: breaches.get(b) })),
    by_payment: rows.map((r) => map({ closed_mandate_sha256: r.m.use, state: r.state, evidence: r.proof, amount: r.m.amount, paid: r.paid, net: r.net, over: r.over, against_the_mandate: r.m.stated, reasons: r.reasons })),
    open_mandate_sha256: head.open, budget_unit: unit ?? "not_given", currency: head.currency, total, net, held, movements_of_no_mandate_given: loose,
    notices: [...(mandates.some((m) => m.long) ? ["a_transaction_id_is_longer_than_31_characters"] : []), ...(head.exp === null ? ["the_open_mandate_shows_no_expiry"] : [])], not_read: [...new Set([...statements, ...responses].flatMap((s) => s.notRead))].sort(),
    does_not_show: [...NOT_SHOWN, ...(statements.length ? [NOT_SIGNED] : [])], ...(said.length ? { reason: said[0] } : {}),
  });
}

const ONE = ["--user-key", "--bank-key", "--bank-iss", "--bank-tan", "--receipt-key", "--budget-unit"], MORE = { "--statement": 1, "--response": 2, "--receipt": 1 };
export function run(argv, now = Math.floor(Date.now() / 1000)) {
  const one = new Map(), many = { "--statement": [], "--response": [], "--receipt": [] }, paths = [];
  for (let i = 0; i < argv.length;) {
    const a = argv[i], n = ONE.includes(a) ? 1 : MORE[a] ?? 0, v = argv.slice(i + 1, i + 1 + n);
    need((n || !a.startsWith("-")) && v.length === n && !v.some((x) => x === "" || x.startsWith("--")) && !one.has(a), "usage: node js/apc_bank.mjs --user-key JWK.json [...] MANDATE.json ... (--help)");
    if (!n) paths.push(a); else if (ONE.includes(a)) one.set(a, v[0]); else many[a].push(v);
    i += 1 + n;
  }
  need(paths.length && one.has("--user-key") && ["major", "minor", undefined].includes(one.get("--budget-unit")), "usage: node js/apc_bank.mjs --user-key JWK.json [...] MANDATE.json ... (--help)");
  const read = (p) => { try { const b = fs.statSync(p).isFile() && fs.readFileSync(p); need(b && b.length <= 64 * 2 ** 20, ""); return b; } catch { throw new Bad("a file cannot be read"); } };
  const readJson = (p) => { try { return json(read(p), ""); } catch { throw new Bad("a file is not JSON, or has a member twice"); } };
  const [user, bank, receiver] = ["--user-key", "--bank-key", "--receipt-key"].map((k) => one.has(k) ? readJson(one.get(k)) : null);
  p256(user);
  if (receiver) p256(receiver);
  if (bank) {
    const names = ["kty", "n", "e", "kid"], n = bank instanceof Map && isText(bank.get("n")) && /^[A-Za-z0-9_-]+$/.test(bank.get("n")) ? Buffer.from(bank.get("n"), "base64url") : Buffer.alloc(0);
    need(names.every((k) => bank.has?.(k)) && only(bank, [...names, "alg", "use", "key_ops"]) && bank.get("kty") === "RSA" && bank.get("e") === "AQAB" && isText(bank.get("kid")) && bank.get("kid") && ["PS256", undefined].includes(bank.get("alg"))
      && ["sig", undefined].includes(bank.get("use")) && b64u(n) === bank.get("n") && n.length >= 256 && n.length <= 1024 && n[0] >= 128 && n.at(-1) & 1, "--bank-key: not an RSA public key for PS256");
  }
  const mandates = paths.map((p) => readMandate(readJson(p), user)), refused = [], files = [], got = { "--statement": [], "--response": [], "--receipt": [] };
  const readers = { "--statement": readStatement, "--response": (b, s) => readResponse(b, s.toString("latin1").replace(/^[ \r\n]+|[ \r\n]+$/g, ""), bank, one.get("--bank-iss"), one.get("--bank-tan"), now), "--receipt": (b) => readReceipt(b, receiver) };
  for (const kind of Object.keys(readers)) many[kind].forEach((given, n) => {
    const raw = given.map(read), digest = sha(raw[0]).toString("hex");
    need(!files.some((f) => f.get("kind") === kind.slice(2) && f.get("sha256") === digest), `${kind}: a document is given twice`);
    files.push(new Map([["kind", kind.slice(2)], ["sha256", digest]]));
    try { got[kind].push(readers[kind](...raw)); } catch (e) { if (!(e instanceof Refused)) throw e; refused.push(`refused:${kind.slice(2)}_${n + 1}:${e.message}`); }
  });
  const out = judge(mandates, got["--statement"], got["--response"], got["--receipt"], refused, one.get("--budget-unit")).set("documents", files);
  console.log(write(out, ", ", ": ", true));
  return { payment_within_the_mandate: 0, mandate_exceeded: 1 }[out.get("verdict")] ?? 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const argv = process.argv.slice(2);
  if (argv.length === 1 && ["-h", "--help"].includes(argv[0])) console.log(fs.readFileSync(new URL(import.meta.url), "utf8").split("*/")[0].replace(/^.*\n\/\* /, ""));
  else {
    try { process.exitCode = run(argv); } catch (e) {
      const known = e instanceof Bad;      // the text of any other error can hold an account
      console.error(known ? "apc_bank: nothing decided: " + e.message : "apc_bank: nothing decided, an error of this program: " + e.constructor.name);
      process.exitCode = known ? 64 : 70;
    }
  }
}
