"""the Verifiable Intent v0.1 delegation chain (L1 -> L2 -> L3a/L3b) read
closed and verified offline. SPEC.md 32.51 is the rule; this file follows it.

Sources in force (read 2026-12-18): agent-intent/verifiable-intent main 356c296 (Apache-2.0), spec/credential-format.md
0.1-draft and spec/constraints.md; RFC 9901 (SD-JWT), RFC 7515/7517/7518/7519, RFC 7800. ES256 is apc_ap2's
(SPEC 9), the strict JSON reader apc_verify's, the token currencies apc_mandate's (SPEC 31.4): reused, not rewritten.

    python3 apc_vi.py CASE.json --issuer-key JWK.json
                                     one report on standard output; exit 0 verified (what was authorised, never that a card was charged), 1 failed, 2 incomplete,
                                     3 refused or unsupported, 64 usage or no signature library
--issuer-key: the P-256 key of the Issuer, yours to know. Without it no chain is `verified`: whoever writes the case writes the key in it (SPEC 32.51 (2)).
"""
import datetime
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apc_siglib  # noqa: E402
import apc_arguments  # noqa: E402

apc_siglib.guard("apc_vi", __name__ == "__main__")
import apc_assets  # noqa: E402
import apc_verify as av  # noqa: E402
from apc_ap2 import b64u, b64u_decode, es256_verify, p256_on_curve  # noqa: E402
from apc_mandate import ISO4217_EXPONENT, TOKEN_CURRENCY  # noqa: E402
from apc_verify import Refusal, Unsupported, _obj  # noqa: E402

VERSION = "apc_vi 0.28.0"
CASE_VERSION = "apc-vi-1"
MC_VCT = "https://credentials.mastercard.com/card"
SKEW = 300
CO_FINAL, PA_FINAL = "mandate.checkout.1", "mandate.payment.1"
CO_OPEN, PA_OPEN = "mandate.checkout.open.1", "mandate.payment.open.1"
ISO20022 = ("INDA", "DAIL", "WEEK", "TOWK", "TWMN", "MNTH", "TOMN", "QUTR", "FOMN", "SEMI", "YEAR", "TYEA")
CHECKOUT_TYPES = ("mandate.checkout.allowed_merchants", "mandate.checkout.line_items")
PAYMENT_TYPES = ("mandate.payment.allowed_payees", "mandate.payment.amount_range", "mandate.payment.budget",
                 "mandate.payment.recurrence", "mandate.payment.agent_recurrence", "mandate.payment.reference")
URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[\x21-\x7e]+\Z")
CUR = re.compile(r"[A-Z]{3}\Z")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
DIGEST = re.compile(r"[A-Za-z0-9_-]{43}\Z")
ASCII = re.compile(r"[\x21-\x7e]+\Z")            # VI 6.2: the hash is over ASCII(checkout_jwt)
DEC = re.compile(r"(0|[1-9][0-9]{0,77})\Z")
JOSE_KEY_HEADERS = ("jwk", "x5c", "x5u", "jku")
CLAIMS = {"L1": ("iss", "sub", "iat", "exp", "vct", "cnf", "_sd_alg", "_sd"),
          "L2": ("nonce", "aud", "iss", "iat", "exp", "sd_hash", "delegate_payload", "_sd_alg", "_sd"),
          "L3": ("nonce", "aud", "iat", "exp", "sd_hash", "delegate_payload", "_sd_alg", "_sd")}
MC_PROFILE = ("pan_last_four", "scheme", "card_id", "email")
LINE_ITEM_SHOWN = ("id", "sku", "name", "title", "quantity", "unit_price", "currency", "item")   # VI 11.2 and constraints 4.2


class VFail(Exception):
    """a check failed: (check, reason)"""


class Undisclosed:
    """an array element {"...": d} whose disclosure was not presented (RFC 9901 7.1 step 3.c.i)"""

    def __init__(self, d):
        self.digest = d


def _fail(check, reason):
    raise VFail(check, reason)


def _digest(text):
    return b64u(hashlib.sha256(text.encode("ascii")).digest())


def _int(v, path, lo=0):
    if isinstance(v, bool) or not isinstance(v, int) or v < lo:
        raise Refusal("%s: not an integer >= %d" % (path, lo))
    return v


def _s(v, path, rx=None):
    if not isinstance(v, str) or not v or (rx is not None and not rx.match(v)):
        raise Refusal("%s: not a %sstring" % (path, "well-formed " if rx is not None else "non-empty "))
    return v


def _b64(seg, path):
    try:
        return b64u_decode(seg)
    except ValueError:
        raise Refusal("%s: not canonical unpadded base64url (RFC 7515 section 2)" % path)


def _json_bytes(b, path):
    try:
        text = b.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("%s: not UTF-8" % path)
    try:
        return av.strict_json(text)
    except Refusal as e:
        raise Refusal("%s: %s" % (path, e))


# ------------------------------------------------------------------ 32.51 (3) step 1: one presentation
def parse_presentation(s, path):
    if not isinstance(s, str) or not s.endswith("~"):
        raise Refusal("%s: not an SD-JWT presentation ending with '~' (VI layers carry no Key Binding JWT)" % path)
    parts = s.split("~")
    jwt, discs = parts[0], parts[1:-1]
    segs = jwt.split(".")
    if len(segs) != 3:
        raise Refusal("%s: the JWT is not three segments" % path)
    header = _json_bytes(_b64(segs[0], path + ".header"), path + ".header")
    payload = _json_bytes(_b64(segs[1], path + ".payload"), path + ".payload")
    sig = _b64(segs[2], path + ".signature")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise Refusal("%s: header and payload must be JSON objects" % path)
    out = []
    for i, enc in enumerate(discs):
        q = "%s.disclosure[%d]" % (path, i)
        if not enc:
            raise Refusal("%s: empty (two '~' in a row)" % q)
        arr = _json_bytes(_b64(enc, q), q)
        if not isinstance(arr, list) or len(arr) not in (2, 3) or not isinstance(arr[0], str):
            raise Refusal("%s: not [salt, value] or [salt, name, value] (RFC 9901 4.2)" % q)
        if len(arr) == 3 and (not isinstance(arr[1], str) or arr[1] in ("_sd", "...", "_sd_alg")):
            raise Refusal("%s: the claim name is not a string or is _sd, ... or _sd_alg (RFC 9901 4.1.1, 7.1)" % q)
        out.append((enc, arr, _digest(enc)))
    return {"text": s, "jwt": jwt, "h64": segs[0], "p64": segs[1], "sig": sig, "header": header,
            "payload": payload, "discs": out}


def parse_jwk(v, path, need_kid=False):
    _obj(v, path, ("kty", "crv", "x", "y"), ("kid", "alg", "use"))
    if v["kty"] != "EC" or v["crv"] != "P-256":
        raise Refusal("%s: not an EC P-256 key" % path)
    if "kid" in v:
        _s(v["kid"], path + ".kid")
    elif need_kid:
        raise Refusal("%s: missing member(s) ['kid'] (VI 4.6)" % path)
    if v.get("alg", "ES256") != "ES256" or v.get("use", "sig") != "sig":
        raise Refusal("%s: alg/use not ES256/sig" % path)
    x, y = (_b64(_s(v[k], path + "." + k), path + "." + k) for k in ("x", "y"))
    pt = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
    if len(x) != 32 or len(y) != 32 or not p256_on_curve(pt):
        raise Refusal("%s: not a point of P-256" % path)
    return pt


# ------------------------------------------------------------------ 32.51 (3) steps 2-3: header and signature
def check_header(tok, layer, typ, ignored, terminal=False):
    h = tok["header"]                             # alg and crit: check_signature, called on every token
    if h.get("typ") != typ:
        _fail(layer, "typ_not_" + typ.replace("+", "_").replace("-", "_"))
    if terminal and any(k in h for k in JOSE_KEY_HEADERS):
        _fail(layer, "key_in_l3_header")
    if "kid" in h and (not isinstance(h["kid"], str) or not h["kid"]):
        raise Refusal("%s header.kid: not a non-empty string" % layer)
    for k in sorted(set(h) - {"alg", "typ", "kid"}):
        ignored.append("%s header %s" % (layer, apc_siglib.nameable(k)))


def check_signature(tok, key, layer):
    h = tok["header"]
    if h.get("alg") != "ES256":                   # before the signature: `none` and every other algorithm (VI 12)
        _fail(layer, "alg_not_es256")
    if "crit" in h:
        _fail(layer, "crit_not_understood")
    if not es256_verify(key, (tok["h64"] + "." + tok["p64"]).encode("ascii"), tok["sig"]):
        _fail(layer, "signature_invalid")


# ------------------------------------------------------------------ 32.51 (3) step 5: disclosures
def resolve(tok, layer, vi_top_sd):
    """The processed payload (RFC 9901 7.1, with VI's top-level _sd deviation when vi_top_sd)."""
    by = {}
    for enc, arr, d in tok["discs"]:
        if d in by:
            _fail(layer, "duplicate_disclosure")
        by[d] = arr
    used, seen_el, seen_sd, deferred = set(), set(), set(), []

    def walk(v, depth, top=False):
        if depth > 2 * av.MAX_JSON_DEPTH:           # the payload and the disclosures it draws, counted together
            raise Refusal("%s: disclosures nested deeper than %d" % (layer, 2 * av.MAX_JSON_DEPTH))
        if isinstance(v, list):
            res = []
            for e in v:
                if isinstance(e, dict) and "..." in e:
                    if len(e) != 1 or not isinstance(e["..."], str):
                        raise Refusal("%s: an array element with '...' is not {\"...\": digest}" % layer)
                    d = e["..."]
                    if d in seen_el:
                        _fail(layer, "digest_twice")
                    seen_el.add(d)
                    if d in by:
                        if len(by[d]) != 2:
                            _fail(layer, "object_disclosure_as_array_element")
                        used.add(d)
                        res.append(walk(by[d][1], depth + 1))
                    else:
                        res.append(Undisclosed(d))
                else:
                    res.append(walk(e, depth + 1))
            return res
        if not isinstance(v, dict):
            return v
        if "..." in v:
            raise Refusal("%s: a member named '...' outside an array element (RFC 9901 4.2.4.2)" % layer)
        if not top and "_sd_alg" in v:
            raise Refusal("%s: _sd_alg below the top level (RFC 9901 4.1.1)" % layer)
        out = {k: walk(c, depth + 1) for k, c in v.items() if k != "_sd"}
        if "_sd" in v:
            sd = v["_sd"]
            if not isinstance(sd, list) or any(not isinstance(x, str) for x in sd):
                raise Refusal("%s: _sd is not an array of strings" % layer)
            for d in sd:
                if d in seen_sd:
                    _fail(layer, "digest_twice")
                seen_sd.add(d)
                if d not in by:
                    continue
                if len(by[d]) == 2:
                    if not (top and vi_top_sd):
                        _fail(layer, "array_disclosure_in_sd")
                    deferred.append(d)
                    continue
                if by[d][1] in out:
                    _fail(layer, "disclosed_claim_already_present")
                used.add(d)
                out[by[d][1]] = walk(by[d][2], depth + 1)
        return out

    claims = walk(tok["payload"], 0, True)
    if any(d not in seen_el for d in deferred):
        _fail(layer, "array_disclosure_only_in_sd")
    if set(by) - used:
        _fail(layer, "unreferenced_disclosure")
    return claims


# ------------------------------------------------------------------ 32.51 (3) steps 4 and 6: claims and time
def require(tok, layer, required):
    """32.51 (3) step 4, before the disclosures are read: the grammar first"""
    p = tok["payload"]
    for k in required:
        if k not in p:
            raise Refusal("%s: missing claim %s" % (layer, k))
    for k in ("iat", "exp"):
        if k in p:
            _int(p[k], "%s.%s" % (layer, k))
    if "delegate_payload" in required:
        raw = p["delegate_payload"]
        if not isinstance(raw, list) or any(not (isinstance(e, dict) and set(e) == {"..."}) for e in raw):
            raise Refusal("%s.delegate_payload: not an array of {\"...\": digest} (VI 9.1)" % layer)


def check_claims(tok, claims, layer, table, ignored, conf, at, extra_ok=()):
    p = tok["payload"]
    for k in ("_sd", "_sd_alg"):
        if k not in p:
            conf.append("%s omits %s (REQUIRED in VI's table, read by no verifier rule)" % (layer, k))
    if "_sd_alg" in p and p["_sd_alg"] != "sha-256":
        _fail(layer, "sd_alg_not_sha256")
    for k in sorted(set(claims) - set(table) - set(extra_ok)):
        ignored.append("%s claim %s" % (layer, apc_siglib.nameable(k)))
    if p["exp"] < at - SKEW:
        _fail(layer, "expired")
    if p["iat"] > at + SKEW:
        _fail(layer, "iat_in_the_future")


def _str_claims(claims, layer, names, rx=None):
    for k in names:
        if k in claims:
            _s(claims[k], "%s.%s" % (layer, k), rx)


# ------------------------------------------------------------------ V1
def verify_l1(case, ignored, conf, at, ikey):
    tok = parse_presentation(case["l1"], "l1")
    check_header(tok, "V1", "sd+jwt", ignored)
    kid = tok["header"].get("kid")
    if kid is None:
        raise Refusal("l1 header: missing kid (VI 3.2)")
    if "kid" in case["issuer_jwk"] and case["issuer_jwk"]["kid"] != kid:
        _fail("V1", "issuer_key_kid_not_the_header_kid")
    check_signature(tok, ikey, "V1")
    require(tok, "V1", ("iss", "sub", "iat", "exp", "vct", "cnf"))
    claims = resolve(tok, "V1", False)
    vct = case.get("l1_vct", MC_VCT)
    profile = MC_PROFILE if vct == MC_VCT else ()
    check_claims(tok, claims, "V1", CLAIMS["L1"], ignored, conf, at, profile)
    _str_claims(claims, "l1", ("sub",))
    _str_claims(claims, "l1", ("iss", "vct"), URI)
    if claims["vct"] != vct:
        _fail("V1", "vct_not_accepted")
    if "sd_hash" in tok["payload"]:
        _fail("V1", "sd_hash_in_l1")
    if vct == MC_VCT:
        for k in ("pan_last_four", "scheme"):
            if k not in claims:
                raise Refusal("l1: missing claim %s (Mastercard reference profile, VI 3.3)" % k)
        _s(claims["pan_last_four"], "l1.pan_last_four", re.compile(r"[0-9]{4}\Z"))
        _str_claims(claims, "l1", ("scheme", "card_id", "email"))
    if claims["exp"] - claims["iat"] > 366 * 86400:
        conf.append("V1 exp more than one year after iat (VI 3.3 SHOULD)")
    cnf = _obj(claims["cnf"], "l1.cnf", ("jwk",))
    return tok, claims, parse_jwk(cnf["jwk"], "l1.cnf.jwk")


# ------------------------------------------------------------------ V2: mandates and constraints
def _obj_or_ref(v, path, req, opt):
    if isinstance(v, Undisclosed):
        return v
    return _obj(v, path, req, opt)


def parse_constraint(c, path, ignored, kind):
    """(type, constraint) or VFail; a registered constraint outside its schema fails with its path."""
    if not isinstance(c, dict) or not isinstance(c.get("type"), str) or not c["type"]:
        _fail("V2", "constraint_without_type:" + path)
    t = c["type"]
    if t not in CHECKOUT_TYPES + PAYMENT_TYPES:
        _fail("V2", "unknown_constraint_type_in_open_mandate:" + apc_siglib.bare_name(t))
    if (t in CHECKOUT_TYPES) != (kind == "checkout"):
        _fail("V2", "constraint_in_the_wrong_mandate:" + t)
    schema = {"mandate.checkout.allowed_merchants": (("type", "allowed"), ()),
              "mandate.payment.allowed_payees": (("type", "allowed"), ()),
              "mandate.checkout.line_items": (("type", "items"), ("match_mode",)),
              "mandate.payment.amount_range": (("type", "currency"), ("min", "max")),
              "mandate.payment.budget": (("type", "currency", "max"), ("min",)),
              "mandate.payment.recurrence": (("type", "frequency", "start_date"), ("end_date", "number")),
              "mandate.payment.agent_recurrence": (("type", "frequency", "start_date", "end_date"),
                                                   ("max_occurrences",)),
              "mandate.payment.reference": (("type", "conditional_transaction_id"), ())}[t]
    missing = [k for k in schema[0] if k not in c]
    if missing:
        _fail("V2", "constraint_missing_%s:%s" % (missing[0], path))
    for k in sorted(set(c) - set(schema[0]) - set(schema[1])):
        ignored.append("%s member %s (kept, VI constraints 3.2)" % (path, apc_siglib.nameable(k)))

    def bad(what):
        _fail("V2", "constraint_malformed_%s:%s" % (what, path))
    try:
        if t in ("mandate.checkout.allowed_merchants", "mandate.payment.allowed_payees"):
            if not isinstance(c["allowed"], list):
                bad("allowed")
            if not c["allowed"]:
                _fail("V2", "empty_allowlist:" + path)
            for i, m in enumerate(c["allowed"]):
                m = _obj_or_ref(m, "%s.allowed[%d]" % (path, i), ("name", "website"), ("id",))
                if not isinstance(m, Undisclosed):
                    for k in m:
                        _s(m[k], "%s.allowed[%d].%s" % (path, i, k))
        elif t == "mandate.checkout.line_items":
            if not isinstance(c["items"], list):
                bad("items")
            if not c["items"]:
                _fail("V2", "empty_allowlist:" + path)
            if c.get("match_mode", "minimum") not in ("minimum", "exact"):
                bad("match_mode")
            for i, e in enumerate(c["items"]):
                q = "%s.items[%d]" % (path, i)
                _obj(e, q, ("id", "acceptable_items", "quantity"))
                _s(e["id"], q + ".id")
                _int(e["quantity"], q + ".quantity", 1)
                if not isinstance(e["acceptable_items"], list):
                    bad("acceptable_items")
                for j, a in enumerate(e["acceptable_items"]):
                    a = _obj_or_ref(a, "%s.acceptable_items[%d]" % (q, j), ("id", "title"), ())
                    if not isinstance(a, Undisclosed):
                        _s(a["id"], q + ".id")
                        _s(a["title"], q + ".title")
        elif t in ("mandate.payment.amount_range", "mandate.payment.budget"):
            _s(c["currency"], path + ".currency", CUR)
            for k in ("min", "max"):
                if k in c:
                    _int(c[k], path + "." + k, 1 if (t == "mandate.payment.budget" and k == "min") else 0)
            if "min" in c and "max" in c and c["min"] > c["max"]:
                bad("min_above_max")
        elif t in ("mandate.payment.recurrence", "mandate.payment.agent_recurrence"):
            codes = ISO20022 + (("ON_DEMAND",) if t == "mandate.payment.agent_recurrence" else ())
            if c["frequency"] not in codes:
                bad("frequency")
            for k in ("start_date", "end_date"):
                if k in c and not _real_date(c[k]):
                    bad(k)
            for k in ("number", "max_occurrences"):
                if k in c:
                    _int(c[k], path + "." + k, 1)
        else:
            _s(c["conditional_transaction_id"], path + ".conditional_transaction_id", DIGEST)
    except Refusal as e:
        _fail("V2", "constraint_malformed:%s" % e)
    return t, c


def _real_date(v):
    if not isinstance(v, str) or not DATE.match(v):
        return False
    try:
        datetime.date(int(v[:4]), int(v[5:7]), int(v[8:]))
        return True
    except ValueError:
        return False


def parse_mandate(m, path, ignored):
    if not isinstance(m, dict) or not isinstance(m.get("vct"), str):
        _fail("V2", "mandate_without_vct")
    vct = m["vct"]
    if vct == CO_FINAL:
        _obj(m, path, ("vct", "checkout_jwt", "checkout_hash"))
        _s(m["checkout_jwt"], path + ".checkout_jwt", ASCII)
        _s(m["checkout_hash"], path + ".checkout_hash", DIGEST)
    elif vct == PA_FINAL:
        _obj(m, path, ("vct", "payment_instrument", "payment_amount", "payee", "transaction_id"))
        parse_final_payment_fields(m, path)
    elif vct == CO_OPEN:
        _obj(m, path, ("vct", "cnf", "constraints"), ("prompt_summary",))
        if "prompt_summary" in m:
            _s(m["prompt_summary"], path + ".prompt_summary")
    elif vct == PA_OPEN:
        _obj(m, path, ("vct", "cnf", "payment_instrument", "constraints"), ("risk_data",))
        parse_instrument(m["payment_instrument"], path + ".payment_instrument")
        if "risk_data" in m:
            for k, v in _obj(m["risk_data"], path + ".risk_data", (), ("device_id", "ip_address")).items():
                _s(v, path + ".risk_data." + k)
    else:
        _fail("V2", "mandate_vct_not_recognized:" + apc_siglib.bare_name(vct))
    if vct in (CO_OPEN, PA_OPEN):
        key = parse_jwk(_obj(m["cnf"], path + ".cnf", ("jwk",))["jwk"], path + ".cnf.jwk", need_kid=True)
        if not isinstance(m["constraints"], list) or not m["constraints"]:
            _fail("V2", "open_mandate_without_constraints")
        kind = "checkout" if vct == CO_OPEN else "payment"
        cons = [parse_constraint(c, "%s.constraints[%d]" % (path, i), ignored, kind)
                for i, c in enumerate(m["constraints"])]
        return {"vct": vct, "m": m, "key": key, "cons": cons}
    return {"vct": vct, "m": m}


def parse_instrument(v, path):
    _obj(v, path, ("type", "id"), ("description",))
    for k in v:
        _s(v[k], path + "." + k)


def parse_payee(v, path):
    _obj(v, path, ("name", "website"), ("id",))
    for k in v:
        _s(v[k], path + "." + k)


def parse_final_payment_fields(m, path):
    parse_instrument(m["payment_instrument"], path + ".payment_instrument")
    parse_payee(m["payee"], path + ".payee")
    pa = _obj(m["payment_amount"], path + ".payment_amount", ("currency", "amount"))
    _s(pa["currency"], path + ".payment_amount.currency", CUR)
    _int(pa["amount"], path + ".payment_amount.amount")
    _s(m["transaction_id"], path + ".transaction_id", DIGEST)


def verify_l2(text, path, l1, ukey, ignored, conf, at, check):
    tok = parse_presentation(text, path)
    p = tok["payload"]
    check_signature(tok, ukey, check)
    require(tok, check, ("nonce", "aud", "iat", "exp", "sd_hash", "delegate_payload"))
    claims = resolve(tok, check, True)
    check_claims(tok, claims, check, CLAIMS["L2"], ignored, conf, at)
    _str_claims(claims, path, ("nonce", "aud"))
    _str_claims(claims, path, ("iss",), URI)
    if p["sd_hash"] != _digest(l1["text"]):
        _fail(check, "sd_hash_not_the_l1_presentation")
    raw = p["delegate_payload"]
    mandates, undisclosed = [], 0
    for i, (e, v) in enumerate(zip(raw, claims["delegate_payload"])):
        if isinstance(v, Undisclosed):
            undisclosed += 1
            continue
        pm = parse_mandate(v, "%s.delegate_payload[%d]" % (path, i), ignored)
        pm["digest"] = e["..."]
        mandates.append(pm)
    if not mandates:
        _fail(check, "no_mandate_disclosed")
    opens = [x for x in mandates if x["vct"] in (CO_OPEN, PA_OPEN)]
    if opens and len(opens) != len(mandates):
        _fail(check, "open_and_final_mandates_mixed")
    mode = "autonomous" if opens else "immediate"
    check_header(tok, check, "kb-sd-jwt+kb" if opens else "kb-sd-jwt", ignored)
    pairs = []
    if mode == "immediate":
        cos = {}
        for x in mandates:
            if x["vct"] == CO_FINAL:
                if _digest(x["m"]["checkout_jwt"]) != x["m"]["checkout_hash"]:
                    _fail(check, "checkout_hash_not_the_checkout_jwt")
                if x["m"]["checkout_hash"] in cos:
                    _fail(check, "duplicate_pair_key")
                cos[x["m"]["checkout_hash"]] = x
        seen = set()
        for x in mandates:
            if x["vct"] == PA_FINAL:
                t = x["m"]["transaction_id"]
                if t in seen:
                    _fail(check, "duplicate_pair_key")
                seen.add(t)
                if t not in cos:
                    _fail(check, "orphan_payment_mandate")
                pairs.append((cos[t], x))
        if set(cos) - seen:
            _fail(check, "orphan_checkout_mandate")
        if p["exp"] - p["iat"] > 900:
            conf.append("%s immediate exp more than 15 minutes after iat (VI 4.3 SHOULD, 7)" % check)
    else:
        key0 = opens[0]["m"]["cnf"]["jwk"]
        if any(not av._json_eq(x["m"]["cnf"]["jwk"], key0) for x in opens):
            _fail(check, "cnf_jwk_differs_between_mandates")
        if p["exp"] > l1["payload"]["exp"]:
            _fail(check, "l2_exp_after_l1_exp")
        digests = [e["..."] for e in raw]
        cos = {x["digest"]: x for x in mandates if x["vct"] == CO_OPEN}
        referenced = set()
        for x in mandates:
            if x["vct"] != PA_OPEN:
                continue
            refs = [c for t, c in x["cons"] if t == "mandate.payment.reference"]
            if len(refs) != 1:
                _fail(check, "payment_mandate_without_one_reference")
            cid = refs[0]["conditional_transaction_id"]
            if cid in referenced:
                _fail(check, "duplicate_pair_key")
            referenced.add(cid)
            if cid in cos:
                pairs.append((cos[cid], x))
            elif cid in digests and cid not in {m["digest"] for m in mandates}:
                pairs.append((None, x))             # its checkout is not disclosed here (VI 13.4 rule 11)
            else:
                _fail(check, "orphan_payment_mandate")
        for d, x in cos.items():
            if d not in referenced:
                if undisclosed:
                    pairs.append((x, None))         # its payment is not disclosed here
                else:
                    _fail(check, "orphan_checkout_mandate")
    return {"tok": tok, "claims": claims, "mode": mode, "mandates": mandates, "pairs": pairs,
            "agent_key": opens[0]["key"] if opens else None,
            "agent_kid": opens[0]["m"]["cnf"]["jwk"]["kid"] if opens else None}


# ------------------------------------------------------------------ V3
def verify_l3(side, case, l1, l2, ignored, conf, at, ck):
    check = "V3a" if side == "l3a" else "V3b"
    item = _obj(case[side], side, ("l2_view", "token"))
    vcheck = "V2.view_" + side
    view = verify_l2(item["l2_view"], side + ".l2_view", l1, l1["ukey"], ignored, conf, at, vcheck)
    if view["tok"]["jwt"] != l2["tok"]["jwt"]:
        _fail(vcheck, "view_not_of_this_l2")
    ck[vcheck] = "verified"
    want = PA_OPEN if side == "l3a" else CO_OPEN
    mine = [x for x in view["mandates"] if x["vct"] == want]
    if l2["mode"] != "autonomous":
        _fail(check, "l3_with_an_immediate_l2")
    if len(mine) != 1:
        _fail(check, "view_does_not_disclose_one_" + ("payment" if side == "l3a" else "checkout") + "_mandate")
    tok = parse_presentation(item["token"], side + ".token")
    check_header(tok, check, "kb-sd-jwt", ignored, terminal=True)
    if tok["header"].get("kid") is None:
        raise Refusal("%s header: missing kid (VI 5.2)" % side)
    if tok["header"]["kid"] != l2["agent_kid"]:
        _fail(check, "kid_not_the_l2_cnf_kid")
    check_signature(tok, l2["agent_key"], check)
    require(tok, check, ("nonce", "aud", "iat", "exp", "sd_hash", "delegate_payload"))
    claims = resolve(tok, check, True)
    if "cnf" in claims:
        _fail(check, "cnf_in_l3")
    check_claims(tok, claims, check, CLAIMS["L3"], ignored, conf, at)
    _str_claims(claims, side, ("nonce", "aud"))
    p = tok["payload"]
    if p["sd_hash"] != _digest(item["l2_view"]):
        _fail(check, "sd_hash_not_the_l2_view")
    if p["nonce"] == l2["tok"]["payload"]["nonce"]:
        _fail(check, "nonce_equal_to_the_l2_nonce")
    if p["exp"] - p["iat"] > 3600:
        _fail(check, "exp_more_than_one_hour_after_iat")
    if p["exp"] - p["iat"] > 300:
        conf.append("%s exp more than 5 minutes after iat (VI 7 RECOMMENDED)" % check)
    disclosed = [v for v in claims["delegate_payload"] if not isinstance(v, Undisclosed)]
    vct = PA_FINAL if side == "l3a" else CO_FINAL
    fm = [v for v in disclosed if isinstance(v, dict) and v.get("vct") == vct]
    rest = [v for v in disclosed if not (isinstance(v, dict) and v.get("vct") == vct)]
    if len(fm) != 1:
        _fail(check, "not_one_final_mandate")
    m = fm[0]
    q = side + ".mandate"
    if side == "l3a":
        _obj(m, q, ("vct", "payment_instrument", "payment_amount", "payee", "transaction_id"), ("selected_merchant",))
        parse_final_payment_fields(m, q)
        if "selected_merchant" in m:
            parse_payee(m["selected_merchant"], q + ".selected_merchant")
        if len(rest) > 1:
            _fail(check, "more_than_one_selected_merchant")
        for r in rest:
            parse_payee(r, side + ".selected_merchant")
        l2pi = mine[0]["m"]["payment_instrument"]
        if m["payment_instrument"]["type"] != l2pi["type"] or m["payment_instrument"]["id"] != l2pi["id"]:
            _fail(check, "payment_instrument_not_the_l2_one")
    else:
        _obj(m, q, ("vct", "checkout_jwt", "checkout_hash"), ("line_items", "prompt_summary"))
        _s(m["checkout_jwt"], q + ".checkout_jwt", ASCII)
        if "prompt_summary" in m:
            _s(m["prompt_summary"], q + ".prompt_summary")
        if rest:
            _fail(check, "unexpected_delegate_payload_entry")
        if _digest(m["checkout_jwt"]) != m["checkout_hash"]:
            _fail(check, "checkout_hash_not_the_checkout_jwt")
        if "line_items" in m:
            if not isinstance(m["line_items"], list):
                raise Refusal(q + ".line_items: not an array")
            for i, li in enumerate(m["line_items"]):
                qq = "%s.line_items[%d]" % (q, i)
                if not isinstance(li, dict) or not isinstance(_product(li), str) or not _product(li):
                    raise Refusal(qq + ": not an object that names its product (item.id, id or sku)")
                _int(li.get("quantity"), qq + ".quantity", 1)
                for k in sorted(set(li) - set(LINE_ITEM_SHOWN)):
                    ignored.append("%s member %s (kept, VI 5.5 gives no schema)" % (qq, apc_siglib.nameable(k)))
    ck[check] = "verified"
    return {"claims": claims, "mandate": m, "l2_mandate": mine[0], "view": view, "tok": tok}


# ------------------------------------------------------------------ V4
def _match(cand, target):
    if cand.get("id") and target.get("id"):
        return cand["id"] == target["id"]
    return cand.get("name") == target.get("name") and cand.get("website") == target.get("website")


def eval_payment(cons, fm, spend, at, out, prefix):
    amt, cur, payee = fm["payment_amount"]["amount"], fm["payment_amount"]["currency"], fm["payee"]
    types = [t for t, _ in cons]
    for i, (t, c) in enumerate(cons):
        k = "%s[%d]:%s" % (prefix, i, t)
        if t == "mandate.payment.amount_range":
            r = ("failed:currency_mismatch" if cur != c["currency"] else
                 "failed:amount_above_max" if "max" in c and amt > c["max"] else
                 "failed:amount_below_min" if "min" in c and amt < c["min"] else "verified")
        elif t == "mandate.payment.allowed_payees":
            seen = [m for m in c["allowed"] if not isinstance(m, Undisclosed)]
            r = ("not_evaluated:no_payee_disclosed" if not seen else
                 "verified" if any(_match(m, payee) for m in seen) else "failed:payee_not_allowed")
        elif t == "mandate.payment.budget":
            if cur != c["currency"]:
                r = "failed:currency_mismatch"
            elif "min" in c and amt < c["min"]:
                r = "failed:amount_below_budget_min"
            elif spend is None:
                r = "not_evaluated:budget_needs_spend_state"
            else:
                r = "failed:budget_exceeded" if spend["cumulative_spent"] + amt > c["max"] else "verified"
        elif t == "mandate.payment.agent_recurrence":
            today = (datetime.date(1970, 1, 1) + datetime.timedelta(days=at // 86400)).isoformat() \
                if at <= 253402300799 else "9999-12-31"
            if "mandate.payment.amount_range" not in types or "mandate.payment.budget" not in types:
                r = "failed:agent_recurrence_without_amount_range_and_budget"
            elif not (c["start_date"] <= today <= c["end_date"]):
                r = "failed:agent_recurrence_outside_its_period"
            elif "max_occurrences" in c:
                r = ("not_evaluated:recurrence_needs_spend_state" if spend is None else
                     "failed:max_occurrences_reached" if spend["occurrence_count"] >= c["max_occurrences"]
                     else "verified")
            else:
                r = "verified"
        elif t == "mandate.payment.recurrence":
            r = "not_evaluated:merchant_recurrence_metadata_not_defined"
        else:
            r = "verified"                          # mandate.payment.reference: bound in V2 (32.51 (5))
        out[k] = r


def _checkout_merchant(jwt):
    segs = jwt.split(".")
    try:
        if len(segs) != 3:
            raise Refusal("not three segments")
        p = _json_bytes(_b64(segs[1], "checkout_jwt.payload"), "checkout_jwt.payload")
    except Refusal:
        return None
    m = p.get("merchant") if isinstance(p, dict) else None
    if isinstance(m, dict) and isinstance(m.get("id"), str) and m["id"]:
        return m
    return None


def eval_checkout(cons, fm, out, prefix, conf):
    merchant = _checkout_merchant(fm["checkout_jwt"])
    for i, (t, c) in enumerate(cons):
        k = "%s[%d]:%s" % (prefix, i, t)
        if t == "mandate.checkout.allowed_merchants":
            seen = [m for m in c["allowed"] if not isinstance(m, Undisclosed)]
            if not seen:
                r = "not_evaluated:no_merchant_disclosed"
            elif merchant is None:
                r = "not_evaluated:checkout_jwt_names_no_merchant"
                conf.append("checkout_jwt without a merchant id while allowed_merchants is present (VI 6.3 MUST)")
            else:
                r = "verified" if any(_match(m, merchant) for m in seen) else "failed:merchant_not_allowed"
        else:
            r = eval_line_items(c, fm.get("line_items"))
        out[k] = r


def _product(li):
    """The product of an L3b line: `item.id` (VI constraints 4.2 step 5a), whose `id` beside it is the line's; without `item`, `id`, else `sku`."""
    if "item" in li:
        return li["item"].get("id") if isinstance(li["item"], dict) else None
    return li.get("id", li.get("sku"))


def eval_line_items(c, items):
    if not items:
        return "failed:empty_cart"
    entries = []
    hidden = False
    for e in c["items"]:
        ids = {a["id"] for a in e["acceptable_items"] if not isinstance(a, Undisclosed)}
        hidden |= any(isinstance(a, Undisclosed) for a in e["acceptable_items"])
        entries.append((ids, not e["acceptable_items"], e["quantity"]))
    total, per = 0, {}
    for li in items:
        pid = _product(li)
        total += li["quantity"]
        per[pid] = per.get(pid, 0) + li["quantity"]
    for pid, q in per.items():
        admit = [e for e in entries if e[1] or pid in e[0]]
        if not admit:
            return "not_evaluated:acceptable_item_not_disclosed" if hidden else "failed:item_not_acceptable"
        if q > sum(e[2] for e in admit):
            return "failed:item_quantity_above_limit"
    if total > sum(e[2] for e in entries):
        return "failed:total_quantity_above_limit"
    if c.get("match_mode") == "exact":
        for ids, wild, _ in entries:
            if not wild and not any(per.get(x, 0) > 0 for x in ids):
                return "failed:exact_entry_not_fulfilled"
    return "verified"


# ------------------------------------------------------------------ V5
def eval_x402(x, fm, out):
    _obj(x, "x402", ("network", "asset", "amount"))
    _s(x["network"], "x402.network")
    _s(x["asset"], "x402.asset")
    value = int(_s(x["amount"], "x402.amount", DEC))
    ai = apc_assets.ASSETS.get((x["network"], x["asset"].lower()))
    cur = TOKEN_CURRENCY.get(ai[0]) if ai else None
    pa = fm["payment_amount"]
    if cur is None or ai[1] < ISO4217_EXPONENT[cur]:
        out["V5.amount"] = "not_evaluated:asset_currency_unknown"
    elif pa["currency"] != cur:
        out["V5.amount"] = "failed:currency_not_the_token_currency"
    else:
        out["V5.amount"] = "verified" if value == pa["amount"] * 10 ** (ai[1] - ISO4217_EXPONENT[cur]) \
            else "failed:value_not_the_mandate_amount"
    out["V5.payee"] = "not_evaluated:vi_payee_names_no_address"


# ------------------------------------------------------------------ the case
def _expected(ck, exp, prefix, claims):
    for k in ("aud", "nonce"):
        name = "%s_%s" % (prefix.lower(), k)
        if name in exp:
            ck["%s.%s" % (prefix, k)] = "verified" if claims[k] == exp[name] else "failed:%s_mismatch" % k
        else:
            ck["%s.%s" % (prefix, k)] = "not_evaluated:no_expected_" + k


def verify(case, issuer_key=None):
    ignored, conf, ck = [], [], {}
    mode = None
    try:
        _obj(case, "case", ("case_version", "at", "issuer_jwk", "l1", "l2"),
             ("l3a", "l3b", "expected", "l1_vct", "spend", "x402"))
        if case["case_version"] != CASE_VERSION:
            raise Unsupported("case_version %r (%s only)" % (case["case_version"], CASE_VERSION))
        at = _int(case["at"], "case.at")
        ikey = parse_jwk(case["issuer_jwk"], "issuer_jwk")
        known = None if issuer_key is None else parse_jwk(issuer_key, "--issuer-key")
        exp = _obj(case.get("expected", {}), "expected", (),
                   ("l2_aud", "l2_nonce", "l3a_aud", "l3a_nonce", "l3b_aud", "l3b_nonce"))
        for k, v in exp.items():
            _s(v, "expected." + k)
        if "l1_vct" in case:
            _s(case["l1_vct"], "l1_vct", URI)
        spend = None
        if "spend" in case:
            spend = _obj(case["spend"], "spend", ("cumulative_spent", "occurrence_count"))
            for k in spend:
                _int(spend[k], "spend." + k)
        try:
            if known is None:
                ck["issuer_key"] = "not_evaluated:the_key_is_only_in_the_case"
            elif known != ikey:
                _fail("issuer_key", "not_the_key_in_the_case")
            l1tok, l1claims, ukey = verify_l1(case, ignored, conf, at, ikey)
            ck["V1"] = "verified"
            l1 = dict(l1tok, ukey=ukey)
            l2 = verify_l2(case["l2"], "l2", l1, ukey, ignored, conf, at, "V2")
            mode = l2["mode"]
            ck["V2"] = "verified"
            _expected(ck, exp, "L2", l2["claims"])
            l3 = {}
            for side in ("l3a", "l3b"):
                if side in case:
                    l3[side] = verify_l3(side, case, l1, l2, ignored, conf, at, ck)
                    _expected(ck, exp, side.upper(), l3[side]["claims"])
            if "l3a" in l3 and "l3b" in l3:
                pa, co = l3["l3a"]["l2_mandate"], l3["l3b"]["l2_mandate"]
                cid = [c for t, c in pa["cons"] if t == "mandate.payment.reference"][0]["conditional_transaction_id"]
                if cid != co["digest"]:
                    _fail("V3", "l3a_and_l3b_of_different_pairs")
                ck["V3"] = ("verified" if l3["l3a"]["mandate"]["transaction_id"] == l3["l3b"]["mandate"]["checkout_hash"]
                            else "failed:transaction_id_not_the_checkout_hash")
            if mode == "autonomous":
                for co, pa in l2["pairs"]:
                    for x, side in ((pa, "l3a"), (co, "l3b")):
                        if x is None:
                            continue
                        prefix = "V4.%s.%s" % ("payment" if side == "l3a" else "checkout", x["digest"][:8])
                        if side in l3 and l3[side]["l2_mandate"]["digest"] == x["digest"]:
                            cons = l3[side]["l2_mandate"]["cons"]      # the view's resolution: what it disclosed
                            if side == "l3a":
                                eval_payment(cons, l3[side]["mandate"], spend, at, ck, prefix)
                            else:
                                eval_checkout(cons, l3[side]["mandate"], ck, prefix, conf)
                        else:
                            for i, (t, _) in enumerate(x["cons"]):
                                if t != "mandate.payment.reference":
                                    ck["%s[%d]:%s" % (prefix, i, t)] = "not_evaluated:no_l3_for_this_mandate"
            if "x402" in case:
                if mode == "autonomous":
                    if "l3a" not in l3:
                        _obj(case["x402"], "x402", ("network", "asset", "amount"))
                        ck["V5.amount"] = "not_evaluated:no_l3a"
                    else:
                        eval_x402(case["x402"], l3["l3a"]["mandate"], ck)
                elif len(l2["pairs"]) != 1:
                    _obj(case["x402"], "x402", ("network", "asset", "amount"))
                    ck["V5.amount"] = "not_evaluated:more_than_one_mandate_pair"
                else:
                    eval_x402(case["x402"], l2["pairs"][0][1]["m"], ck)
        except VFail as e:
            ck[e.args[0]] = "failed:" + e.args[1]
    except Unsupported as e:
        return {"verifier": VERSION, "verdict": "unsupported", "reason": str(e), "checks": {}}
    except Refusal as e:
        return {"verifier": VERSION, "verdict": "refused", "reason": str(e), "checks": ck}
    vals = list(ck.values())
    verdict = ("failed" if any(v.startswith("failed") for v in vals) else
               "incomplete" if any(v.startswith("not_evaluated") for v in vals) else "verified")
    return {"verifier": VERSION, "verdict": verdict, "checks": ck, "mode": mode, "at": case["at"],
            "ignored": list(dict.fromkeys(ignored)), "conformance": sorted(set(conf)),
            "charge": "not_established",       # SPEC 32.51 (10): no layer is signed by an issuer, a network or a processor for a charge made
            "notes": ["whose key the Issuer key is, is the caller's to know (JWKS resolution is outside this program); nonce replay, the "
                      "checkout_jwt signature and multi-transaction pairs are not evaluated (SPEC 32.51 (9))"]}


def _scrubbed(v):
    """A name written by others can hold a card or an account number: no run of 8 digits or more, spaced or not, is printed (SPEC 32.51 (10))."""
    if isinstance(v, str):
        return re.sub(r"[A-Za-z]{0,4}(?:[0-9][ -]?){8,}[A-Za-z0-9]*", "[number]", v)
    if isinstance(v, dict):
        return {_scrubbed(k): _scrubbed(x) for k, x in v.items()}
    return [_scrubbed(x) for x in v] if isinstance(v, list) else v


EXIT = {"verified": 0, "failed": 1, "incomplete": 2, "refused": 3, "unsupported": 3}


def main(argv):
    if apc_arguments.refused("apc_vi", argv):
        return 64
    if len(argv) not in (1, 3) or argv[1:2] not in ([], ["--issuer-key"]):
        sys.stderr.write("usage: apc_vi.py CASE.json [--issuer-key JWK.json]\n")
        return 64
    try:
        case, key = (av.strict_json(av.read_bundle_bytes(p).decode("utf-8")) for p in (argv[0], argv[-1]))
        if len(argv) == 3 and key is None:      # `null` in the file is a key that was given, not the absence of one
            raise Refusal("--issuer-key: not an object")
    except UnicodeDecodeError as e:
        rep = {"verifier": VERSION, "verdict": "refused", "reason": "not UTF-8: %s" % e, "checks": {}}
    except Refusal as e:
        rep = {"verifier": VERSION, "verdict": "refused", "reason": str(e), "checks": {}}
    except OSError as e:
        sys.stderr.write("apc_vi: nothing decided: the file cannot be read (%s)\n" % type(e).__name__)
        return 64
    else:
        try:
            rep = verify(case, key if len(argv) == 3 else None)
        except Exception as e:      # Python's own exit for a traceback is 1, which here reads `failed`; the text of an error can hold a number
            sys.stderr.write("apc_vi: nothing decided, an error of this program: %s\n" % type(e).__name__)
            return 70
    sys.stdout.write(json.dumps(_scrubbed(rep), sort_keys=True) + "\n")
    return EXIT[rep["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
