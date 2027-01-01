"""agent-payment-chain report tools (SPEC 0.6, section 8), offline, standard library only:

  python3 apc_report.py sign SEED_FILE REPORT.json [--signed-at YYYY-MM-DDTHH:MM:SSZ]
                                                          -> a signed report (Ed25519 over the canonical report;
                                                             with --signed-at, version 2 signing the time too)
  python3 apc_report.py verify SIGNED.json [PUBLIC_KEY] [--keys KEYS.json]
                                                          -> exit 0 when the signature holds (and is by that key,
                                                             valid at signed_at in KEYS, SPEC 0.14)
  python3 apc_report.py ml-dsa-key SEED_FILE              -> the ML-DSA-65 public key of a seed, one line of hex, for
                                                             the readers of records with two signatures (SPEC 32.39)
  python3 apc_report.py sarif BUNDLE.json [...]           -> a SARIF 2.1.0 log of the failed and not evaluated checks
  python3 apc_report.py policy POLICY.json BUNDLE.json [--payment-required FILE]
                                                          -> the report with the policy checks P1-P5 (and the
                                                             reader's own PaymentRequired, SPEC 32.24 (b), 32.26 (e))
  python3 apc_report.py merkle REPORT.json [...]          -> the RFC 6962 Merkle root over the canonical reports

SEED_FILE holds one line, the 32-byte Ed25519 seed in hex; it is read and never printed. A report is apc_verify's JSON
output. Exit 0 done, 1 a signature that does not hold or a policy failure, 3 an input outside the grammar, 64 usage (or
the signature library absent: one line on standard error, no report, SPEC 32.12 (f)).
"""
import hashlib
import json
import os
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apc_siglib  # noqa: E402
apc_siglib.guard("apc_report", __name__ == "__main__")  # SPEC 32.11 (c), 32.12 (f): without the library one line, exit 64, no partial report
import apc_arguments  # noqa: E402
import apc_solana as sol  # noqa: E402

DOMAIN = b"apc-report-v1\n"          # domain separation: a report signature is not a signature of anything else
HEX32 = re.compile(r"[0-9a-f]{64}\Z")


class Bad(Exception):
    pass


def canonical(v):
    """RFC 8785 (JCS) for the values a report holds: objects with ASCII member names, strings, integers, booleans and
    null. A float or a non-ASCII member name is refused rather than serialised by another rule."""
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            for k in x:
                if not isinstance(k, str) or not k.isascii():
                    raise Bad("a member name that is not ASCII")
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
        elif x is not None and not isinstance(x, (str, int, bool)):
            raise Bad("a value outside strings, integers, booleans and null")
        elif isinstance(x, int) and not isinstance(x, bool) and abs(x) >= 2 ** 53:
            raise Bad("an integer beyond 2^53 (RFC 8785 writes numbers as IEEE 754 doubles)")
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def read_seed(path):
    """SPEC 32.17: read in bytes up to a bound, and no message repeats a byte of it (a decoding error named one)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))      # a FIFO would block (apc_guard.py --sign reads it before it decides)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Bad("the seed file is not a regular file")
    with os.fdopen(fd, "rb") as fh:
        raw = apc_siglib.read_bounded(fh, 256)
    try:
        line = raw.decode("ascii").strip().lower() if len(raw) <= 256 else ""       # what lies beyond the bound was never read
    except UnicodeDecodeError:
        line = ""
    if not HEX32.match(line):
        raise Bad("the seed file is not one 32-byte hex line")
    return bytes.fromhex(line)


DOMAIN2 = b"apc-report-v2\n"         # SPEC 0.14: the signed object is {report, signed_at}
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _utc(v, what):
    import datetime
    if not isinstance(v, str) or not UTC.match(v):
        raise Bad("%s: not YYYY-MM-DDTHH:MM:SSZ" % what)
    try:
        datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise Bad("%s: not a calendar time" % what)
    return v


def sign(report, seed, signed_at=None):
    """Version 1 without signed_at; version 2 (SPEC 0.14) signs {report, signed_at} so a key validity window can be
    checked against the signing time."""
    pub = sol.ed25519_public(seed)
    out = {"report": report, "public_key": pub.hex(), "key_id": hashlib.sha256(pub).hexdigest()[:16]}
    if signed_at is None:
        return dict(out, apc_signed_report=1, signature=sol.ed25519_sign(seed, DOMAIN + canonical(report)).hex())
    _utc(signed_at, "signed_at")
    msg = DOMAIN2 + canonical({"report": report, "signed_at": signed_at})
    return dict(out, apc_signed_report=2, signed_at=signed_at, signature=sol.ed25519_sign(seed, msg).hex())


def parse_keys(doc):
    """SPEC 0.14 report keyset: {"apc_report_keys": 1, "keys": [{"public_key", "valid_from", "valid_to": UTC or null}]},
    closed; one entry per key."""
    if not isinstance(doc, dict) or set(doc) != {"apc_report_keys", "keys"} or type(doc["apc_report_keys"]) is not int \
            or doc["apc_report_keys"] != 1 or not isinstance(doc["keys"], list) or not doc["keys"]:
        raise Bad("report keys: {apc_report_keys: 1, keys: [1.. entries]}")
    out = {}
    for i, k in enumerate(doc["keys"]):
        if not isinstance(k, dict) or set(k) != {"public_key", "valid_from", "valid_to"}:
            raise Bad("keys[%d]: exactly public_key, valid_from, valid_to" % i)
        if not isinstance(k["public_key"], str) or not HEX32.match(k["public_key"]) or k["public_key"] in out:
            raise Bad("keys[%d].public_key: not 32 bytes lowercase hex, or listed twice" % i)
        vf = _utc(k["valid_from"], "keys[%d].valid_from" % i)
        vt = None if k["valid_to"] is None else _utc(k["valid_to"], "keys[%d].valid_to" % i)
        if vt is not None and vt < vf:
            raise Bad("keys[%d]: valid_to before valid_from" % i)
        out[k["public_key"]] = (vf, vt)
    return out


def verify(signed, want_key=None, keys=None):
    """-> 'verified' or 'failed:<reason>' (or 'not_evaluated:<reason>'); Bad for a document outside the grammar.
    keys: parse_keys() output, the reader's keys with their validity windows (SPEC 0.14)."""
    v = signed.get("apc_signed_report") if isinstance(signed, dict) else None
    members = {"apc_signed_report", "report", "public_key", "key_id", "signature"} | ({"signed_at"} if v == 2 else set())
    if not isinstance(signed, dict) or set(signed) != members:
        raise Bad("not a signed report (closed members)")
    if type(v) is not int or v not in (1, 2):
        raise Bad("apc_signed_report: not 1 or 2")
    if not isinstance(signed["public_key"], str) or not HEX32.match(signed["public_key"]):
        raise Bad("public_key: not 32 bytes lowercase hex")
    if not isinstance(signed["signature"], str) or not re.fullmatch(r"[0-9a-f]{128}", signed["signature"]):
        raise Bad("signature: not 64 bytes lowercase hex")
    if v == 2:
        _utc(signed["signed_at"], "signed_at")
    pub = bytes.fromhex(signed["public_key"])
    if signed["key_id"] != hashlib.sha256(pub).hexdigest()[:16]:
        return "failed:key_id_not_the_key"
    if want_key is not None and want_key.lower() != signed["public_key"]:
        return "failed:signed_by_another_key"
    msg = DOMAIN + canonical(signed["report"]) if v == 1 else \
        DOMAIN2 + canonical({"report": signed["report"], "signed_at": signed["signed_at"]})
    if not sol.ed25519_verify(pub, msg, bytes.fromhex(signed["signature"])):
        return "failed:signature_invalid"
    if keys is not None:
        if signed["public_key"] not in keys:
            return "failed:signed_by_another_key"
        if v == 1:
            return "not_evaluated:v1_has_no_signed_at"
        vf, vt = keys[signed["public_key"]]
        if signed["signed_at"] < vf:
            return "failed:key_not_valid_before_valid_from"
        if vt is not None and signed["signed_at"] > vt:
            return "failed:key_not_valid_after_valid_to"
    return "verified"


DOMAIN3 = b"apc-report-v3\n"         # SPEC 32.39: {public_key, ml_dsa_65_key_sha256, report}, signed twice
ML_HEX = re.compile(r"[0-9a-f]{3904}\Z")
THREE = {"apc_signed_report", "report", "public_key", "key_id", "signature", "ml_dsa_65_signature"} | {"ml_dsa_65_key_sha256"}


def _ml_dsa(seed):
    from nucleo.mldsa import mldsa_private_class
    cls = mldsa_private_class(65)
    if cls is None:
        raise Bad("ML-DSA-65 needs the package cryptography, built with it")
    return cls.from_seed_bytes(seed)


def ml_dsa_public(seed):
    return _ml_dsa(seed).public_key().public_bytes_raw()


def read_ml_dsa_key(path):
    """The reader's ML-DSA-65 key: a file of one line, 1952 bytes in hex."""
    import apc_verify as av
    try:
        line = av.read_bundle_bytes(path).decode("ascii").strip()
    except (UnicodeDecodeError, av.Refusal) as e:
        raise Bad("the ML-DSA-65 key: %s" % e)
    if not ML_HEX.match(line):
        raise Bad("the ML-DSA-65 key: not one line of 1952 bytes in lowercase hex")
    return bytes.fromhex(line)


def _both(signed):
    return DOMAIN3 + canonical({k: signed[k] for k in ("report", "public_key", "ml_dsa_65_key_sha256")})


def sign_two(report, seed, ml_seed):
    """Version 3: Ed25519 and ML-DSA-65 over the same bytes, which name both keys; version 1 without `ml_seed`."""
    if ml_seed is None:
        return sign(report, seed)
    if seed == ml_seed:
        raise Bad("one seed for both signatures")
    ml, pub = _ml_dsa(ml_seed), sol.ed25519_public(seed)
    out = {"apc_signed_report": 3, "report": report, "public_key": pub.hex(), "key_id": hashlib.sha256(pub).hexdigest()[:16],
           "ml_dsa_65_key_sha256": hashlib.sha256(ml.public_key().public_bytes_raw()).hexdigest()}
    msg = _both(out)
    return dict(out, signature=sol.ed25519_sign(seed, msg).hex(), ml_dsa_65_signature=ml.sign(msg).hex())


def verify_two(signed, key, ml_key=None):
    """(what `verify` says of the Ed25519 signature, what is known of the ML-DSA-65 one) of a report of version 1 or 3; Bad for anything else."""
    v = signed.get("apc_signed_report") if isinstance(signed, dict) else None
    if type(v) is not int or v not in (1, 3):
        raise Bad("not a signed report of version 1 or 3")
    if v == 1:
        return verify(signed, key), "absent"
    if set(signed) != THREE:
        raise Bad("not a signed report (closed members)")
    if not all(isinstance(signed[k], str) and re.fullmatch("[0-9a-f]{%d}" % n, signed[k])
               for k, n in (("public_key", 64), ("key_id", 16), ("signature", 128), ("ml_dsa_65_key_sha256", 64), ("ml_dsa_65_signature", 6618))):
        raise Bad("a key or a signature: not its bytes in lowercase hex")
    pub, msg = bytes.fromhex(signed["public_key"]), _both(signed)
    held = "failed:key_id_not_the_key" if signed["key_id"] != hashlib.sha256(pub).hexdigest()[:16] else "failed:signed_by_another_key" if key != signed["public_key"] else \
        "verified" if sol.ed25519_verify(pub, msg, bytes.fromhex(signed["signature"])) else "failed:signature_invalid"
    if ml_key is None:
        return held, "key_not_given"
    if hashlib.sha256(ml_key).hexdigest() != signed["ml_dsa_65_key_sha256"]:
        return held, "failed:signed_by_another_key"
    import apc_http
    try:
        good = apc_http._verify_sig("ml-dsa-65", ml_key, msg, bytes.fromhex(signed["ml_dsa_65_signature"]))
    except apc_http.NoLibrary:
        raise Bad("ML-DSA-65 needs the package cryptography, built with it")
    return held, "verified" if good else "failed:signature_invalid"


def sarif(items):
    """items: [(bundle path, report)] -> a SARIF 2.1.0 log (OASIS SARIF v2.1.0): one result per failed check (error)
    and per not evaluated check (warning); absent artifacts are not results."""
    rules, results = {}, []
    for path, rep in items:
        if rep.get("verdict") in ("refused", "unsupported"):
            rules.setdefault("bundle", {"id": "bundle", "shortDescription": {"text": "bundle grammar (SPEC 1)"}})
            results.append({"ruleId": "bundle", "level": "error", "message": {"text": rep.get("reason", rep["verdict"])},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}]})
            continue
        for k in rep["failed"] + rep["not_evaluated"]:
            rules.setdefault(k, {"id": k, "shortDescription": {"text": "SPEC check " + k}})
            results.append({"ruleId": k, "level": "error" if k in rep["failed"] else "warning",
                            "message": {"text": "%s: %s (verdict %s)" % (k, rep["checks"][k], rep["verdict"])},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}]})
        for n in rep.get("notes", []):   # SPEC 32.27: what a signature alone does not show, with no check to carry it
            if n.startswith("evidence_level signature: "):
                rules.setdefault("evidence_level", {"id": "evidence_level",
                                                    "shortDescription": {"text": "SPEC 30.1, 32.27 evidence level"}})
                results.append({"ruleId": "evidence_level", "level": "warning", "message": {"text": n},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "apc_verify", "informationUri": "SPEC.md",
                                          "rules": [rules[k] for k in sorted(rules)]}},
                      "results": results}]}


def merkle_root(leaves):
    """RFC 6962 2.1: MTH of the leaves (bytes): leaf hash SHA-256(0x00 || d), node SHA-256(0x01 || l || r), the split at
    the largest power of two below n."""
    if not leaves:
        return hashlib.sha256(b"").digest()

    def mth(xs):
        if len(xs) == 1:
            return hashlib.sha256(b"\0" + xs[0]).digest()
        k = 1 << (len(xs) - 1).bit_length() - 1
        return hashlib.sha256(b"\1" + mth(xs[:k]) + mth(xs[k:])).digest()
    return mth(leaves)


# ------------------------------------------------------------------ policy (G4): a closed grammar, offline
POLICY_MEMBERS = ("apc_policy", "networks", "assets", "pay_to", "max_amount", "hosts")


def parse_policy(p):
    if not isinstance(p, dict) or set(p) - set(POLICY_MEMBERS) or type(p.get("apc_policy")) is not int \
            or p["apc_policy"] != 1:
        raise Bad("policy: an object with apc_policy 1 and only %s" % ", ".join(POLICY_MEMBERS[1:]))
    for k in ("networks", "assets", "pay_to", "hosts"):
        if k in p and (not isinstance(p[k], list) or not p[k] or not all(isinstance(x, str) and x for x in p[k])
                       or len(set(p[k])) != len(p[k])):
            raise Bad("policy.%s: not a non-empty list of distinct strings" % k)
    if "hosts" in p:                                    # SPEC 0.11.4: each host must have one A-label form
        import apc_intl
        for h in p["hosts"]:
            try:
                apc_intl.host_ascii(h)
            except apc_intl.NotComparable as e:
                raise Bad("policy.hosts: %r is not a comparable host name (%s)" % (h, e))
    if "max_amount" in p:
        m = p["max_amount"]
        if not isinstance(m, dict) or not m or not all(isinstance(v, str) and re.fullmatch(r"(0|[1-9][0-9]{0,77})", v)
                                                       for v in m.values()):
            raise Bad("policy.max_amount: not an object of asset -> decimal string")
    return p


def _norm(network, a):
    return a.lower() if network.startswith("eip155:") else a       # EVM addresses: case ignored; base58: exact


def apply_policy(policy, doc, report):
    """P1 network, P2 asset, P3 amount at most max_amount[asset], P4 payTo, P5 resource host: 'verified',
    'failed:<reason>', or 'not_evaluated:absent:no_rule' when the policy has no such rule."""
    from urllib.parse import urlsplit
    import apc_v1
    doc = apc_v1.read(doc)              # x402 v1: the bundle it maps to (SPEC 21)
    acc, signed = doc["payment_payload"]["accepted"], doc["payment_payload"]["payload"]
    signed = signed.get("authorization") if isinstance(signed, dict) else None
    # SPEC 32.42 (d): what is paid, where it can be more than what is asked
    paid = report.get("transfer_amount") or (signed["value"] if doc["bundle_version"] in ("apc-0.1", "apc-0.2", "apc-0.3") else acc["amount"])
    net = acc["network"]
    out = {}

    def listed(rule, value, reason):
        if rule not in policy:
            return "not_evaluated:absent:no_rule"
        return "verified" if _norm(net, value) in {_norm(net, x) for x in policy[rule]} else "failed:" + reason
    out["P1"] = ("not_evaluated:absent:no_rule" if "networks" not in policy else
                 "verified" if net in policy["networks"] else "failed:network_not_allowed")
    out["P2"] = listed("assets", acc["asset"], "asset_not_allowed")
    if "max_amount" not in policy:
        out["P3"] = "not_evaluated:absent:no_rule"
    else:
        caps = {_norm(net, k): int(v) for k, v in policy["max_amount"].items()}
        cap = caps.get(_norm(net, acc["asset"]))
        out["P3"] = ("failed:asset_without_a_cap" if cap is None else
                     "verified" if int(paid) <= cap else "failed:amount_above_cap")
    out["P4"] = listed("pay_to", acc["payTo"], "recipient_not_allowed")
    url = (doc["payment_payload"].get("resource") or {}).get("url")
    if "hosts" not in policy:
        out["P5"] = "not_evaluated:absent:no_rule"
    elif url is None:
        out["P5"] = "failed:no_resource_url"
    else:
        import apc_intl                             # SPEC 0.11.4: hosts compared as IDNA A-labels
        try:
            host = (urlsplit(url).hostname or "")
        except ValueError:                              # e.g. "http://[bad": no host can be read
            host = None
        why = None
        if host:
            try:
                host = apc_intl.host_ascii(host)
            except apc_intl.NotComparable as e:
                why = str(e)
        allowed = {apc_intl.host_ascii(h) for h in policy["hosts"]}
        out["P5"] = ("failed:resource_url_not_parsable" if host is None else
                     "failed:resource_host_not_comparable(%s)" % why if why else
                     "verified" if host in allowed else "failed:host_not_allowed")
    rep = dict(report)
    rep["policy"] = out
    rep["policy_verdict"] = "policy_failed" if any(v.startswith("failed") for v in out.values()) else "policy_met"
    return rep


def _load(path):
    import apc_verify as av
    return av.strict_json(av.read_bundle_bytes(path).decode("utf-8"))


# SPEC 32.29 (b): command -> (its one option, the fewest and the most arguments)
COMMANDS = {"sign": ("--signed-at", 2, 2), "verify": ("--keys", 1, 2), "policy": ("--payment-required", 2, 2),
            "ml-dsa-key": (None, 1, 1), "sarif": (None, 1, None), "merkle": (None, 1, None)}


def _usage(argv):
    """argv -> (command, arguments, the option's value or None); None for anything else: an option of another command,
    unknown, given twice or without its value was dropped in silence, or read as a file, until 0.22.0."""
    if len(argv) < 2 or argv[1] not in COMMANDS:
        return None
    option, least, most = COMMANDS[argv[1]]
    args, value, rest = [], None, iter(argv[2:])
    for a in rest:
        if a.startswith("--"):
            if a != option or value is not None:
                return None
            value = a = next(rest, "")
        else:
            args.append(a)
        if not a or a.startswith("--"):
            return None
    if len(args) < least or most is not None and len(args) > most:
        return None
    return argv[1], args, value


def main(argv):
    if apc_arguments.refused("apc_report", argv[1:]):
        return 64
    import apc_verify as av
    given = _usage(argv)
    if given is None or given[0] == "verify" and len(given[1]) == 2 and not HEX32.match(given[1][1]):
        print(__doc__)
        return 64
    cmd, args, value = given
    try:
        if cmd == "sign":
            out = sign(_load(args[1]), read_seed(args[0]), value)
        elif cmd == "ml-dsa-key":
            print(ml_dsa_public(read_seed(args[0])).hex())
            return 0
        elif cmd == "verify":
            keys = None if value is None else parse_keys(_load(value))
            r = verify(_load(args[0]), args[1] if len(args) == 2 else None, keys)
            print(json.dumps({"signature": r}))
            return 0 if r == "verified" else 1
        elif cmd == "sarif":
            items = []
            for p in args:
                try:
                    items.append((p, av.verify_bundle(_load(p))))
                except av.Refusal as e:
                    items.append((p, {"verdict": "refused", "reason": str(e)}))
            out = sarif(items)
        elif cmd == "policy":
            doc, rq = _load(args[1]), None if value is None else _load(value)
            if value is not None and rq is None:   # as apc_verify: a JSON null is not "no option"
                raise Bad("--payment-required: not an object")
            out = apply_policy(parse_policy(_load(args[0])), doc, av.verify_bundle(doc, payment_required=rq))
            print(json.dumps(out, indent=1, sort_keys=True))
            return 1 if out["policy_verdict"] == "policy_failed" else 0
        else:
            leaves = [canonical(_load(p)) for p in args]
            out = {"leaves": [hashlib.sha256(b"\0" + x).hexdigest() for x in leaves],
                   "root": merkle_root(leaves).hex(), "rule": "RFC 6962 2.1 over the canonical (RFC 8785) reports"}
    except (Bad, av.Refusal, OSError, UnicodeDecodeError) as e:
        print(json.dumps({"error": str(e)}))
        return 3
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
