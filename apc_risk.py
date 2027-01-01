"""apc_risk.py: who accepted a risk that a guard's decision left, in a record apart from the decision (SPEC 32.38). Offline.

  python3 apc_risk.py SEED_FILE FIELDS.json [--ml-dsa SEED_FILE] >> RISKS.jsonl

It prints the fields as one record signed by the Ed25519 seed of who accepts. FIELDS.json, closed at every level:

  {"bearer":    {"organisation": "...", "role": "..."},
   "authority": {"act": "the act that lets that role accept it", "act_sha256": null or 64 hex digits},
   "decision":  {"risk": "...", "payments": ["record_sha256 or bundle_sha256 of the guard's record, as apc_decisions.py prints them"],
                 "accepted_at": UNIX_TIME, or null when it is not known, "conditions": ["..."]},
   "limits":    {"suspend": WHO, "restrict": WHO, "approve_beyond": WHO},        WHO as `bearer`
   "review":    {"review": WHO, "disputes": WHO, "close": WHO},
   "loss":      "rule:NAME", "contract:NAME" or "not_established"}

Organisations and roles, never the name of a person. `apc_decisions.py --risk RISKS.jsonl --risk-key PUBLIC_KEY` prints it beside the decision it
names, and never changes what it says of the decision: a risk accepted makes no payment `allowed`, and `allowed` does not say that a risk was
accepted. Name the bundle to accept before the guard decides: its record does not exist yet. `timing` says apart whether it came before or after,
and what shows it. The record is the word of who signs it: nothing here checks the act, the conditions, the rule or the contract.
--ml-dsa: a second signature, ML-DSA-65, beside the first (SPEC 32.39).
The record's SHA-256 is said on standard error: a time-stamping authority that stamps it (RFC 3161) before the guard decides shows that the acceptance
was there before. `apc_decisions.py --risk-stamps FILE --tsa-ca CA.pem` reads those stamps, one TimeStampResp in base64 on a line.
Exit 0: signed. Exit 64: usage, or a file outside the grammar; nothing printed."""
import base64
import hashlib
import json
import sys

import apc_siglib
apc_siglib.guard("apc_risk", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_report  # noqa: E402
import apc_verify  # noqa: E402

FORMAT = "apc-risk-acceptance/1"
MAX_SAID = 100       # lines that cannot be read are said one by one up to here, then counted: 64 MiB of empty lines were 67 million reasons held in memory
WHO = {"organisation", "role"}
SHAPE = {"format": None, "bearer": WHO, "authority": {"act", "act_sha256"}, "decision": {"risk", "payments", "accepted_at", "conditions"},
         "limits": {"suspend", "restrict", "approve_beyond"}, "review": {"review", "disputes", "close"}, "loss": None}


def _text(v, start=0, most=300):
    return isinstance(v, str) and start < len(v) <= most and v.isprintable() and v[start:] == v[start:].strip()


def _hash(v):
    return isinstance(v, str) and bool(apc_report.HEX32.match(v))


def read(r):
    """The record, closed at every level, or ValueError."""
    def closed(v, members):
        if not isinstance(v, dict) or set(v) != set(members):
            raise ValueError("not %s" % FORMAT)
        return v
    closed(r, SHAPE)
    for k, members in SHAPE.items():
        if members:
            closed(r[k], members)
    who = [r["bearer"]] + [closed(r[k][x], WHO) for k in ("limits", "review") for x in sorted(SHAPE[k])]
    d, a, loss = r["decision"], r["authority"], r["loss"]
    if r["format"] != FORMAT or not all(_text(w[k]) for w in who for k in WHO) or not _text(a["act"]) or not (a["act_sha256"] is None or _hash(a["act_sha256"])) \
            or not _text(d["risk"]) or not isinstance(d["payments"], list) or not d["payments"] or not all(_hash(x) for x in d["payments"]) \
            or len(set(d["payments"])) != len(d["payments"]) or not (d["accepted_at"] is None or type(d["accepted_at"]) is int and d["accepted_at"] >= 0) \
            or not isinstance(d["conditions"], list) or not all(_text(x) for x in d["conditions"]) \
            or not (loss == "not_established" or any(isinstance(loss, str) and loss.startswith(k) and _text(loss, len(k)) for k in ("rule:", "contract:"))):
        raise ValueError("not %s" % FORMAT)
    return r


def _said(bad, n, e):
    """One reason more, or one line more in the count that closes the list."""
    if len(bad) < MAX_SAID:
        bad.append("line %d: %s" % (n, e))
    else:
        bad[MAX_SAID:] = ["%d more lines cannot be read" % (int(bad[MAX_SAID].split()[0]) + 1 if len(bad) > MAX_SAID else 1)]


def records(path, key, ml_key=None, reader=read):
    """[(the record, signed by `key`, its SHA-256)], and the lines that could not be read. It never raises for what the file holds."""
    good, bad = [], []
    try:
        lines = apc_verify.read_bundle_bytes(path).decode("utf-8").replace("\r\n", "\n").removesuffix("\n").split("\n")
    except (OSError, ValueError, apc_verify.Refusal) as e:
        return good, ["the file: %s" % e]
    for n, line in enumerate(lines, 1):
        try:
            if not line:
                raise ValueError("an empty line")
            signed = apc_verify.strict_json(line)
            held, ml = apc_report.verify_two(signed, key, ml_key)
            good.append((reader(signed["report"]), held == "verified" and (ml_key is None or ml == "verified"), hashlib.sha256(apc_report.canonical(signed)).hexdigest()))
        except (ValueError, apc_verify.Refusal, apc_report.Bad) as e:
            _said(bad, n, e)
    return good, bad


def stamps(path, ca):
    """({SHA-256 of a record: the earliest time, in microseconds, by which a stamp shows that it existed}, what could not be used). Openssl verifies each one
    against the certificates in `ca`. A stamp that states no accuracy bounds nothing: absent is not zero (RFC 3161 2.4.2)."""
    import apc_registry
    by, bad = {}, []
    try:
        lines = apc_verify.read_bundle_bytes(path).decode("ascii").replace("\r\n", "\n").removesuffix("\n").split("\n")
    except (OSError, ValueError, apc_verify.Refusal) as e:
        return by, ["the file: %s" % e]
    for n, line in enumerate(lines, 1):
        try:
            if not line:
                raise ValueError("an empty line")
            der = base64.b64decode(line, validate=True)
            if base64.b64encode(der).decode("ascii") != line:       # Python 3.9 and 3.10 read through a padding too many, 3.11 does not: one form, on all of them
                raise ValueError("not base64 in its one form")
            if len(der) > apc_registry.MAX_TOKEN:
                raise ValueError("longer than %d bytes" % apc_registry.MAX_TOKEN)
            status, digest, gen = apc_registry.tsa_reply_fields(der)
            latest = apc_registry.nucleo_openssl.token_time(der).latest
            why = "not granted" if status not in (0, 1) else "it states no accuracy" if latest is None else apc_registry.openssl_verify(der, digest.hex(), ca, gen)
            if why is not None:
                raise ValueError(why)
            by[digest.hex()] = min(latest, by.get(digest.hex(), latest))
        except (OSError, ValueError, OverflowError, apc_registry.Bad) as e:
            _said(bad, n, e)
    return by, bad


def timing(by_record, accepted_at, evaluated_at, stamped=None):
    """When the acceptance came, against the decision (SPEC 32.38 (c)), and what shows it. A record that names the decision's own hash was made after it.
    stamped: the time by which a stamp shows that the risk record existed, or None. One that is not before the decision shows nothing: a record can be stamped late."""
    if stamped is not None and stamped < evaluated_at * 10 ** 6:
        if by_record or accepted_at is not None and accepted_at * 10 ** 6 > stamped:
            return {"finding": "not_established", "reason": "the_time_stamp_contradicts_the_record"}
        return {"finding": "before_the_decision", "shown_by": "a_time_stamp"}
    if by_record:
        return {"finding": "after_the_decision", "shown_by": "the_record_it_names"}
    if accepted_at is None or accepted_at == evaluated_at:
        return {"finding": "not_established", "reason": "no_time_given" if accepted_at is None else "the_same_second"}
    return {"finding": "before_the_decision" if accepted_at < evaluated_at else "after_the_decision", "shown_by": "accepted_at_only"}


def beside(record_sha256, bundle_sha256, evaluated_at, guard_s, given, stamped=None):
    """The two members apc_decisions.py prints beside a decision (SPEC 32.38 (b)). given: what `records` returned, or None; stamped: the first of what `stamps` returned."""
    def no(why):
        return {"risk_acceptance": {"state": "not_established", "reason": why}, "loss_allocation": "not_established"}
    if given is None:
        return no("no_risk_record_given")
    if not guard_s:
        return no("the_decision_is_not_the_guard_s")
    here = [x for x in given[0] if {record_sha256, bundle_sha256} & set(x[0]["decision"]["payments"])]
    mine = [x for x in here if x[1]]
    if len(mine) > 1:
        return no("more_than_one_risk_record")
    if mine:
        r = mine[0][0]
        at, by_record = r["decision"]["accepted_at"], record_sha256 in r["decision"]["payments"]
        if by_record and at is not None and at < evaluated_at:
            return no("accepted_before_the_record_it_names")
        return {"risk_acceptance": {"state": "accepted", "risk_record_sha256": mine[0][2], "timing": timing(by_record, at, evaluated_at, (stamped or {}).get(mine[0][2])), **{k: r[k] for k in SHAPE if k not in ("format", "loss")}}, "loss_allocation": r["loss"]}
    return no("not_signed_by_that_key" if here else "a_risk_record_cannot_be_read" if given[1] else "no_risk_record_names_this_decision")


def sign_fields(prog, command, form, reader, args):
    """SEED_FILE FIELDS.json [--ml-dsa SEED_FILE]: the fields as one signed record of the format `form`, printed; the exit code."""
    try:
        if len(args) != 2 and not (len(args) == 4 and args[2] == "--ml-dsa"):
            raise ValueError("usage: %s SEED_FILE FIELDS.json [--ml-dsa SEED_FILE]" % command)
        fields = apc_verify.strict_json(apc_verify.read_bundle_bytes(args[1]).decode("utf-8"))
        if not isinstance(fields, dict) or "format" in fields:
            raise ValueError("the fields are an object without `format`")
        text = apc_report.canonical(apc_report.sign_two(reader(dict(fields, format=form)), apc_report.read_seed(args[0]), apc_report.read_seed(args[3]) if len(args) == 4 else None))
    except (OSError, ValueError, apc_verify.Refusal, apc_report.Bad) as e:
        print("%s: nothing signed: %s" % (prog, e), file=sys.stderr)
        return 64
    print("%s: sha256 %s" % (prog, hashlib.sha256(text).hexdigest()), file=sys.stderr)
    print(json.dumps(json.loads(text), separators=(",", ":")))       # in ASCII, as apc_guard.py prints its records
    return 0


def main(argv):
    if apc_arguments.refused("apc_risk", argv[1:]):
        return 64
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    return sign_fields("apc_risk", "apc_risk.py", FORMAT, read, argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
