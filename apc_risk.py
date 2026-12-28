"""apc_risk.py: who accepted a risk that a guard's decision left, in a record apart from the decision (SPEC 32.38). Offline.

  python3 apc_risk.py SEED_FILE FIELDS.json [--ml-dsa SEED_FILE] >> RISKS.jsonl

It prints the fields as one record signed by the Ed25519 seed of who accepts. FIELDS.json, closed at every level:

  {"bearer":    {"organisation": "...", "role": "..."},
   "authority": {"act": "the act that lets that role accept it", "act_sha256": null or 64 hex digits},
   "decision":  {"risk": "...", "payments": ["record_sha256 of the guard's record, as apc_decisions.py prints it"],
                 "accepted_at": UNIX_TIME, "conditions": ["..."]},
   "limits":    {"suspend": WHO, "restrict": WHO, "approve_beyond": WHO},        WHO as `bearer`
   "review":    {"review": WHO, "disputes": WHO, "close": WHO},
   "loss":      "rule:NAME", "contract:NAME" or "not_established"}

Organisations and roles, never the name of a person. `apc_decisions.py --risk RISKS.jsonl --risk-key PUBLIC_KEY` prints it beside the decision it
names, and never changes what it says of the decision: a risk accepted makes no payment `allowed`, and `allowed` does not say that a risk was
accepted. The record is the word of who signs it: nothing here checks the act, the conditions, the rule or the contract.
--ml-dsa: a second signature, ML-DSA-65, beside the first (SPEC 32.39).
Exit 0: signed. Exit 64: usage, or a file outside the grammar; nothing printed."""
import hashlib
import json
import sys

import apc_siglib
apc_siglib.guard("apc_risk", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_report  # noqa: E402
import apc_verify  # noqa: E402

FORMAT = "apc-risk-acceptance/1"
WHO = {"organisation", "role"}
SHAPE = {"format": None, "bearer": WHO, "authority": {"act", "act_sha256"}, "decision": {"risk", "payments", "accepted_at", "conditions"},
         "limits": {"suspend", "restrict", "approve_beyond"}, "review": {"review", "disputes", "close"}, "loss": None}


def _text(v, start=0):
    return isinstance(v, str) and start < len(v) <= 300 and v.isprintable() and v[start:] == v[start:].strip()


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
            or len(set(d["payments"])) != len(d["payments"]) or type(d["accepted_at"]) is not int or d["accepted_at"] < 0 \
            or not isinstance(d["conditions"], list) or not all(_text(x) for x in d["conditions"]) \
            or not (loss == "not_established" or any(isinstance(loss, str) and loss.startswith(k) and _text(loss, len(k)) for k in ("rule:", "contract:"))):
        raise ValueError("not %s" % FORMAT)
    return r


def records(path, key, ml_key=None):
    """[(the record's payments, signed by `key`, the record, its SHA-256)], and the lines that could not be read. It never raises for what the file holds."""
    good, bad = [], []
    try:
        lines = apc_verify.read_bundle_bytes(path).decode("utf-8").replace("\r\n", "\n").removesuffix("\n").split("\n")
    except (OSError, ValueError, apc_verify.Refusal) as e:
        return good, ["the file: %s" % e]
    for n, line in enumerate(lines, 1):
        try:
            signed = apc_verify.strict_json(line)
            held, ml = apc_report.verify_two(signed, key, ml_key)
            good.append((read(signed["report"]), held == "verified" and (ml_key is None or ml == "verified"), hashlib.sha256(apc_report.canonical(signed)).hexdigest()))
        except (ValueError, apc_verify.Refusal, apc_report.Bad) as e:
            bad.append("line %d: %s" % (n, e))
    return good, bad


def beside(record_sha256, evaluated_at, guard_s, given):
    """The two members apc_decisions.py prints beside a decision (SPEC 32.38 (b)). given: what `records` returned, or None."""
    def no(why):
        return {"risk_acceptance": {"state": "not_established", "reason": why}, "loss_allocation": "not_established"}
    if given is None:
        return no("no_risk_record_given")
    if not guard_s:
        return no("the_decision_is_not_the_guard_s")
    here = [x for x in given[0] if record_sha256 in x[0]["decision"]["payments"]]
    mine = [x for x in here if x[1]]
    if len(mine) > 1:
        return no("more_than_one_risk_record")
    if mine:
        r = mine[0][0]
        if r["decision"]["accepted_at"] < evaluated_at:
            return no("accepted_before_the_decision")
        return {"risk_acceptance": {"state": "accepted", "risk_record_sha256": mine[0][2], **{k: r[k] for k in SHAPE if k not in ("format", "loss")}}, "loss_allocation": r["loss"]}
    return no("not_signed_by_that_key" if here else "a_risk_record_cannot_be_read" if given[1] else "no_risk_record_names_this_decision")


def main(argv):
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        if len(argv) != 3 and not (len(argv) == 5 and argv[3] == "--ml-dsa"):
            raise ValueError("usage: apc_risk.py SEED_FILE FIELDS.json [--ml-dsa SEED_FILE]")
        fields = apc_verify.strict_json(apc_verify.read_bundle_bytes(argv[2]).decode("utf-8"))
        if not isinstance(fields, dict) or "format" in fields:
            raise ValueError("the fields are an object without `format`")
        text = apc_report.canonical(apc_report.sign_two(read(dict(fields, format=FORMAT)), apc_report.read_seed(argv[1]), apc_report.read_seed(argv[4]) if len(argv) == 5 else None))
    except (OSError, ValueError, apc_verify.Refusal, apc_report.Bad) as e:
        print("apc_risk: nothing signed: %s" % e, file=sys.stderr)
        return 64
    print(json.dumps(json.loads(text), separators=(",", ":")))       # in ASCII, as apc_guard.py prints its records
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
