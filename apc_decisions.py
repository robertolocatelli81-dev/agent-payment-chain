"""apc_decisions.py: the signed decisions of apc_guard.py --sign, read by someone who was not there (SPEC 32.31). Offline.

  python3 apc_decisions.py PUBLIC_KEY RECORDS.jsonl

PUBLIC_KEY: the guard's Ed25519 key, 64 hex digits. RECORDS: one record per line, as printed. Each line of the answer is one record:
`allowed`, `refused`, or `unresolved` with its reason when the record itself does not support its "pay". Exit 0: every record holds and
none between the first and the last is missing. Exit 1: one does not. Exit 64: usage or a file outside the grammar.
A record is the guard's word, fixed when it was made: it does not prove that the check was run well, nor that later
records exist. The status token is named by its hash: whoever holds the bundle can check it again with apc_guard.py."""
import hashlib
import json
import sys

import apc_guard
import apc_report
import apc_verify

FACTS = {"format", "n", "previous_sha256", "decision", "bundle_sha256", "evaluated_at", "mandate_sha256", "status", "status_max_age"}
MORE = {"pay": {"amount", "currency", "executable_until"}, "stop": {"reason"}}
HOP = {"artifact", "status_as_of", "status_snapshot_sha256"}


def _whole(v):
    return type(v) is int


def _hash(v):
    return isinstance(v, str) and apc_report.HEX32.match(v)


def read(r):
    """The record, closed at every level, or ValueError."""
    d = r.get("decision") if isinstance(r, dict) else None
    if d not in ("pay", "stop") or set(r) != FACTS | MORE[d] or r["format"] != apc_guard.RECORD \
            or not all(_whole(r[k]) for k in ("n", "evaluated_at", "status_max_age")) or r["n"] < 1 or r["status_max_age"] < 0 \
            or not _hash(r["bundle_sha256"]) or not all(r[k] is None or _hash(r[k]) for k in ("previous_sha256", "mandate_sha256")) \
            or (r["n"] == 1) != (r["previous_sha256"] is None) or not isinstance(r["status"], list) \
            or (d == "stop" and (not isinstance(r["reason"], str) or not r["reason"])) \
            or (d == "pay" and (not all(_whole(r[k]) for k in ("amount",)) or not isinstance(r["currency"], str)
                                or r["mandate_sha256"] is None or not (r["executable_until"] is None or _whole(r["executable_until"])))):
        raise ValueError("not %s" % apc_guard.RECORD)
    for h in r["status"]:
        if not isinstance(h, dict) or set(h) != HOP or not isinstance(h["artifact"], str) or not (h["status_as_of"] is None or _whole(h["status_as_of"])) \
                or not (h["status_snapshot_sha256"] is None or _hash(h["status_snapshot_sha256"])):
            raise ValueError("not %s: status" % apc_guard.RECORD)
    return r


def judge(r):
    """The age is computed again from the record: a "pay" on a status that is stale, or that cannot be dated or named, is not relied on."""
    if r["decision"] == "stop":
        return "refused", r["reason"]
    for h in r["status"]:
        if h["status_snapshot_sha256"] is None:
            return "unresolved", "status_snapshot_missing"
        if h["status_as_of"] is None:
            return "unresolved", "status_time_missing"
        age = r["evaluated_at"] - h["status_as_of"]
        if not 0 <= age <= r["status_max_age"]:
            return "unresolved", "status_later_than_the_decision" if age < 0 else "status_too_old"
    return "allowed", None


def check(lines, key):
    """(answers, every record holds and follows the one before)."""
    out, good, last = [], True, None
    for line in lines:
        signed = apc_verify.strict_json(line)
        held = apc_report.verify(signed, key)
        r = read(signed["report"])
        verdict, why = judge(r) if held == "verified" else ("not_the_guard_s", held)
        if last is not None and (r["n"], r["previous_sha256"]) != last and held == "verified":
            verdict, why = "a_record_is_missing_or_changed_before_this_one", None
        last = (r["n"] + 1, hashlib.sha256(apc_report.canonical(signed)).hexdigest())
        good = good and verdict in ("allowed", "refused")
        out.append({"n": r["n"], "verdict": verdict, "reason": why, "bundle_sha256": r["bundle_sha256"], "status_named": bool(r["status"])})
    return out, good


def main(argv):
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        if len(argv) != 3 or not apc_report.HEX32.match(argv[1]):
            raise ValueError("usage: apc_decisions.py PUBLIC_KEY RECORDS.jsonl")
        lines = apc_verify.read_bundle_bytes(argv[2]).decode("utf-8").splitlines()
        if not lines:
            raise ValueError("no record")
        out, good = check(lines, argv[1])
    except (OSError, ValueError, apc_verify.Refusal, apc_report.Bad) as e:
        print("apc_decisions: nothing decided: %s" % e, file=sys.stderr)
        return 64
    for x in out:
        print(json.dumps(x, sort_keys=True))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
