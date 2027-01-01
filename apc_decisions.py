"""apc_decisions.py: the signed decisions of apc_guard.py --sign, read by someone who was not there (SPEC 32.31). Offline.

  python3 apc_decisions.py PUBLIC_KEY RECORDS.jsonl [--head SHA256] [--ml-dsa-key FILE] [--risk FILE --risk-key KEY [--risk-ml-dsa-key FILE]
                           [--risk-stamps FILE --tsa-ca CA.pem]]
                           [--closure FILE --closure-key KEY [--closure-ml-dsa-key FILE] [--closure-stamps FILE --tsa-ca CA.pem]
                            [--closure-acts FILE --closure-acts-key KEY [--closure-acts-ml-dsa-key FILE]]]

PUBLIC_KEY: the guard's Ed25519 key, 64 hex digits. RECORDS: one record per line, as printed. Each line of the answer is one record:
`allowed`, `refused`, `stale` when the status behind a "pay" was older than the record's own bound, `unresolved` with its reason when the
record does not support its "pay" in another way (a time or a snapshot is missing); `not_the_guard_s` when the
signature is not that key's, `a_record_is_missing_or_changed_before_this_one` when it does not follow the line before. Exit 0: every
record holds and none between the first and the last is missing (`n` of the first line says where the file starts). Exit 1: one does
not. `record_sha256` names each record: one that you, or somebody the guard cannot rewrite, noted earlier is given back as --head, and must be
among the records shown (exit 1 and a line on standard error when it is not): a list cut before it, or signed again, is seen. Exit 64: usage or a file outside the grammar.
`status` gives, apart from the verdict, the age in seconds of each status the record names (null when the source gave no time) and
whether its snapshot is named: an age beside a snapshot that is not named is the age of nothing that can be looked up.
A record is the guard's word, fixed when it was made: it does not prove that the check was run well, nor that earlier or later
records exist. `gap_loss` is what the record states on who bears the loss of a revocation after the status shown, or that
it states nothing: it changes no verdict. `evidence`, beside it, is what the guard was told was available when it signed (SPEC 32.57). `pay_does_not_show`, beside a "pay": the guard counts only what it allowed itself, so its "pay" does
not show that the payment was within the mandate's total; apc_spend.py checks the total on the account. The bundle and the status token are named by their hashes: whoever holds them can compare; apc_guard.py run again
answers for the time of the new run, not for the time of the record.
`risk_acceptance` and `loss_allocation` are apart from all this: whether an organisation accepted, in a record of its own (apc_risk.py, --risk, one on a
line) signed by --risk-key, the risk this decision left, and who bears a loss. Without one, or with one that is not good, `not_established` and why.
`timing` in it: whether the acceptance came before or after the decision, and what shows it; late or undated, it stays an acceptance, and is never told as made in time.
--risk-stamps: RFC 3161 stamps over the SHA-256 of the risk records, one TimeStampResp in base64 on a line, verified by openssl against the certificates of --tsa-ca:
one from before the time the guard states for the decision shows that the acceptance was there before it; one from after shows nothing. It never changes a verdict nor the exit code either.
`evidence_gap`, `closure` and `closure_authority` are apart too (SPEC 32.63): what the guard's record leaves unresolved, which nothing below changes; how the investigation
was closed, in a record of apc_closure.py signed by --closure-key, `contradicted` when it changes or leaves out an unresolved entry; and whether an act, signed by
--closure-acts-key, let who closed accept it: `covered`; `excluded`, with the clause that excludes it; `conflicting`; or `not_established` and why. An act with an end needs --closure-stamps, stamps over the closure as above.
--ml-dsa-key: the guard's ML-DSA-65 key; each record must then be signed with it too. `ml_dsa_65` says what is known of that signature (SPEC 32.39).
The risk records and the closures never change a verdict nor the exit code: `allowed` does not say that a risk was accepted, and a risk accepted makes nothing `allowed`."""
import hashlib
import json
import sys

import apc_siglib
apc_siglib.guard("apc_decisions", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_closure  # noqa: E402
import apc_guard  # noqa: E402
import apc_report  # noqa: E402
import apc_risk  # noqa: E402
import apc_verify  # noqa: E402

FACTS = {"format", "n", "previous_sha256", "decision", "bundle_sha256", "evaluated_at", "mandate_sha256", "status", "status_max_age", "gap_loss", "budget_unit", "payment_sha256", "evidence"}
OLD = {"apc-guard-decision/1": {"gap_loss", "budget_unit", "payment_sha256", "evidence"}, "apc-guard-decision/2": {"budget_unit", "payment_sha256", "evidence"}}     # 0.24.0 and 0.25.0: what they do not have
EVIDENCE_DOES_NOT_SHOW = "that nothing else was available, that a record named is true, or that it was read at that time: it is what the signer of this record declared"
RISK = ["--risk", "--risk-key"]
CLOSURE = ["--closure", "--closure-key"]
ACTS = [*CLOSURE, "--closure-acts", "--closure-acts-key"]
OPTIONS = {"--head": [], "--ml-dsa-key": [], "--risk": RISK, "--risk-key": RISK, "--risk-ml-dsa-key": RISK, "--risk-stamps": [*RISK, "--tsa-ca"], "--closure": CLOSURE, "--closure-key": CLOSURE,
           "--closure-ml-dsa-key": CLOSURE, "--closure-stamps": [*CLOSURE, "--tsa-ca"], "--closure-acts": ACTS, "--closure-acts-key": ACTS,
           "--closure-acts-ml-dsa-key": ACTS, "--tsa-ca": []}         # each with the options it does not go without
KEYS = ("--head", "--risk-key", "--closure-key", "--closure-acts-key")
MORE = {"pay": {"amount", "currency", "executable_until"}, "stop": {"reason"}}
HOP = {"artifact", "status_as_of", "status_snapshot_sha256"}


def _whole(v):
    return type(v) is int


def _hash(v):
    return isinstance(v, str) and apc_report.HEX32.match(v)


def read(r):
    """The record, closed at every level, or ValueError."""
    d = r.get("decision") if isinstance(r, dict) else None
    if d not in ("pay", "stop") or r.get("format") not in (*OLD, apc_guard.RECORD) or set(r) != FACTS - OLD.get(r["format"], set()) | MORE[d] \
            or not all(_whole(r[k]) for k in ("n", "evaluated_at", "status_max_age")) or r["n"] < 1 or r["status_max_age"] < 0 or r["evaluated_at"] < 0 \
            or not _hash(r["bundle_sha256"]) or not all(r[k] is None or _hash(r[k]) for k in ("previous_sha256", "mandate_sha256")) \
            or (r["n"] == 1) != (r["previous_sha256"] is None) or not isinstance(r["status"], list) \
            or (d == "stop" and (not isinstance(r["reason"], str) or not r["reason"])) \
            or (d == "pay" and (not _whole(r["amount"]) or r["amount"] < 1 or not isinstance(r["currency"], str) or not r["currency"]
                                or r["mandate_sha256"] is None or not (r["executable_until"] is None or _whole(r["executable_until"])))):
        raise ValueError("not %s" % apc_guard.RECORD)
    if "gap_loss" in r:
        apc_guard.gap_loss(r["gap_loss"])
    if "evidence" in r:
        had, nonce = r["evidence"], None
        if isinstance(had, dict):
            if set(had) != {"authorization_nonce", "records"} or not isinstance(had["records"], list):
                raise ValueError("not %s: evidence" % apc_guard.RECORD)
            had, nonce = had["records"], had["authorization_nonce"]
        elif not isinstance(had, str):
            raise ValueError("not %s: evidence" % apc_guard.RECORD)
        apc_guard.evidence(had, r["payment_sha256"], r["evaluated_at"])
        if r["budget_unit"] not in ("major", "minor", "not_given") or not (r["payment_sha256"] is None or _hash(r["payment_sha256"])) or r["payment_sha256"] is None and d == "pay" \
                or not (nonce is None or isinstance(nonce, str) and nonce[:2] == "0x" and _hash(nonce[2:])) or nonce is not None and r["payment_sha256"] is None:
            raise ValueError("not %s: evidence" % apc_guard.RECORD)
    for h in r["status"]:
        if not isinstance(h, dict) or set(h) != HOP or not isinstance(h["artifact"], str) or not h["artifact"] or not (h["status_as_of"] is None or _whole(h["status_as_of"])) \
                or not (h["status_snapshot_sha256"] is None or _hash(h["status_snapshot_sha256"])):
            raise ValueError("not %s: status" % apc_guard.RECORD)
    if len({h["artifact"] for h in r["status"]}) != len(r["status"]):
        raise ValueError("not %s: status names a hop twice" % apc_guard.RECORD)
    return r


def judge(r):
    """The age is computed again from the record: a "pay" on a status that is stale, or that cannot be dated or named, is not relied on."""
    if r["decision"] == "stop":
        return "refused", r["reason"]
    # a hop shown stale is stale whatever the others lack (SPEC 32.33 (e))
    if any(h["status_snapshot_sha256"] is not None and h["status_as_of"] is not None
           and r["evaluated_at"] - h["status_as_of"] > r["status_max_age"] for h in r["status"]):
        return "stale", "status_too_old"
    if r["executable_until"] is not None and r["executable_until"] < r["evaluated_at"]:
        return "unresolved", "payment_window_closed_before_the_decision"
    for h in r["status"]:
        if h["status_snapshot_sha256"] is None:
            return "unresolved", "status_snapshot_missing"
        if h["status_as_of"] is None:
            return "unresolved", "status_time_missing"
        if h["status_as_of"] > r["evaluated_at"]:
            return "unresolved", "status_later_than_the_decision"
    return "allowed", None


def _evidence(r):
    """SPEC 32.57 (d): the new members as the answer shows them, and what they are worth."""
    old = {k: "not_in_format_" + r["format"][-1] for k in ("budget_unit", "payment_sha256", "evidence")}
    out = {k: r.get(k, old[k]) for k in old}
    if isinstance(out["evidence"], dict):
        named = {True: "the_signer_s_word", False: "a_time_stamp_is_named_and_not_checked_here"}
        out["evidence"] = dict(out["evidence"], records=[dict(e, time_is=named[e["time_token_sha256"] == "none"]) for e in out["evidence"]["records"]])
    return dict(out, **({"evidence_does_not_show": EVIDENCE_DOES_NOT_SHOW} if r.get("evidence", "not_stated") != "not_stated" else {}))


def check(lines, key, risks=None, ml_key=None, stamped=None, closing=None):
    """(answers, every record holds and follows the one before). risks: what apc_risk.records gave; it changes two members and nothing else.
    closing: the last arguments of apc_closure.beside, by name; they change three members and nothing else."""
    out, good, last = [], True, None
    for line in lines:
        signed = apc_verify.strict_json(line)
        held, ml = apc_report.verify_two(signed, key, ml_key)
        if held == "verified" and ml_key is not None and ml != "verified":
            held = "ml_dsa_65:" + ml
        r = read(signed["report"])
        verdict, why = judge(r) if held == "verified" else ("not_the_guard_s", held)
        if last is not None and (r["n"], r["previous_sha256"]) != last and held == "verified":
            verdict, why = "a_record_is_missing_or_changed_before_this_one", None
        last = (r["n"] + 1, hashlib.sha256(apc_report.canonical(signed)).hexdigest())
        good = good and verdict in ("allowed", "refused")
        out.append({"n": r["n"], "verdict": verdict, "reason": why, "bundle_sha256": r["bundle_sha256"], "status_named": bool(r["status"]),
                    "status": [{"artifact": h["artifact"], "age": None if h["status_as_of"] is None else r["evaluated_at"] - h["status_as_of"],
                                "snapshot_named": h["status_snapshot_sha256"] is not None} for h in r["status"]],
                    "gap_loss": r.get("gap_loss", "not_in_format_1"), "record_sha256": last[1], "ml_dsa_65": ml,
                    **_evidence(r), **({"pay_does_not_show": apc_guard.PAY_DOES_NOT_SHOW} if r["decision"] == "pay" else {}),
                    **apc_risk.beside(last[1], r["bundle_sha256"], r["evaluated_at"], held == "verified", risks, stamped),
                    **apc_closure.beside(r, last[1], held == "verified", **(closing or {}))})
    return out, good


def main(argv):
    if apc_arguments.refused("apc_decisions", argv[1:]):
        return 64
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        names, opts = argv[3::2], dict(zip(argv[3::2], argv[4::2]))
        if len(argv) < 3 or len(opts) != len(names) or not set(opts) <= set(OPTIONS) or not all(set(OPTIONS[k]) <= set(opts) for k in opts) \
                or "--tsa-ca" in opts and not {"--risk-stamps", "--closure-stamps"} & set(opts) or "" in opts.values() \
                or not all(apc_report.HEX32.match(x) for x in [argv[1]] + [v for k, v in opts.items() if k in KEYS]):
            raise ValueError("usage: apc_decisions.py PUBLIC_KEY RECORDS.jsonl [--head SHA256] [--ml-dsa-key FILE] [--risk FILE --risk-key KEY [--risk-ml-dsa-key FILE] [--risk-stamps FILE --tsa-ca CA.pem]] "
                             "[--closure FILE --closure-key KEY [--closure-ml-dsa-key FILE] [--closure-stamps FILE --tsa-ca CA.pem] [--closure-acts FILE --closure-acts-key KEY [--closure-acts-ml-dsa-key FILE]]]")
        head = opts.get("--head")
        text = apc_verify.read_bundle_bytes(argv[2]).decode("utf-8")
        lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")     # not splitlines(): U+2028, U+0085, FF and others end no line here; the CR of CRLF is JSON white space
        if not text:
            raise ValueError("no record")
        ml_key, *ml = (apc_report.read_ml_dsa_key(opts[k]) if k in opts else None for k in ("--ml-dsa-key", "--risk-ml-dsa-key", "--closure-ml-dsa-key", "--closure-acts-ml-dsa-key"))
        risks, closures, acts = (apc_risk.records(opts[k], opts[k + "-key"], given, reader) if k in opts else None
                                 for k, given, reader in zip(("--risk", "--closure", "--closure-acts"), ml, (apc_risk.read, apc_closure.read_closure, apc_closure.read_act)))
        stamps, closure_stamps = (apc_risk.stamps(opts[k], opts["--tsa-ca"]) if k in opts else (None, ()) for k in ("--risk-stamps", "--closure-stamps"))
        out, good = check(lines, argv[1], risks, ml_key, stamps[0], {"closures": closures, "key": opts.get("--closure-key"), "acts": acts, "acts_key": opts.get("--closure-acts-key"), "stamped": closure_stamps[0]})
    except (OSError, ValueError, apc_verify.Refusal, apc_report.Bad) as e:
        print("apc_decisions: nothing decided: %s" % e, file=sys.stderr)
        return 64
    for k, given in (("--risk", risks), ("--risk-stamps", stamps), ("--closure", closures), ("--closure-stamps", closure_stamps), ("--closure-acts", acts)):
        for why in given[1] if given else ():
            print("apc_decisions: %s: %s; no verdict depends on it" % (k, why), file=sys.stderr)
    for x in out:
        print(json.dumps(x, sort_keys=True))
    if head is not None and head not in [x["record_sha256"] for x in out if x["verdict"] != "not_the_guard_s"]:
        print("apc_decisions: the record named by --head is not among those shown", file=sys.stderr)
        return 1
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
