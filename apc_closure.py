"""apc_closure.py: how the investigation of a guard's decision was closed, and whether who closed it was allowed to accept what stayed unknown (SPEC 32.63). Offline.

  python3 apc_closure.py closure SEED_FILE FIELDS.json [--ml-dsa SEED_FILE] >> CLOSURES.jsonl
  python3 apc_closure.py act     SEED_FILE FIELDS.json [--ml-dsa SEED_FILE] >> ACTS.jsonl

`closure`: signed by who closes. FIELDS.json, closed at every level, WHO being {"organisation": "...", "role": "..."}:

  {"decision_sha256": "record_sha256 of the guard's record, as apc_decisions.py prints it",
   "unresolved": what apc_decisions.py prints in `evidence_gap`, as it is: a source that was not reached stays `source_not_reached`,
   "checked":    {"by": WHO or "not_stated", "means": "what the gap implies"},
   "reconciled": {"responsible": WHO or "not_stated", "by": WHO or "not_stated", "found": "what the investigation found"},
   "escalation": {"by": WHO or "not_stated", "decision": "not_needed", "needed" or "not_stated"},
   "residual":   {"uncertain": "what stays unknown", "decision": "accepted" or "not_accepted", "by": WHO, "basis": "why it is accepted, or is not",
                  "considered": [{"document": "what was looked at", "sha256": "its SHA-256" or "none"}]},
   "closed":     {"by": WHO, "at": UNIX_TIME, "reason": "why the investigation ends here"}}

`responsible` is the function that must investigate the gap, `by` the one that did. An investigation can be closed with what stays unknown accepted, or not accepted.

`act`: signed by who gives the authority, with another key. FIELDS.json, closed at every level:

  {"issued_by": WHO, "act": "its name", "may_accept": {"organisation": "...", "role": "...", "public_key": "the key that signs the closures"},
   "mandate": {"document": "the document that the act rests on", "version": "its version", "sha256": "its SHA-256, of the copy that was read" or "none",
               "read": "all", "part" or "not_stated", "sections": ["each section that was read"]},
   "outcomes": ["source_not_reached"], "excludes": [{"outcome": "not_found", "clause": "the words of the mandate that exclude it, as they are written"}],
   "decisions": "any" or ["record_sha256"], "from": UNIX_TIME, "until": UNIX_TIME or null}

`outcomes` is what that role may accept, `excludes` what the mandate says that it may not. `excludes` is [] when the mandate says no such thing: silence excludes nothing.
`read` is `all` only when the whole mandate was read; a copy that lacks a page, read to its end, is `part`, with the sections that were read.

Organisations and roles, never the name of a person. `apc_decisions.py --closure FILE --closure-key KEY --closure-acts FILE --closure-acts-key KEY` reads both beside
the decision: `evidence_gap` is what the guard's record leaves unresolved, and no closure changes it; `closure` is the word of who closes, `contradicted` when it changes or
leaves out an unresolved entry; `closure_authority` is `covered` only by an act, never by the closure alone; `excluded`, with the clause, when an act excludes it and none accepts it;
`conflicting` when it is both excluded and accepted; otherwise `not_established`, and its reason is `a_mandate_was_not_read_whole` when what was not read could say more. `not_read_whole` names those acts beside every finding. `acts_not_used` says that an act given was left aside, and why: it may hold an exclusion.
No verdict and no exit code depends on them.
An act with an end needs a time stamp over the closure (`--closure-stamps`), whose SHA-256 is said on standard error here: its own time is the word of who closes.
--ml-dsa: a second signature, ML-DSA-65, beside the first (SPEC 32.39).
Exit 0: signed. Exit 64: usage, or a file outside the grammar; nothing printed."""
import sys

import apc_siglib
apc_siglib.guard("apc_closure", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_guard  # noqa: E402
import apc_risk  # noqa: E402
from apc_risk import WHO, _hash, _text  # noqa: E402

CLOSURE, ACT = "apc-closure/1", "apc-closure-authority/1"
STEPS = {"checked": {"by", "means"}, "reconciled": {"responsible", "by", "found"}, "escalation": {"by", "decision"},
         "residual": {"uncertain", "decision", "by", "basis", "considered"}, "closed": {"by", "at", "reason"}}
WORDS = ("not_looked", "not_stated", "not_in_format_1", "not_in_format_2")          # what stands in the place of the entries
OPEN = tuple(x for x in apc_guard.OUTCOMES if x != "verified") + WORDS
CLOSURE_DOES_NOT_SHOW = "that the gap is filled, that these steps were taken or that the documents exist: it is what the signer of the closure declared"
ACT_DOES_NOT_SHOW = "that the act is still in force, that who signed it could give that power, that the basis is a good one, or that the mandate was read as far as the act says: that is the word of who signed it"
EXCLUSION_DOES_NOT_SHOW = "that the act is still in force, that who signed it could set that limit, that the mandate was read as far as the act says, or that the clause says what the outcome beside it says: no program judges its words, and none chooses between two acts"
READ_DOES_NOT_SHOW = "that the mandate is the one in force, that it was read as far as the act says, or that it says no more than the act reports: that is the word of who signed the act"
NOT_READ = "; nor what a part of a mandate that is not said to be read holds: it could exclude this, or accept it"          # said with each of the three above when not_read_whole is there
WORD = "the_time_is_the_closer_s_word"


def _closed(v, members):
    return isinstance(v, dict) and set(v) == set(members)


def _who(v):
    return _closed(v, WHO) and all(_text(v[k]) for k in WHO)


def _time(v):
    return type(v) is int and v >= 0


def _document(v):
    return _closed(v, {"document", "sha256"}) and _text(v["document"]) and (v["sha256"] == "none" or _hash(v["sha256"]))


def _exclusion(v):
    return _closed(v, {"outcome", "clause"}) and isinstance(v["outcome"], str) and v["outcome"] in OPEN and _text(v["clause"], most=2000)       # a clause is quoted, not shortened


def _mandate(v):
    return _closed(v, {"document", "version", "sha256", "read", "sections"}) and _text(v["document"]) and _text(v["version"]) and (v["sha256"] == "none" or _hash(v["sha256"])) \
        and v["read"] in ("all", "part", "not_stated") and _set(v["sections"], _text, 1 if v["read"] == "part" else 0) and len(v["sections"]) <= (0 if v["read"] == "not_stated" else 64)


def _set(v, test, least):
    return isinstance(v, list) and len(v) >= least and all(test(x) for x in v) and len(set(v)) == len(v)


def read_closure(r):
    """The record, closed at every level, or ValueError."""
    if not _closed(r, {"format", "decision_sha256", "unresolved", *STEPS}) or not all(_closed(r[k], m) for k, m in STEPS.items()):
        raise ValueError("not %s" % CLOSURE)
    left, esc, rest, had = r["unresolved"], r["escalation"], r["residual"], r["residual"]["considered"]
    if r["format"] != CLOSURE or not _hash(r["decision_sha256"]) or not (left in WORDS if isinstance(left, str) else isinstance(left, list) and len(left) <= 16) \
            or not all(x == "not_stated" or _who(x) for x in (r["checked"]["by"], r["reconciled"]["responsible"], r["reconciled"]["by"], esc["by"])) or not _who(rest["by"]) or not _who(r["closed"]["by"]) \
            or not all(_text(x) for x in (r["checked"]["means"], r["reconciled"]["found"], rest["uncertain"], rest["basis"], r["closed"]["reason"])) or rest["decision"] not in ("accepted", "not_accepted") \
            or esc["decision"] not in ("not_needed", "needed", "not_stated") or esc["by"] == "not_stated" != esc["decision"] \
            or not isinstance(had, list) or len(had) > 16 or not all(_document(x) and x not in had[:i] for i, x in enumerate(had)) or not _time(r["closed"]["at"]):
        raise ValueError("not %s" % CLOSURE)
    if isinstance(left, list):
        for i, e in enumerate(left):
            if apc_guard.entry(e) in left[:i]:
                raise ValueError("not %s: an entry is given twice" % CLOSURE)
    return r


def read_act(r):
    """The act, closed at every level, or ValueError."""
    if not _closed(r, {"format", "issued_by", "act", "may_accept", "mandate", "outcomes", "excludes", "decisions", "from", "until"}) or r["format"] != ACT or not _who(r["issued_by"]) or not _text(r["act"]) \
            or not _closed(r["may_accept"], WHO | {"public_key"}) or not _who({k: r["may_accept"][k] for k in WHO}) or not _hash(r["may_accept"]["public_key"]) \
            or not _mandate(r["mandate"]) or not isinstance(r["excludes"], list) or not all(map(_exclusion, r["excludes"])) or len({x["outcome"] for x in r["excludes"]}) != len(r["excludes"]) \
            or not _set(r["outcomes"], lambda x: isinstance(x, str) and x in OPEN, 0 if r["excludes"] else 1) or not (r["decisions"] == "any" or _set(r["decisions"], _hash, 1)) \
            or not _time(r["from"]) or not (r["until"] is None or _time(r["until"]) and r["until"] >= r["from"]):
        raise ValueError("not %s" % ACT)
    return r


def unresolved(r):
    """SPEC 32.63 (a): what the guard's record leaves unresolved, as it says it."""
    had = r.get("evidence", "not_in_format_" + r["format"][-1])
    return had if isinstance(had, str) else [e for e in had["records"] if e["outcome"] != "verified"]


def _list(v):
    return v if isinstance(v, list) else [v]


def _closure(r, record_sha256, given, stamped):
    """(the member `closure`, the record it rests on or None)"""
    here = [x for x in given[0] if x[0]["decision_sha256"] == record_sha256]
    mine = [x for x in here if x[1]]
    if len(mine) != 1:
        why = "more_than_one_closure_record" if mine else "not_signed_by_that_key" if here else "a_closure_record_cannot_be_read" if given[1] else "no_closure_record_names_this_decision"
        return {"state": "not_established", "reason": why}, None
    c, _, name = mine[0]
    left, said, at, stamp = _list(unresolved(r)), _list(c["unresolved"]), c["closed"]["at"], (stamped or {}).get(name)
    gone, new = [e for e in left if e not in said], [e for e in said if e not in left]
    against = [why for why, so in (("an_unresolved_entry_is_omitted_or_changed", gone), ("an_entry_is_not_in_the_decision", new), ("closed_before_the_decision", at < r["evaluated_at"]),
                                   ("closed_while_more_investigation_was_needed", c["escalation"]["decision"] == "needed"),
                                   ("closed_after_its_own_time_stamp", stamp is not None and at * 10 ** 6 > stamp)) if so]
    out = {"state": "contradicted" if against else "closed", "closure_record_sha256": name, **{k: c[k] for k in STEPS}, "does_not_show": CLOSURE_DOES_NOT_SHOW}
    if against:
        out["contradictions"] = against
    if gone:
        out["omitted_or_changed"] = gone
    if new:
        out["not_in_the_decision"] = new
    return out, c


def _short(act, c, kinds, key, stamp):
    """All that the act does not cover of this closure."""
    at, end = c["closed"]["at"], act["until"]
    return (["the_key"] if act["may_accept"]["public_key"] != key else []) + ["the_outcome:" + k for k in sorted(kinds - set(act["outcomes"]))] \
        + (["the_decision"] if act["decisions"] != "any" and c["decision_sha256"] not in act["decisions"] else []) \
        + (["the_time"] if at < act["from"] or end is not None and at > end else []) \
        + ([WORD] if end is not None and (stamp is None or stamp > end * 10 ** 6) else [])


def _authority(state, c, left, acts, key, acts_key, stamp):
    def no(why, **more):
        return {"finding": "not_established", "reason": why, **more}
    if state != "closed":
        return no("the_closure_is_contradicted" if state == "contradicted" else "no_closure_established")
    if not left:
        return no("nothing_unresolved_to_accept")
    if c["residual"]["decision"] != "accepted":
        return no("what_stays_unknown_was_not_accepted")
    if c["residual"]["by"] != c["closed"]["by"]:
        return no("who_accepted_is_not_who_closed")
    if acts is None:
        return no("no_act_given")
    if acts_key == key:
        return no("the_act_has_the_key_of_who_closes")
    held = [x for x in acts[0] if x[1]]
    named = [x for x in held if {k: x[0]["may_accept"][k] for k in WHO} == c["closed"]["by"]]
    aside = [why for why, so in (("an_act_cannot_be_read", acts[1]), ("not_signed_by_that_key", len(held) < len(acts[0])),
                                 ("the_key_under_another_role", any(x[0]["may_accept"]["public_key"] == key for x in held if x not in named))) if so]
    said = {"acts_not_used": aside} if aside else {}          # any of them may hold an exclusion
    if not held:
        return no("not_signed_by_that_key" if acts[0] else "an_act_cannot_be_read", **said)
    if not named:
        return no("no_act_names_who_closed", **said)
    kinds = {e if isinstance(e, str) else e["outcome"] for e in left}
    short = [_short(act, c, kinds, key, stamp) for act, _, _ in named]
    acts = [{"act_record_sha256": x[2], "mandate": x[0]["mandate"], "does_not_cover": s} for x, s in zip(named, short)]
    partly = [x for x in named if x[0]["mandate"]["read"] != "all"]
    if partly:
        said["not_read_whole"] = [x[2] for x in partly]
    doubt = NOT_READ if partly else ""
    held, unproven, accepted = set(), set(), set()          # the unresolved outcomes that an act excludes, that one may exclude but for the closer's word on the time, that one accepts
    for (act, _, name), s in zip(named, short):
        out, why = [e for e in act["excludes"] if e["outcome"] in kinds], [x for x in s if not x.startswith("the_outcome:")]
        what = {"act_record_sha256": name, "act": act["act"], "issued_by": act["issued_by"]}
        if out and why:
            said.setdefault("not_shown_to_exclude", []).append({**what, "exclusions": out, "does_not_apply": why})
        elif out:
            said.setdefault("excluded_by", []).append({**what, "exclusions": out})
        start = act["from"]
        early = c["closed"]["at"] < start and (stamp is None or stamp > start * 10 ** 6)          # before the act by the closer's word alone: a time can be written back
        if all(x == WORD or x == "the_time" and early for x in why):
            (unproven if why else held).update(e["outcome"] for e in out)
        if not why and kinds & set(act["outcomes"]):
            accepted |= kinds & set(act["outcomes"])
            said.setdefault("accepted_by", []).append({**what, "outcomes": sorted(kinds & set(act["outcomes"]))})
    if held:
        return {"finding": "conflicting" if held <= accepted else "excluded", **said, "acts": acts, "does_not_show": EXCLUSION_DOES_NOT_SHOW + doubt}
    if unproven:
        return no("the_time_of_an_exclusion_is_not_proven", acts=acts, does_not_show=READ_DOES_NOT_SHOW + doubt, **said)
    said.pop("accepted_by", None)           # `covered` names the act, and `does_not_cover` says the rest
    if [] not in short:
        unread = any(kinds - set(x[0]["outcomes"]) - {e["outcome"] for e in x[0]["excludes"]} for x in partly)          # it says nothing of an outcome, and not all of it was read: no silence
        return no("a_mandate_was_not_read_whole" if unread else "no_act_covers_it", acts=acts, does_not_show=READ_DOES_NOT_SHOW + doubt, **said)
    act, _, name = named[short.index([])]
    return {"finding": "covered", "act_record_sha256": name, "act": act["act"], "issued_by": act["issued_by"], "acts": acts, "does_not_show": ACT_DOES_NOT_SHOW + doubt, **said}


def beside(r, record_sha256, guard_s, closures=None, key=None, acts=None, acts_key=None, stamped=None):
    """The three members apc_decisions.py prints beside a decision (SPEC 32.63 (d), (e)). closures, acts: what apc_risk.records gave, or None; stamped: the first of what
    apc_risk.stamps gave."""
    not_his = {"state": "not_established", "reason": "the_decision_is_not_the_guard_s"}
    left, c = _list(unresolved(r)), None
    gap = {"state": "open", "unresolved": unresolved(r)} if left else {"state": "no_unresolved_entry"}
    if closures is None:
        closure = {"state": "not_established", "reason": "no_closure_record_given"}
    elif not guard_s:
        closure = not_his
    else:
        closure, c = _closure(r, record_sha256, closures, stamped)
    return {"evidence_gap": gap if guard_s else not_his, "closure": closure,
            "closure_authority": _authority(closure["state"], c, left, acts, key, acts_key, (stamped or {}).get(closure.get("closure_record_sha256")))}


KINDS = {"closure": (CLOSURE, read_closure), "act": (ACT, read_act)}


def main(argv):
    if apc_arguments.refused("apc_closure", argv[1:]):
        return 64
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(argv) < 2 or argv[1] not in KINDS:
        print("apc_closure: nothing signed: usage: apc_closure.py closure|act SEED_FILE FIELDS.json [--ml-dsa SEED_FILE]", file=sys.stderr)
        return 64
    return apc_risk.sign_fields("apc_closure", "apc_closure.py " + argv[1], *KINDS[argv[1]], argv[2:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
