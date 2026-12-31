"""SPEC 32.63: how an investigation was closed, and whether who closed it was allowed to (apc_closure.py), beside the guard's decision and never inside its verdict.
Every decision, closure and act here is invented. Each answer is asked to js/apc_read.mjs too, where Node 20 or later is there."""
import base64
import contextlib
import copy
import hashlib
import io
import itertools
import json
import os
import random
import re
import shutil
import tempfile
import unittest

from tests import test_js_reader as J        # skips with its reason when the pack or openssl is absent
from tests import test_risk as K
import apc_closure as ac
import apc_decisions as ad
import apc_guard as g
import apc_report as rep

GUARD, CLOSER, BOARD, OTHER = (bytes(range(i, i + 32)) for i in (0, 4, 5, 6))
KEY, KEY_C, KEY_B, KEY_O = (rep.sol.ed25519_public(s).hex() for s in (GUARD, CLOSER, BOARD, OTHER))
NOW, H, NO = 1790000000, "ab" * 32, "not_established"
MEMBERS = ("evidence_gap", "closure", "closure_authority")
CASES = int(os.environ.get("APC_CLOSURE_CASES") or 150)
NODE = bool(re.match(r"v[2-9][0-9]\.", J.VERSION))
FIXTURES = os.path.join(J.ROOT, "tests", "fixtures_closure")
one, who = J.one, K.who
LOST = {"record": "acceptance 7", "record_sha256": "none", "source": "the risk register", "method": "policy 3.1", "verifier": "payment relay", "outcome": "source_not_reached", "observed_at": NOW - 9,
        "time_token_sha256": "none", "payment_sha256": "none"}
READ = dict(LOST, record="mandate check", record_sha256=H, source="the relay's log", outcome="verified")


def sha(line):
    return hashlib.sha256(rep.canonical(json.loads(line))).hexdigest()


def decision(evidence, seed=GUARD, **change):
    if isinstance(evidence, list):
        evidence = {"authorization_nonce": None, "records": evidence}
    r = {"format": g.RECORD, "n": 1, "previous_sha256": None, "decision": "pay", "bundle_sha256": "cd" * 32, "evaluated_at": NOW, "mandate_sha256": H, "status": [], "status_max_age": 300, "gap_loss": "no_rule_found",
         "amount": 5, "currency": "EUR", "executable_until": None, "budget_unit": "minor", "payment_sha256": H, "evidence": evidence, **change}
    return one(rep.sign({k: v for k, v in r.items() if k not in ad.OLD.get(r["format"], ())}, seed))


def residual(**change):
    return dict({"uncertain": "Whether an acceptance exists.", "decision": "accepted", "by": who(4), "basis": "The amount is small.", "considered": [{"document": "the mandate", "sha256": H}]}, **change)


def closed(**change):
    return dict({"by": who(4), "at": NOW + 100, "reason": "The register stays unreachable."}, **change)


def closure(line, unresolved, **change):
    return dict({"format": ac.CLOSURE, "decision_sha256": sha(line), "unresolved": unresolved, "checked": {"by": who(1), "means": "An acceptance may exist and was not seen."},
                 "reconciled": {"responsible": who(6), "by": who(2), "found": "The register did not answer."}, "escalation": {"by": who(3), "decision": "not_needed"},
                 "residual": residual(), "closed": closed()}, **change)


def act(**change):
    return dict({"format": ac.ACT, "issued_by": who(5), "act": "Delegation 7", "may_accept": dict(who(4), public_key=KEY_C), "outcomes": ["source_not_reached"], "decisions": "any", "from": NOW, "until": None}, **change)


def signed(r, seed):
    return one(rep.sign(r, seed))


class Base(unittest.TestCase):
    f, ask, same, python = J.Js.f, J.Js.ask, J.Js.same, staticmethod(J.Js.python)

    @classmethod
    def setUpClass(cls):
        cls.dir, cls.files = tempfile.mkdtemp(), 0
        cls.addClassCleanup(shutil.rmtree, cls.dir, True)

    def both(self, commands):
        """What Python answers to each command line, the same bytes and exit code from JavaScript: [(exit code, the answers)]."""
        got = self.same(commands) if NODE else [self.python(c) for c in commands]
        return [(rc, [json.loads(x) for x in out.splitlines()]) for rc, out in got]

    def argv(self, line, closures=None, acts=None, keys=(KEY_C, KEY_B)):
        return ["decisions", KEY, self.f(line)] + (["--closure", self.f("\n".join(closures) + "\n"), "--closure-key", keys[0]] if closures is not None else []) \
            + (["--closure-acts", self.f("\n".join(acts) + "\n"), "--closure-acts-key", keys[1]] if acts is not None else [])

    @staticmethod
    def rest(got):
        return got[0], [{k: v for k, v in x.items() if k not in MEMBERS} for x in got[1]]


class Closure(Base):
    @staticmethod
    def read(name):
        with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
            return fh.read()

    def test_the_two_cases(self):
        """FG-TIDA/use-cases 92, veritaschain, 2026-12-31 09:32 UTC: the source not reached and the closure are the same bytes; only whether an act covers it differs."""
        files = {n: os.path.join(FIXTURES, n) for n in ("decision.jsonl", "closure.jsonl", "act_a.jsonl", "act_b.jsonl")}
        keys = {}
        for n in ("guard", "closer", "board"):
            with open(os.path.join(FIXTURES, n + "_key.txt"), encoding="ascii") as fh:
                keys[n] = fh.read().strip()
        first = ["decisions", keys["guard"], files["decision.jsonl"]]
        closed = [*first, "--closure", files["closure.jsonl"], "--closure-key", keys["closer"]]
        alone, none, a, b = self.both([first, closed] + [[*closed, "--closure-acts", files[n], "--closure-acts-key", keys["board"]] for n in ("act_a.jsonl", "act_b.jsonl")])
        self.assertEqual([self.rest(x) for x in (none, a, b)], [self.rest(alone)] * 3)
        self.assertEqual(alone[0], 0)
        (alone,), (none,), (a,), (b,) = (x[1] for x in (alone, none, a, b))
        self.assertEqual({k for k in a if a[k] != b[k]}, {"closure_authority"})
        self.assertEqual([x["evidence_gap"] for x in (none, a, b)], [alone["evidence_gap"]] * 3)
        self.assertEqual((a["evidence_gap"]["state"], [e["outcome"] for e in a["evidence_gap"]["unresolved"]], a["closure"]["state"]), ("open", ["source_not_reached"], "closed"))
        self.assertEqual((alone["closure"], none["closure_authority"]), ({"state": NO, "reason": "no_closure_record_given"}, {"finding": NO, "reason": "no_act_given"}))
        self.assertEqual((a["closure_authority"]["finding"], b["closure_authority"]["reason"], b["closure_authority"]["acts"][0]["does_not_cover"]), ("covered", "no_act_covers_it", ["the_outcome:source_not_reached"]))
        for answer, case in ((a, "a"), (b, "b")):                  # what is written for a reader who runs nothing
            self.assertEqual(self.read("expected_%s.json" % case), json.dumps(answer, indent=1, sort_keys=True) + "\n")
        # the five things apart (gouda11-11, 2026-12-31 11:45 UTC): each has its member, and the functions are five
        c = a["closure"]
        self.assertEqual((c["residual"]["decision"], [x["sha256"] for x in c["residual"]["considered"]]), ("accepted", [sha(self.read("decision.jsonl")), "none"]))
        self.assertEqual(len({one(x) for x in (c["checked"]["by"], c["reconciled"]["responsible"], c["reconciled"]["by"], c["escalation"]["by"], c["closed"]["by"])}), 5)
        self.assertEqual((a["verdict"], c["residual"]["by"] == c["closed"]["by"], len({c["residual"]["basis"], c["residual"]["uncertain"], c["closed"]["reason"]})), ("allowed", True, 3))
        texts = []
        for p in files.values():
            with open(p, encoding="utf-8") as fh:
                texts.append(fh.read())
        self.assertTrue(all("invented" in x for x in texts))
        self.assertEqual([len(x.splitlines()) for x in texts], [1] * 4)

    def test_what_is_unresolved_is_read_from_the_decision(self):
        """Every outcome and every word: repeated it is `closed`; left out, or as any other, it is `contradicted`; the gap is the same with every closure, and so is the rest."""
        said = [dict(LOST, record="record %d" % (i // 2), source="source %d" % i, outcome=o, record_sha256="none" if o in g.NOTHING_READ else H) for i, o in enumerate(g.OUTCOMES)]
        commands, want = [], []
        decisions = [(decision([e]), [] if e["outcome"] == "verified" else [e]) for e in said] + [(decision(w), w) for w in ("not_looked", "not_stated")] \
            + [(decision("not_stated", format="apc-guard-decision/%d" % n), "not_in_format_%d" % n) for n in (1, 2)] + [(decision([READ, *said[1:]]), said[1:]), (decision([READ]), [])]
        for line, left in decisions:
            for given in [None, left, [], *ac.WORDS, *([e] for e in said), said[1:], said[:0:-1], said]:
                record = None if given is None else [signed(closure(line, given), CLOSER)]
                commands.append(self.argv(line, record, [signed(act(outcomes=list(ac.OPEN)), BOARD)] if record else None))
                a, b = ([x if isinstance(x, str) else json.dumps(x, sort_keys=True) for x in (v if isinstance(v, list) else [v])] for v in (left, given))
                want.append((left, given, sorted(set(a) - set(b)), sorted(set(b) - set(a))))
        seen = {}
        for (left, given, gone, new), (rc, (x,)) in zip(want, self.both(commands)):
            self.assertEqual((rc, x["verdict"]), (0, "allowed"))
            self.assertEqual(x["evidence_gap"], {"state": "open", "unresolved": left} if left else {"state": "no_unresolved_entry"})
            if given is None:
                continue
            c = x["closure"]
            show = lambda v: sorted(e if isinstance(e, str) else json.dumps(e, sort_keys=True) for e in v)       # noqa: E731
            self.assertEqual((show(c.get("omitted_or_changed", [])), show(c.get("not_in_the_decision", []))), (gone, new))
            self.assertEqual(c.get("contradictions"), [n for n, so in (("an_unresolved_entry_is_omitted_or_changed", gone), ("an_entry_is_not_in_the_decision", new)) if so] or None)
            self.assertEqual(c["state"], "contradicted" if gone or new else "closed")
            finding = x["closure_authority"].get("reason", "covered")
            self.assertEqual(finding, "the_closure_is_contradicted" if gone or new else "covered" if left else "nothing_unresolved_to_accept", (left, given))
            seen[finding] = seen.get(finding, 0) + 1
        self.assertGreater(min(seen.values()), 1)
        self.assertEqual(len(seen), 3)

    def test_an_entry_with_one_member_changed(self):
        line = decision([LOST, READ])
        for k, v in dict(LOST, record="acceptance 8", source="x", method="x", verifier="x", outcome="not_found", observed_at=NOW - 8, time_token_sha256=H, payment_sha256=H).items():
            if v != LOST[k]:
                (rc, (x,)), = self.both([self.argv(line, [signed(closure(line, [dict(LOST, **{k: v})]), CLOSER)])])
                self.assertEqual((rc, x["closure"]["omitted_or_changed"], x["closure"]["not_in_the_decision"], x["evidence_gap"]["unresolved"]), (0, [LOST], [dict(LOST, **{k: v})], [LOST]))
        (_, (x,)), = self.both([self.argv(line, [signed(closure(line, [LOST, dict(LOST, outcome="not_found")]), CLOSER)])])        # the entry as it is, and the claim beside it
        self.assertEqual((x["closure"]["contradictions"], "omitted_or_changed" in x["closure"]), (["an_entry_is_not_in_the_decision"], False))

    def test_every_set_of_defects_of_a_closure(self):
        line = decision([LOST])
        defects = {"an_unresolved_entry_is_omitted_or_changed": {}, "an_entry_is_not_in_the_decision": {}, "closed_before_the_decision": {"closed": closed(at=NOW - 1)},
                   "closed_while_more_investigation_was_needed": {"escalation": {"by": who(3), "decision": "needed"}}, "who_accepted": {"residual": residual(by=who(1))}, "not_accepted": {"residual": residual(decision="not_accepted")}}
        commands, want = [], []
        for n in range(len(defects) + 1):
            for names in itertools.combinations(defects, n):
                left = ([] if "an_unresolved_entry_is_omitted_or_changed" in names else [LOST]) + ([READ] if "an_entry_is_not_in_the_decision" in names else [])
                c = closure(line, left)
                for x in names:
                    c.update(defects[x])
                if {"who_accepted", "not_accepted"} <= set(names):
                    c["residual"] = residual(by=who(1), decision="not_accepted")
                commands.append(self.argv(line, [signed(c, CLOSER)], [signed(act(**{"from": 0}), BOARD)]))
                want.append(names)
        for names, (rc, (x,)) in zip(want, self.both(commands)):
            against = [n for n in names if n not in ("who_accepted", "not_accepted")]
            self.assertEqual((rc, x["closure"].get("contradictions", []), x["evidence_gap"]), (0, against, {"state": "open", "unresolved": [LOST]}))
            self.assertEqual(x["closure_authority"].get("reason", "covered"), "the_closure_is_contradicted" if against else "what_stays_unknown_was_not_accepted" if "not_accepted" in names else "who_accepted_is_not_who_closed" if names else "covered")
            self.assertEqual(x["closure"]["state"], "contradicted" if against else "closed")            # closed, also when what stays unknown is not accepted
        at = [signed(closure(line, [LOST], closed=closed(at=t)), CLOSER) for t in (NOW - 1, NOW)]           # the second of the decision is not before it
        self.assertEqual([x[1][0]["closure"]["state"] for x in self.both([self.argv(line, [c]) for c in at])], ["contradicted", "closed"])

    def test_every_set_of_shortfalls_of_an_act(self):
        """What an act does not cover is said whole, whatever else it lacks; two acts are not added up; the first that covers is named."""
        lost = [LOST, dict(LOST, record="x", record_sha256=H, outcome="not_checked")]
        line = decision([READ, *lost])
        c = [signed(closure(line, lost), CLOSER)]
        fine = act(outcomes=["not_checked", "source_not_reached", "failed"], decisions=[H, sha(line)])
        short = {"the_key": {"may_accept": dict(who(4), public_key=KEY_O)}, "the_outcome:not_checked": {}, "the_outcome:source_not_reached": {}, "the_decision": {"decisions": [H]}, "the_time": {"from": NOW + 101},
                 "the_time_is_the_closer_s_word": {"until": NOW + 200}}
        sets = [names for n in range(len(short) + 1) for names in itertools.combinations(short, n)]
        acts = []
        for names in sets:
            a = dict(fine, outcomes=[o for o in fine["outcomes"] if "the_outcome:" + o not in names])
            for x in names:
                a.update(short[x])
            acts.append(signed(a, BOARD))
        for names, line_a, (rc, (x,)) in zip(sets, acts, self.both([self.argv(line, c, [a]) for a in acts])):
            got = x["closure_authority"]
            self.assertEqual((rc, x["closure"]["state"], got["finding"]), (0, "closed", NO if names else "covered"))
            self.assertEqual(got, {"finding": NO, "reason": "no_act_covers_it", "acts": [{"act_record_sha256": sha(line_a), "does_not_cover": list(names)}]} if names else
                             {"finding": "covered", "act_record_sha256": sha(line_a), "act": "Delegation 7", "issued_by": who(5), "does_not_show": ac.ACT_DOES_NOT_SHOW})
        half = [signed(dict(fine, outcomes=[o]), BOARD) for o in ("not_checked", "source_not_reached")]
        twice = signed(dict(fine, act="Delegation 8"), BOARD)
        (_, (x,)), (_, (y,)), (_, (z,)) = self.both([self.argv(line, c, a) for a in (half, [*half, twice, acts[0]], [signed(dict(fine, until=NOW + 99), BOARD)])])
        self.assertEqual([len(x["closure_authority"]["acts"]), y["closure_authority"]["act"]], [2, "Delegation 8"])
        self.assertEqual(z["closure_authority"]["acts"][0]["does_not_cover"], ["the_time", "the_time_is_the_closer_s_word"])
        edge = [signed(dict(fine, **{"from": NOW + 100}), BOARD), signed(dict(fine, until=NOW + 100), BOARD)]                          # both ends are included
        self.assertEqual([x[1][0]["closure_authority"].get("acts", [{"does_not_cover": []}])[0]["does_not_cover"] for x in self.both([self.argv(line, c, [a]) for a in edge])], [[], ["the_time_is_the_closer_s_word"]])

    def test_the_word_of_who_closes_is_never_enough(self):
        line = decision([LOST])
        c, other = signed(closure(line, [LOST]), CLOSER), dict(who(4), role="another role")
        own = signed(act(), CLOSER)
        cases = [([c], None, (KEY_C, KEY_B), "no_act_given"), ([c], [own], (KEY_C, KEY_C), "the_act_has_the_key_of_who_closes"), ([c], [own], (KEY_C, KEY_B), "not_signed_by_that_key"),
                 ([c], ["{"], (KEY_C, KEY_B), "an_act_cannot_be_read"), ([c], [""], (KEY_C, KEY_B), "an_act_cannot_be_read"), ([c], [c], (KEY_C, KEY_B), "an_act_cannot_be_read"), ([c], ["{", own], (KEY_C, KEY_B), "not_signed_by_that_key"),
                 ([c], [signed(act(), BOARD).replace("Delegation 7", "Delegation 8")], (KEY_C, KEY_B), "not_signed_by_that_key"),
                 ([c], [signed(act(may_accept=dict(other, public_key=KEY_C)), BOARD)], (KEY_C, KEY_B), "no_act_names_who_closed"),
                 ([c], [signed(act(may_accept=dict(who(4), organisation="x", public_key=KEY_C)), BOARD), "{", own], (KEY_C, KEY_B), "no_act_names_who_closed"),
                 ([c], ["{", own, signed(act(), BOARD)], (KEY_C, KEY_B), "covered"), ([c], [signed(act(), BOARD)], (KEY_O, KEY_B), "no_closure_established")]
        for (_, _, _, want), (rc, (x,)) in zip(cases, self.both([self.argv(line, *a[:3]) for a in cases])):
            self.assertEqual((rc, x["closure_authority"].get("reason", x["closure_authority"]["finding"]), x["evidence_gap"]["state"]), (0, want, "open"))

    def test_every_set_of_lines(self):
        line = decision([LOST])
        mine = closure(line, [LOST])
        kinds = {"good": signed(mine, CLOSER), "good_too": signed(dict(mine, unresolved=[]), CLOSER), "another_key": signed(mine, OTHER), "changed": signed(mine, CLOSER).replace("small", "Small"),
                 "another_decision": signed(dict(mine, decision_sha256=H), CLOSER), "not_a_record": signed(dict(mine, more=1), CLOSER), "broken": "{", "empty": "", "an_act": signed(act(), CLOSER)}
        unread = {"not_a_record", "broken", "empty", "an_act"}
        sets = [s for n in (1, 2) for s in itertools.product(kinds, repeat=n)] + random.Random(3).sample(list(itertools.permutations(kinds, 3)), 60)       # a line twice too
        seen = set()
        for names, (rc, (x,)) in zip(sets, self.both([self.argv(line, [kinds[n] for n in names]) for names in sets])):
            held = [n for n in names if n in ("good", "good_too")]
            want = "more_than_one_closure_record" if len(held) > 1 else {"good": "closed", "good_too": "contradicted"}[held[0]] if held else "not_signed_by_that_key" if {"another_key", "changed"} & set(names) else \
                "a_closure_record_cannot_be_read" if unread & set(names) else "no_closure_record_names_this_decision"
            self.assertEqual((rc, x["closure"].get("reason", x["closure"]["state"])), (0, want), names)
            seen.add(want)
        self.assertEqual(len(seen), 6)

    def test_no_verdict_moves(self):
        """Every verdict, alone and beside every kind of closure: the rest of the answer, the gap and the exit code are the same."""
        old = {"artifact": "a", "status_as_of": NOW - 301, "status_snapshot_sha256": H}
        stop = {k: v for k, v in json.loads(decision([LOST]))["report"].items() if k not in ("amount", "currency", "executable_until")}
        lines = {"allowed": decision([LOST]), "stale": decision([LOST], status=[old]), "unresolved": decision([LOST], status=[dict(old, status_as_of=None)]), "refused": signed(dict(stop, decision="stop", reason="x"), GUARD),
                 "not_the_guard_s": decision([LOST], OTHER)}
        for verdict, line in lines.items():
            given = [None, [signed(closure(line, [LOST]), CLOSER)], [signed(closure(line, []), CLOSER)], [signed(closure(line, [LOST]), OTHER)], ["{"]]
            got = self.both([self.argv(line, c, a) for c in given for a in ((None,) if c is None else (None, [signed(act(), BOARD)]))])
            self.assertEqual((got[0][1][0]["verdict"], got[0][0]), (verdict, int(verdict not in ("allowed", "refused"))))
            for x in got[1:]:
                self.assertEqual((self.rest(x), x[1][0]["evidence_gap"]), (self.rest(got[0]), got[0][1][0]["evidence_gap"]))
            if verdict == "not_the_guard_s":
                not_his = {"state": NO, "reason": "the_decision_is_not_the_guard_s"}
                self.assertEqual({json.dumps([x[1][0][k] for k in MEMBERS], sort_keys=True) for x in got[1:]}, {json.dumps([not_his, not_his, {"finding": NO, "reason": "no_closure_established"}], sort_keys=True)})
            else:
                self.assertEqual([got[i][1][0]["closure_authority"]["finding"] for i in (1, 2)], [NO, "covered"])

    def test_the_records_are_closed(self):
        """Every place of both records under every value of VALUES, a member more and one less: what is right is written here again, and JavaScript agrees."""
        line = decision([LOST])
        good = {"closure": closure(line, [LOST], residual=residual(considered=[{"document": "a", "sha256": H}, {"document": "b", "sha256": "none"}])), "act": act(until=NOW + 9, outcomes=["failed", "not_looked"], decisions=[H, "cd" * 32])}
        text = lambda v: isinstance(v, str) and 0 < len(v) <= 300 and v.isprintable() and v == v.strip()       # noqa: E731
        whole = lambda v: type(v) is int and v >= 0       # noqa: E731
        digest = lambda v: isinstance(v, str) and bool(re.fullmatch("[0-9a-f]{64}", v))       # noqa: E731

        def right(kind, at, v):
            """Whether `v` can stand there, every other place as it was."""
            last = at[-1] if at else None
            if at in (("unresolved",), ("residual", "considered")) and v == []:
                return True
            if at == ("unresolved",) and v == "not_stated" or at in (("checked", "by"), ("reconciled", "responsible"), ("reconciled", "by"), ("escalation", "decision")) and v == "not_stated" or at == ("until",) and v is None:
                return True
            if last == "decisions" and isinstance(v, list):
                return bool(v) and all(map(digest, v)) and len(set(v)) == len(v)
            if at[:1] == ("unresolved",):
                return last in ("record", "source", "method", "verifier") and text(v) or last in ("payment_sha256", "time_token_sha256") and digest(v) or last == "observed_at" and whole(v)
            if at[:1] in (("outcomes",), ("format",)):
                return len(at) == 2 and v == "not_stated"
            if last in ("organisation", "role", "act", "means", "found", "uncertain", "basis", "reason", "document"):
                return text(v)
            if last == "sha256":
                return digest(v) or v == "none"
            if last in ("decision_sha256", "public_key") or len(at) > 1 and at[-2] == "decisions":
                return digest(v) and v != (H if last == 1 else None)
            if isinstance(v, dict) and last in ("by", "responsible", "issued_by"):
                return set(v) == {"organisation", "role"}
            return last == "at" and whole(v) or last == "from" and whole(v) and v <= NOW + 9 or last == "until" and whole(v) and v >= NOW
        reader = {"closure": ac.read_closure, "act": ac.read_act}
        commands, share, taken, r = [], 1 if os.environ.get("APC_CLOSURE_CASES") else .15, 0, random.Random(7)
        bare = dict(rep.sign(1, OTHER), key_id="0" * 16)
        for kind, doc in good.items():
            self.assertEqual(reader[kind](copy.deepcopy(doc)), doc)
            docs = [(K.put(doc, at, v), bool(at) and (right(kind, at, v) or type(v) is type(K.get(doc, at)) and v == K.get(doc, at))) for at in K.places(doc) for v in J.VALUES]
            for at in K.places(doc):
                v = K.get(doc, at)
                if isinstance(v, dict):
                    docs += [(K.put(doc, at, dict(v, name="A Person")), False)] + [(K.put(doc, at, {k: x for k, x in v.items() if k != gone}), False) for gone in v]
            for d, fine in docs:
                try:
                    reader[kind](d)
                    got = True
                except ValueError:
                    got = False
                self.assertEqual(got, fine, one(d)[:900])
                taken += got
                if r.random() < share:
                    commands.append(self.argv(line, [one(dict(bare, report=d))]) if kind == "closure" else self.argv(line, [signed(closure(line, [LOST]), CLOSER)], [one(dict(bare, report=d))]))
        self.assertGreater(taken, 100)
        self.both(commands)
        more = [(ac.read_closure, dict(good["closure"], **x)) for x in ({"unresolved": [LOST, LOST]}, {"unresolved": [dict(LOST, record=str(i)) for i in range(17)]}, {"escalation": {"by": "not_stated", "decision": "needed"}},
                                                                        {"escalation": {"by": "not_stated", "decision": "not_needed"}}, {"format": ac.ACT}, {"residual": residual(by="not_stated")}, {"residual": residual(decision="not_stated")},
                                                                        {"residual": residual(considered=[{"document": "a", "sha256": "none"}] * 2)}, {"residual": residual(considered=[{"document": str(i), "sha256": H} for i in range(17)])}, {"closed": closed(by="not_stated")}, {"closed": closed(at=-1)}, {"unresolved": "verified"}, {"unresolved": "none"})] \
            + [(ac.read_act, dict(good["act"], **x)) for x in ({"outcomes": ["failed"] * 2}, {"outcomes": ["verified"]}, {"outcomes": "any"}, {"outcomes": []}, {"decisions": [H, H]}, {"decisions": []}, {"decisions": "all"}, {"until": NOW - 1}, {"from": -1}, {"format": ac.CLOSURE})]
        for reads, d in more:
            self.assertRaises(ValueError, reads, d)
        kinds = [(d, reads is ac.read_closure) for reads, d in more]
        said = self.both([self.argv(line, [one(dict(bare, report=d))]) if c else self.argv(line, [signed(closure(line, [LOST]), CLOSER)], [one(dict(bare, report=d))]) for d, c in kinds])
        self.assertEqual([x[1][0]["closure" if c else "closure_authority"] for x, (_, c) in zip(said, kinds)],
                         [{"state": NO, "reason": "a_closure_record_cannot_be_read"} if c else {"finding": NO, "reason": "an_act_cannot_be_read"} for _, c in kinds])
        for d in (dict(good["closure"], unresolved=[dict(LOST, record=str(i)) for i in range(16)]), dict(good["closure"], escalation={"by": "not_stated", "decision": "not_stated"}), dict(good["closure"], escalation={"by": who(3), "decision": "not_stated"}),
                  dict(good["closure"], residual=residual(considered=[{"document": str(i), "sha256": H} for i in range(16)]))):
            ac.read_closure(d)
        ac.read_act(dict(good["act"], until=NOW))
        lost = [dict(LOST, record=str(i)) for i in range(16)]                                   # the most that each can hold, and an act that ends when it starts: both readers take them
        line = decision(lost)
        c = signed(closure(line, lost, residual=residual(considered=[{"document": str(i), "sha256": H} for i in range(16)])), CLOSER)
        (_, (x,)), = self.both([self.argv(line, [c], [signed(act(until=NOW), BOARD)])])
        self.assertEqual((x["closure"]["state"], [y["does_not_cover"] for y in x["closure_authority"]["acts"]]), ("closed", [["the_time", "the_time_is_the_closer_s_word"]]))

    def test_generated_files(self):
        """Decisions, closures and acts, sound and spoiled in one place or more, in their JSON and in their bytes: both readers say the same, and no verdict moves."""
        r, commands, base = random.Random(3263), [], []
        roots = ["null", "[]", '""', "0", "{}", "[" * 70, '{"apc_signed_report":1,"apc_signed_report":1}', "\ufeff", " ", "NaN"]
        for _ in range(CASES):
            lost = [dict(LOST, record=str(i), outcome=o, record_sha256="none" if o in g.NOTHING_READ else H) for i, o in enumerate(r.choices(g.OUTCOMES, k=r.randint(1, 3)))]
            line = decision(r.choice([lost, lost, lost, "not_looked", "not_stated"]), r.choice([GUARD] * 6 + [OTHER]))
            left = ac.unresolved(json.loads(line)["report"])
            c = closure(line, left, closed=closed(at=r.choice([NOW + 100, NOW, NOW - 1])), residual=residual(decision=r.choice(["accepted"] * 5 + ["not_accepted"])), escalation={"by": who(3), "decision": r.choice(["not_needed", "not_needed", "needed"])})
            a = act(outcomes=r.sample(ac.OPEN, r.randint(4, 9)), until=r.choice([None, None, None, NOW + 200, NOW + 50]), decisions=r.choice(["any", "any", [sha(line)], [H]]))
            files = []
            for doc, seed in ((c, CLOSER), (a, BOARD)):
                texts = []
                for _ in range(r.choice([1, 1, 1, 2])):
                    d = J.spoil(r, doc) if r.random() < .3 else doc
                    try:
                        t = signed(d, r.choice([seed] * 5 + [OTHER]))
                    except rep.Bad:
                        t = one(dict(rep.sign(1, seed), report=d))
                    t = J.scratch(r, t) if r.random() < .15 else one(J.spoil(r, json.loads(t))) if r.random() < .1 else r.choice(roots) if r.random() < .05 else t
                    texts.append(t)
                files.append(r.choice(["\n", "\r\n"]).join(texts).encode("utf-8", "surrogatepass") + r.choice([b"", b"\n", b"\n\n", b"\xff"][:2 if r.random() < .9 else 4]))
            p = self.f(line)
            base.append(["decisions", KEY, p])
            commands.append(["decisions", KEY, p, "--closure", self.f(files[0]), "--closure-key", KEY_C, "--closure-acts", self.f(files[1]), "--closure-acts-key", r.choice([KEY_B] * 9 + [KEY_C])])
        seen = {}
        for x, y in zip(self.both(base), self.both(commands)):
            self.assertEqual((self.rest(x), x[1][0]["evidence_gap"]), (self.rest(y), y[1][0]["evidence_gap"]))
            for k in ("closure", "closure_authority"):
                v = y[1][0][k]
                seen.setdefault(k, set()).add(v.get("reason") or v.get("state") or v["finding"])
        self.assertLessEqual({"closed", "contradicted", "not_signed_by_that_key", "a_closure_record_cannot_be_read", "more_than_one_closure_record", "the_decision_is_not_the_guard_s"}, seen["closure"])
        self.assertLessEqual({"covered", "no_act_covers_it", "the_closure_is_contradicted", "no_closure_established", "not_signed_by_that_key"}, seen["closure_authority"])

    def test_the_options(self):
        """Every set of the options, each alone and each twice: taken only with those it needs."""
        line = decision([LOST])
        p, c, a = self.f(line), self.f(signed(closure(line, [LOST]), CLOSER)), self.f(signed(act(), BOARD))
        opts = {"--closure": c, "--closure-key": KEY_C, "--closure-acts": a, "--closure-acts-key": KEY_B, "--risk": c, "--risk-key": KEY}
        sets = [s for n in range(7) for s in itertools.combinations(opts, n)]
        want = [0 if all((x in s) == (x + "-key" in s) for x in ("--closure", "--closure-acts", "--risk")) and ("--closure-acts" not in s or "--closure" in s) else 64 for s in sets]
        self.assertEqual([x[0] for x in self.both([["decisions", KEY, p, *(y for o in s for y in (o, opts[o]))] for s in sets])], want)
        full = [y for o in ("--closure", "--closure-key", "--closure-acts", "--closure-acts-key") for y in (o, opts[o])]
        bad = [[*full, "--closure", c], ["--closure-key", KEY_C, "--closure", ""], [*full[:4], *full[6:], "--closure-acts", ""], [*full[:-1], ""], [*full[:-1], KEY_B[:-1]], [*full[:-1], KEY_B.upper()], [*full[:3], KEY_C + "0"], full[:-1], ["--closur", c, *full[2:]], ["--closure-ml-dsa-key", c], ["--closure-acts-ml-dsa-key", c, *full[:4]],
               [*full, "--closure-ml-dsa-key", "absent"], [*full, "--closure-acts-ml-dsa-key", c]]
        self.assertEqual([x[0] for x in self.both([["decisions", KEY, p, *x] for x in bad])], [64] * len(bad))
        gone = [["--closure", "absent", *full[2:]], [*full[:4], "--closure-acts", self.dir, *full[6:]]]
        got = self.both([["decisions", KEY, p, *x] for x in gone])
        self.assertEqual([(rc, x["closure"].get("reason"), x["closure_authority"]["reason"]) for rc, (x,) in got], [(0, "a_closure_record_cannot_be_read", "no_closure_established"), (0, None, "an_act_cannot_be_read")])
        for more in (["--closure-stamps", c], ["--tsa-ca", c], ["--closure-stamps", c, "--tsa-ca", c], [*full, "--closure-stamps", c], [*full, "--tsa-ca", c], ["--risk", c, "--risk-key", KEY, "--closure-stamps", c, "--tsa-ca", c],
                     [*full, "--risk-stamps", c, "--tsa-ca", c]):
            self.assertEqual(self.python(["decisions", KEY, p, *more])[0], 64, more)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            ad.main(["x", KEY, p, "--closure", self.f("{\n"), "--closure-key", KEY_C, "--closure-acts", self.f("\n\n"), "--closure-acts-key", KEY_B])
        self.assertEqual([x.split(": ")[1] for x in err.getvalue().splitlines()], ["--closure", "--closure-acts", "--closure-acts"])

    def test_every_option_at_once(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = ad.main(["x", KEY, "absent", *itertools.chain(*((k, KEY if k in ad.KEYS else "absent") for k in ad.OPTIONS))])
        self.assertEqual((rc, "usage" in err.getvalue(), "absent" in err.getvalue()), (64, False, True))      # refused for the file, not for the options

    def test_the_signing_command(self):
        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return ac.main(["apc_closure.py", *args]), out.getvalue(), err.getvalue()
        line = decision([LOST])
        c, a, seeds = closure(line, [LOST]), act(act="D\u00e9l\u00e9gation 7"), [self.f(s.hex() + "\n") for s in (CLOSER, BOARD)]
        fields = [self.f({k: v for k, v in x.items() if k != "format"}) for x in (c, a)]
        made = [run(kind, s, f) for kind, s, f in zip(("closure", "act"), seeds, fields)]
        for (rc, out, err), doc, seed in zip(made, (c, a), (CLOSER, BOARD)):
            self.assertEqual((rc, json.loads(out), err, out.isascii(), out.count("\n")), (0, rep.sign(doc, seed), "apc_closure: sha256 %s\n" % sha(out), True, 1))
        (_, (x,)), = self.both([self.argv(line, [made[0][1].strip()], [made[1][1].strip()])])
        self.assertEqual((x["closure_authority"]["finding"], x["closure"]["closure_record_sha256"]), ("covered", sha(made[0][1])))
        for args in ((), ("closure",), ("closure", seeds[0]), ("act", seeds[0], fields[0]), ("closure", seeds[0], fields[1]), ("closed", seeds[0], fields[0]), ("closure", fields[0], fields[0]), ("closure", seeds[0], fields[0], "x"),
                     ("closure", seeds[0], fields[0], "--ml", seeds[1]), ("closure", seeds[0], self.f(c)), ("closure", seeds[0], self.f("[]")), ("closure", seeds[0], self.f("null")), ("closure", seeds[0], "absent")):
            rc, out, err = run(*args)
            self.assertEqual((rc, out, err.startswith("apc_closure: nothing signed: "), err.count("\n")), (64, "", True, 1), args)
        self.assertEqual((run("--help")[0], run("-h")[1].startswith("apc_closure.py: ")), (0, True))

    @unittest.skipUnless(J.ML_HERE, "no ML-DSA-65 in this Python (the package cryptography, 48 or later)")
    def test_two_signatures(self):
        line = decision([LOST])
        docs = closure(line, [LOST]), act()
        two = [one(rep.sign_two(d, s, m)) for d, s, m in zip(docs, (CLOSER, BOARD), (J.ML, J.ML2))]
        plain = [signed(d, s) for d, s in zip(docs, (CLOSER, BOARD))]
        mk = [self.f(rep.ml_dsa_public(s).hex() + "\n") for s in (J.ML, J.ML2)]
        cases = [(two, mk, "covered"), (two, [None, None], "covered"), ([plain[0], two[1]], mk, "no_closure_established"), ([two[0], plain[1]], mk, "not_signed_by_that_key"), (two, mk[::-1], "no_closure_established"),
                 (two, [mk[0], mk[0]], "not_signed_by_that_key")]
        commands = [self.argv(line, [c], [a]) + sum((["--closure" + n + "-ml-dsa-key", k] for n, k in zip(("", "-acts"), keys) if k), []) for (c, a), keys, _ in cases]
        got = self.both(commands) if J.ML_NODE else [(rc, [json.loads(out)]) for rc, out in map(self.python, commands)]
        self.assertEqual([x[1][0]["closure_authority"].get("reason", "covered") for x in got], [w for _, _, w in cases])
        with_c = self.argv(line, [two[0]])
        alone = [[*with_c[:3], "--closure-ml-dsa-key", mk[0]], [*with_c[:3], "--risk-ml-dsa-key", mk[0]], [*with_c, "--closure-acts-ml-dsa-key", mk[1]], [*with_c, "--risk-ml-dsa-key", mk[0]]]        # a good key without its records
        self.assertEqual([x[0] for x in self.both(alone)], [64] * 4)


@unittest.skipUnless(K.OPENSSL, "no openssl here")
class Stamps(Base):
    """(f): stamps by an authority made here with openssl; its clock is this computer's, so the times of the records move instead."""
    stamp = K.Stamps.stamp

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.t, cls.ca = cls.dir, K._make_ca(os.path.join(cls.dir, "ca"), "apc closure")

    def test_an_act_with_an_end(self):
        import apc_risk
        import time
        now = int(time.time())
        line = decision([LOST], evaluated_at=now - 1000)
        c = signed(closure(line, [LOST], closed=closed(at=now - 10)), CLOSER)
        late = signed(closure(line, [LOST], closed=closed(at=now + 3600)), CLOSER)
        pem, stamps = os.path.join(self.ca, "ca.pem"), {x: base64.b64encode(self.stamp(sha(x))).decode() for x in (c, late)}
        latest = apc_risk.stamps(self.f(stamps[c]), pem)[0][sha(c)]
        end = -(-latest // 10 ** 6)

        def ask(record, until, *lines):
            got = []
            argv = self.argv(line, [record], [signed(act(**{"from": 0, "until": until}), BOARD)])
            for more in ([], ["--closure-stamps", self.f("\n".join(lines)), "--tsa-ca", pem]):
                rc, out = self.python(argv + more)
                got.append((rc, [json.loads(out)]))
            self.assertEqual((self.rest(got[0]), got[0][1][0]["evidence_gap"]), (self.rest(got[1]), got[1][1][0]["evidence_gap"]))
            return [x[1][0]["closure_authority"].get("acts", [{"does_not_cover": x[1][0]["closure_authority"].get("reason", "covered")}])[0]["does_not_cover"] for x in got], got[1][1][0]["closure"]
        word = ["the_time_is_the_closer_s_word"]
        self.assertEqual(ask(c, end, stamps[c])[0], [word, "covered"])
        self.assertEqual(ask(c, end - 1, stamps[c])[0], [word, word])                         # stamped after the end: written before it only by the word of who closes
        self.assertEqual(ask(c, end, stamps[late])[0], [word, word])                          # a stamp of another closure
        self.assertEqual(ask(c, end, "!")[0], [word, word])
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            ad.main(["x", *self.argv(line, [c])[1:], "--closure-stamps", self.f("!"), "--tsa-ca", pem])
        self.assertRegex(err.getvalue(), r"\Aapc_decisions: --closure-stamps: line 1: .*; no verdict depends on it\n\Z")
        self.assertEqual(ask(c, None, "!")[0], ["covered", "covered"])
        self.assertEqual(ask(c, now - 11, stamps[c])[0], [["the_time", *word]] * 2)
        found, got = ask(late, None, stamps[late])                                         # it existed an hour before the time it states
        self.assertEqual((found, got["contradictions"]), (["covered", "the_closure_is_contradicted"], ["closed_after_its_own_time_stamp"]))
        r, given = json.loads(line)["report"], ([(json.loads(c)["report"], True, sha(c))], [])
        for micros, state in ((0, "closed"), (-1, "contradicted")):                         # a stamp of the very second that the closure states is not before it
            stamped = {sha(c): json.loads(c)["report"]["closed"]["at"] * 10 ** 6 + micros}
            self.assertEqual(ac.beside(r, sha(line), True, given, stamped=stamped)["closure"]["state"], state, micros)


if __name__ == "__main__":
    unittest.main()
