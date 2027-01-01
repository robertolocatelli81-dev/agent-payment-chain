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
CASES = int(os.environ.get("APC_CLOSURE_CASES") or 300)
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


def mandate(read="all", **change):
    return dict({"document": "Delegation of powers", "version": "3", "sha256": H, "read": read, "sections": ["1", "2"] if read == "part" else []}, **change)


def act(**change):
    return dict({"format": ac.ACT, "issued_by": who(5), "act": "Delegation 7", "may_accept": dict(who(4), public_key=KEY_C), "mandate": mandate(), "outcomes": ["source_not_reached"], "excludes": [], "decisions": "any", "from": NOW, "until": None}, **change)


def out(outcome="source_not_reached", clause="Accepting this risk is excluded."):
    return {"outcome": outcome, "clause": clause}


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

    def test_the_three_cases(self):
        """FG-TIDA/use-cases 92, veritaschain, 2026-12-31 09:32 UTC: the source not reached and the closure are the same bytes; only the act differs.
        C, asked for on 2026-12-31 23:47 UTC and 2027-01-01 00:19 UTC: an exclusion is a finding of its own, with the clause as written.
        B2, 2027-01-01 02:58 UTC: the version and the sections read are in the answer, and a copy that is not whole is not a silent mandate."""
        files = {n: os.path.join(FIXTURES, n) for n in ("decision.jsonl", "closure.jsonl", "act_a.jsonl", "act_b.jsonl", "act_c.jsonl", "act_b2.jsonl")}
        keys = {}
        for n in ("guard", "closer", "board"):
            with open(os.path.join(FIXTURES, n + "_key.txt"), encoding="ascii") as fh:
                keys[n] = fh.read().strip()
        first = ["decisions", keys["guard"], files["decision.jsonl"]]
        closed = [*first, "--closure", files["closure.jsonl"], "--closure-key", keys["closer"]]
        alone, none, a, b, x3, b2 = self.both([first, closed] + [[*closed, "--closure-acts", files[n], "--closure-acts-key", keys["board"]] for n in ("act_a.jsonl", "act_b.jsonl", "act_c.jsonl", "act_b2.jsonl")])
        self.assertEqual([self.rest(x) for x in (none, a, b, x3, b2)], [self.rest(alone)] * 5)
        self.assertEqual(alone[0], 0)
        (alone,), (none,), (a,), (b,), (x3,), (b2,) = (x[1] for x in (alone, none, a, b, x3, b2))
        self.assertEqual([{k for k in a if a[k] != x[k]} for x in (b, x3, b2)], [{"closure_authority"}] * 3)
        self.assertEqual([x["evidence_gap"] for x in (none, a, b, x3, b2)], [alone["evidence_gap"]] * 5)
        self.assertEqual((a["evidence_gap"]["state"], [e["outcome"] for e in a["evidence_gap"]["unresolved"]], a["closure"]["state"]), ("open", ["source_not_reached"], "closed"))
        self.assertEqual((alone["closure"], none["closure_authority"]), ({"state": NO, "reason": "no_closure_record_given"}, {"finding": NO, "reason": "no_act_given"}))
        self.assertEqual((a["closure_authority"]["finding"], b["closure_authority"]["reason"], b["closure_authority"]["acts"][0]["does_not_cover"]), ("covered", "no_act_covers_it", ["the_outcome:source_not_reached"]))
        acts = {k: json.loads(self.read("act_%s.jsonl" % k))["report"] for k in ("a", "b", "c", "b2")}
        self.assertEqual([{k for k in acts["b"] if acts["b"][k] != acts[x][k]} for x in ("a", "c", "b2")], [{"act", "mandate", "outcomes"}, {"act", "mandate", "excludes"}, {"mandate"}])
        texts = {}
        for k, x in acts.items():                                      # the mandates are there, and say what the acts say of them
            m = x["mandate"]
            with open(os.path.join(FIXTURES, "mandate_%s.txt" % k), "rb") as fh:
                t = fh.read()
            texts[k] = t.decode("ascii")
            self.assertEqual((hashlib.sha256(t).hexdigest(), m["sections"]), (m["sha256"], re.findall("^[1-9] .*$", texts[k], re.M)))
            self.assertEqual((m["read"], "could not be reached" in texts[k]), ("part" if k == "b2" else "all", k in "ac"))
        self.assertTrue(texts["b"].startswith(texts["b2"].split("[The copy ends here")[0]))
        self.assertIn(acts["c"]["excludes"][0]["clause"], texts["c"])
        self.assertEqual([(x["closure_authority"]["finding"], x["closure_authority"]["reason"], x["closure_authority"].get("not_read_whole"), x["closure_authority"]["acts"][0]["mandate"]) for x in (b, b2)],
                         [(NO, "no_act_covers_it", None, acts["b"]["mandate"]), (NO, "a_mandate_was_not_read_whole", [sha(self.read("act_b2.jsonl"))], acts["b2"]["mandate"])])
        found = x3["closure_authority"]
        self.assertEqual((found["finding"], found["excluded_by"]), ("excluded", [{"act_record_sha256": sha(self.read("act_c.jsonl")), "act": acts["c"]["act"], "issued_by": acts["c"]["issued_by"], "exclusions": acts["c"]["excludes"]}]))
        self.assertIn("\n> %s\n" % acts["c"]["excludes"][0]["clause"], self.read("README.md"))
        for answer, case in ((a, "a"), (b, "b"), (x3, "c"), (b2, "b2")):                  # what is written for a reader who runs nothing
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
        self.assertEqual([len(x.splitlines()) for x in texts], [1] * 6)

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
            self.assertEqual(got, {"finding": NO, "reason": "no_act_covers_it", "acts": [{"act_record_sha256": sha(line_a), "mandate": mandate(), "does_not_cover": list(names)}], "does_not_show": ac.READ_DOES_NOT_SHOW} if names else
                             {"finding": "covered", "act_record_sha256": sha(line_a), "act": "Delegation 7", "issued_by": who(5), "acts": [{"act_record_sha256": sha(line_a), "mandate": mandate(), "does_not_cover": []}], "does_not_show": ac.ACT_DOES_NOT_SHOW})
        half = [signed(dict(fine, outcomes=[o]), BOARD) for o in ("not_checked", "source_not_reached")]
        twice = signed(dict(fine, act="Delegation 8"), BOARD)
        (_, (x,)), (_, (y,)), (_, (z,)) = self.both([self.argv(line, c, a) for a in (half, [*half, twice, acts[0]], [signed(dict(fine, until=NOW + 99), BOARD)])])
        self.assertEqual([len(x["closure_authority"]["acts"]), y["closure_authority"]["act"]], [2, "Delegation 8"])
        self.assertEqual(z["closure_authority"]["acts"][0]["does_not_cover"], ["the_time", "the_time_is_the_closer_s_word"])
        edge = [signed(dict(fine, **{"from": NOW + 100}), BOARD), signed(dict(fine, until=NOW + 100), BOARD)]                          # both ends are included
        self.assertEqual([x[1][0]["closure_authority"].get("acts", [{"does_not_cover": []}])[0]["does_not_cover"] for x in self.both([self.argv(line, c, [a]) for a in edge])], [[], ["the_time_is_the_closer_s_word"]])

    WORD = "the_time_is_the_closer_s_word"
    SPOILED = {"the_key": {"may_accept": dict(who(4), public_key=KEY_O)}, "the_decision": {"decisions": [H]}, "the_time": {"from": NOW + 101}, WORD: {"until": NOW + 200}}

    def expected(self, acts, kinds):
        """SPEC 32.63 (e) written again, one outcome at a time: acts is [(what each says of each outcome, its defects, its line)]; what stands in the answer, but for the sentences."""
        takes = lambda says, o: "accepts" in says.get(o, "") or says.get(o) == "both"       # noqa: E731
        bars = lambda says, o: says.get(o) in ("excludes", "both")       # noqa: E731
        by = lambda line: {"act_record_sha256": sha(line), "act": json.loads(line)["report"]["act"], "issued_by": who(5)}       # noqa: E731
        listed = lambda says: [out(o, "No %s." % o) for o in says if bars(says, o) and o in kinds]       # noqa: E731
        want = {"excluded_by": [dict(by(x), exclusions=listed(s)) for s, d, x in acts if listed(s) and not d],
                "not_shown_to_exclude": [dict(by(x), exclusions=listed(s), does_not_apply=list(d)) for s, d, x in acts if listed(s) and d],
                "accepted_by": [dict(by(x), outcomes=[o for o in kinds if takes(s, o)]) for s, d, x in acts if not d and any(takes(s, o) for o in kinds)],
                "not_read_whole": [sha(x) for s, _, x in acts if s.get("read", "all") != "all"],
                "acts": [{"act_record_sha256": sha(x), "mandate": mandate(s.get("read", "all")), "does_not_cover": [k for k in d if k == "the_key"] + ["the_outcome:" + o for o in kinds if not takes(s, o)] + [k for k in d if k != "the_key"]} for s, d, x in acts]}
        barred = {o for o in kinds for s, d, _ in acts if not d and bars(s, o)}
        perhaps = {o for o in kinds for s, d, _ in acts if d and set(d) <= {self.WORD, "the_time"} and bars(s, o)}         # "the_time" here is before `from`, and no stamp is given
        contested = {o for o in barred if any(not d and takes(s, o) for s, d, _ in acts)}
        full = [x for s, d, x in acts if not d and all(takes(s, o) for o in kinds)]
        if barred:
            want["finding"] = "excluded" if barred - contested else "conflicting"
        elif perhaps:
            want.update(finding=NO, reason="the_time_of_an_exclusion_is_not_proven")
        else:
            del want["accepted_by"]
            if full:
                want.update(by(full[0]), finding="covered")
            else:
                want.update(finding=NO, reason="a_mandate_was_not_read_whole" if any(s.get("read", "all") != "all" and any(o not in s for o in kinds) for s, _, _ in acts) else "no_act_covers_it")
        return {k: v for k, v in want.items() if v != []}

    def check_acts(self, lost, sets, share=1):
        line = decision([READ, *lost])
        c, kinds = signed(closure(line, lost), CLOSER), sorted({e["outcome"] for e in lost})
        made, r = {}, random.Random(11)

        def one_act(says, defects):
            k = one([says, defects])
            if k not in made:
                a = act(act="Delegation %d" % len(made), mandate=mandate(says.get("read", "all")), outcomes=["failed"] + [o for o, x in says.items() if x in ("accepts", "both")], excludes=[out(o, "No %s." % o) for o, x in says.items() if x in ("excludes", "both")])
                for d in defects:
                    a.update(self.SPOILED[d])
                made[k] = signed(a, BOARD)
            return says, defects, made[k]
        cases, seen = [[one_act(*x) for x in s] for s in sets if r.random() < share], {}
        for acts, (rc, (x,)) in zip(cases, self.both([self.argv(line, [c], [a[2] for a in acts]) for acts in cases])):
            got, want = x["closure_authority"], self.expected(acts, kinds)
            self.assertEqual({k: v for k, v in got.items() if k != "does_not_show"}, want, [a[:2] for a in acts])
            self.assertEqual(got.get("does_not_show"), {"covered": ac.ACT_DOES_NOT_SHOW, NO: ac.READ_DOES_NOT_SHOW}.get(got["finding"], ac.EXCLUSION_DOES_NOT_SHOW) + (ac.NOT_READ if "not_read_whole" in want else ""))
            self.assertEqual((rc, x["verdict"], x["closure"]["state"], x["evidence_gap"]["state"]), (0, "allowed", "closed", "open"))
            if got["finding"] == "excluded":
                self.assertTrue(all(e["clause"] == "No %s." % e["outcome"] for a in got["excluded_by"] for e in a["exclusions"]))
            if not any(v in ("excludes", "both") for a in acts for v in a[0].values()):
                self.assertIn(got["finding"], ("covered", NO))                  # silence excludes nothing
                self.assertNotEqual(got.get("reason"), "the_time_of_an_exclusion_is_not_proven")
            k = got.get("reason") or got["finding"]
            seen[k] = seen.get(k, 0) + 1
        return seen

    def test_every_pair_of_acts_that_accept_exclude_or_say_nothing(self):
        """One act and two, in either order: each accepts the outcome, says nothing of it, excludes it or does both, with every set of defects."""
        says = [{}] + [{"source_not_reached": w} for w in ("accepts", "excludes", "both")]
        defects = [d for n in range(5) for d in itertools.combinations(self.SPOILED, n)]
        singles = [(s, d) for s in says for d in defects]
        seen = self.check_acts([LOST], [[x] for x in singles] + [[x, y] for x in singles for y in singles], 1 if os.environ.get("APC_CLOSURE_CASES") else .08)
        self.assertEqual(set(seen), {"covered", "excluded", "conflicting", "no_act_covers_it", "the_time_of_an_exclusion_is_not_proven"})
        self.assertGreater(min(seen.values()), 5)

    def test_exclusions_with_two_outcomes_unresolved(self):
        """Two unresolved outcomes and one that this decision has not, over one act and two: what is excluded and accepted is judged one outcome at a time."""
        lost, words = [LOST, dict(LOST, record="x", record_sha256=H, outcome="not_checked")], (None, "accepts", "excludes", "both")
        says = [{o: w for o, w in zip(("not_checked", "not_found", "source_not_reached"), (a, c, b)) if w} for a in words for b in words for c in (None, "excludes")]
        singles = [(s, d) for s in says for d in ((), (self.WORD,), ("the_time",))]
        seen = self.check_acts(lost, [[x] for x in singles] + [[x, y] for x in singles for y in singles], 1 if os.environ.get("APC_CLOSURE_CASES") else .04)
        self.assertEqual(len(seen), 5)

    def test_a_mandate_that_was_not_read_whole(self):
        """One act and two, each read whole, in part or not said, with no defect and with each one: silence is said only of what was read whole, and no finding but that of silence changes."""
        singles = [(dict(s, read=w), d) for s in ({}, *({"source_not_reached": x} for x in ("accepts", "excludes", "both"))) for w in ("all", "part", "not_stated") for d in ((), *((x,) for x in self.SPOILED))]
        seen = self.check_acts([LOST], [[x] for x in singles] + [[x, y] for x in singles for y in singles], 1 if os.environ.get("APC_CLOSURE_CASES") else .08)
        self.assertEqual(set(seen), {"covered", "excluded", "conflicting", "no_act_covers_it", "a_mandate_was_not_read_whole", "the_time_of_an_exclusion_is_not_proven"})
        self.assertGreater(min(seen.values()), 2)
        singles = [({o: w for o, w in (("not_checked", a), ("source_not_reached", b), ("read", r)) if w}, ()) for a in (None, "accepts", "excludes") for b in (None, "accepts", "excludes") for r in ("all", "part")]
        self.check_acts([LOST, dict(LOST, record="x", record_sha256=H, outcome="not_checked")], [[x] for x in singles] + [[x, y] for x in singles for y in singles], 1 if os.environ.get("APC_CLOSURE_CASES") else .3)

    def test_an_exclusion_of_another_closure(self):
        """What comes before the acts is said first, and an act under another key, for another role or outside the grammar excludes nothing."""
        line = decision([LOST])
        c, no, yes = closure(line, [LOST]), act(outcomes=[], excludes=[out()]), act()
        other = dict(who(4), role="another role", public_key=KEY_C)
        cases = [(c, [no], "excluded"), (c, [no, yes], "conflicting"), (c, [yes, no], "conflicting"), (dict(c, unresolved=[]), [no], "the_closure_is_contradicted"), (dict(c, residual=residual(decision="not_accepted")), [no], "what_stays_unknown_was_not_accepted"),
                 (dict(c, residual=residual(by=who(1))), [no], "who_accepted_is_not_who_closed"), (c, [dict(no, may_accept=other)], "no_act_names_who_closed"), (c, [dict(no, may_accept=other), yes], "covered"), (c, [(no, OTHER)], "not_signed_by_that_key"),
                 (c, [(no, OTHER), yes], "covered"), (c, [dict(no, excludes=[out("not_found")])], "no_act_covers_it"), (c, [dict(no, excludes=[out(clause="")])], "an_act_cannot_be_read"), (c, [dict(yes, excludes=[out()])], "conflicting")]
        for (_, _, want), (rc, (x,)) in zip(cases, self.both([self.argv(line, [signed(c, CLOSER)], [signed(*(a if isinstance(a, tuple) else (a, BOARD))) for a in acts]) for c, acts, _ in cases])):
            self.assertEqual((rc, x["closure_authority"].get("reason", x["closure_authority"]["finding"])), (0, want))
        (_, (x,)), = self.both([self.argv(decision([READ]), [signed(closure(decision([READ]), []), CLOSER)], [signed(no, BOARD)])])
        self.assertEqual(x["closure_authority"], {"finding": NO, "reason": "nothing_unresolved_to_accept"})
        for word in ac.WORDS[:2]:                                            # a word in the place of the entries can be excluded too
            line = decision(word)
            (_, (x,)), = self.both([self.argv(line, [signed(closure(line, word), CLOSER)], [signed(dict(no, excludes=[out(word)]), BOARD)])])
            self.assertEqual(x["closure_authority"]["finding"], "excluded")

    def test_an_act_left_aside_is_said(self):
        """An act that cannot be read, is under another key, or names the key of who closes with another role may hold an exclusion: said beside every finding, which stays the same."""
        line, no, role = decision([LOST]), act(outcomes=[], excludes=[out()]), dict(who(4), role="Head of payment risk 4")
        c, was = [signed(closure(line, [LOST]), CLOSER)], signed(no, BOARD)
        aside = {"an_act_cannot_be_read": ["{", signed(no, BOARD)[:-1], one(dict(rep.sign(1, BOARD), report=dict(no, more=1)))], "not_signed_by_that_key": [signed(no, OTHER), was.replace("Delegation 7", "Delegation 8")],
                 "the_key_under_another_role": [signed(dict(no, may_accept=dict(role, public_key=KEY_C)), BOARD), signed(dict(no, may_accept=dict(who(4), organisation="x", public_key=KEY_C)), BOARD)]}
        beside = [[], [signed(act(), BOARD)], [was], [signed(act(), BOARD), was], [signed(act(outcomes=["failed"]), BOARD)], [signed(dict(no, until=NOW + 200), BOARD)]]
        beside += [[signed(dict(no, may_accept=dict(who(1), public_key=KEY_O)), BOARD)]]            # for another role and another key: nothing to say
        cases = [(acts, names, [aside[n][i % len(aside[n])] for n in names]) for i, acts in enumerate(beside * 3) for k in range(4) for names in itertools.combinations(aside, k) if acts or names]
        got = [x[1][0]["closure_authority"] for x in self.both([self.argv(line, c, more + acts) for acts, _, more in cases])]
        plain = {one(acts): {k: v for k, v in x.items()} for (acts, names, _), x in zip(cases, got) if not names}
        for (acts, names, _), x in zip(cases, got):
            self.assertEqual(x.pop("acts_not_used", []), list(names))
            if acts:
                self.assertEqual(x, plain[one(acts)])
        self.assertEqual([x.get("reason", x["finding"]) for x in (plain[one(a)] for a in beside[1:])], ["covered", "excluded", "conflicting", "no_act_covers_it", "the_time_of_an_exclusion_is_not_proven", "no_act_names_who_closed"])

    def test_a_time_written_back(self):
        """Who closes states a time from before the act that excludes: without a stamp from before it, another act does not cover."""
        line, no = decision([LOST]), act(outcomes=[], excludes=[out()], **{"from": NOW + 50})
        c = signed(closure(line, [LOST], closed=closed(at=NOW + 49)), CLOSER)
        (_, (x,)), = self.both([self.argv(line, [c], [signed(act(), BOARD), signed(no, BOARD)])])
        found = x["closure_authority"]
        self.assertEqual((found["finding"], found["reason"], found["not_shown_to_exclude"][0]["does_not_apply"]), (NO, "the_time_of_an_exclusion_is_not_proven", ["the_time"]))
        gone = signed(act(outcomes=[], excludes=[out()], **{"from": NOW, "until": NOW + 48}), BOARD)                  # an `at` after the end of the act that excludes is taken as it is
        (_, (x,)), = self.both([self.argv(line, [c], [signed(act(), BOARD), gone])])
        self.assertEqual((x["closure_authority"]["finding"], x["closure_authority"]["not_shown_to_exclude"][0]["does_not_apply"]), ("covered", ["the_time", self.WORD]))
        r, records, acts = json.loads(line)["report"], ([(json.loads(c)["report"], True, sha(c))], []), ([(a, True, H) for a in (act(), no)], [])
        found = [ac.beside(r, sha(line), True, records, KEY_C, acts, KEY_B, {sha(c): (NOW + 50) * 10 ** 6 + micros})["closure_authority"] for micros in (0, 1)]
        self.assertEqual([x.get("reason", x["finding"]) for x in found], ["covered", "the_time_of_an_exclusion_is_not_proven"])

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
        good = {"closure": closure(line, [LOST], residual=residual(considered=[{"document": "a", "sha256": H}, {"document": "b", "sha256": "none"}])), "act": act(until=NOW + 9, mandate=mandate("part", sections=["1", "2"]), outcomes=["failed", "not_looked"], excludes=[out("not_found"), out("incomplete_or_conflicting")], decisions=[H, "cd" * 32])}
        text = lambda v: isinstance(v, str) and 0 < len(v) <= 300 and v.isprintable() and v == v.strip()       # noqa: E731
        whole = lambda v: type(v) is int and v >= 0       # noqa: E731
        digest = lambda v: isinstance(v, str) and bool(re.fullmatch("[0-9a-f]{64}", v))       # noqa: E731

        def right(kind, at, v):
            """Whether `v` can stand there, every other place as it was."""
            last = at[-1] if at else None
            if at in (("unresolved",), ("residual", "considered"), ("excludes",), ("outcomes",)) and v == []:
                return True
            if at == ("unresolved",) and v == "not_stated" or at in (("checked", "by"), ("reconciled", "responsible"), ("reconciled", "by"), ("escalation", "decision")) and v == "not_stated" or at == ("until",) and v is None:
                return True
            if last == "decisions" and isinstance(v, list):
                return bool(v) and all(map(digest, v)) and len(set(v)) == len(v)
            if at[:1] == ("unresolved",):
                return last in ("record", "source", "method", "verifier") and text(v) or last in ("payment_sha256", "time_token_sha256") and digest(v) or last == "observed_at" and whole(v)
            if at[:1] == ("mandate",):
                return last in ("document", "version", 0, 1) and text(v) and v != ("2" if last == 0 else "1" if last == 1 else None) or last == "sha256" and (digest(v) or v == "none") \
                    or last == "sections" and v in (["x"], [H])
            if last == "clause":
                return isinstance(v, str) and 0 < len(v) <= 2000 and v.isprintable() and v == v.strip()
            if at[:1] == ("excludes",):
                return last == "outcome" and v == "not_stated"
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
            + [(ac.read_act, dict(good["act"], **x)) for x in ({"outcomes": ["failed"] * 2}, {"outcomes": ["verified"]}, {"outcomes": "any"}, {"outcomes": [], "excludes": []}, {"excludes": [out("not_found")] * 2}, {"excludes": [out("not_found"), out("not_found", "x")]}, {"excludes": [out("verified")]}, {"excludes": [out("x")]}, {"excludes": [out([])]},
                                                                 {"excludes": [out(clause="x" * 2001)]}, {"excludes": [dict(out(), more=1)]}, {"excludes": [{"outcome": "not_found"}]}, {"excludes": ["not_found"]}, {"excludes": out()}, {"excludes": None},
                                                                 {"mandate": mandate(read="whole")}, {"mandate": mandate("part", sections=[])}, {"mandate": mandate("part", sections=["1", "1"])}, {"mandate": mandate("not_stated", sections=["1"])}, {"mandate": mandate(sections=[str(i) for i in range(65)])},
                                                                 {"mandate": mandate(sections="1")}, {"mandate": mandate(sections=[1])}, {"mandate": mandate(sections=None)}, {"mandate": mandate(version=None)}, {"mandate": mandate(more=1)}, {"mandate": "not_stated"}, {"mandate": None}, {"decisions": [H, H]}, {"decisions": []}, {"decisions": "all"}, {"until": NOW - 1}, {"from": -1}, {"format": ac.CLOSURE})]
        for reads, d in more:
            self.assertRaises(ValueError, reads, d)
        kinds = [(d, reads is ac.read_closure) for reads, d in more]
        said = self.both([self.argv(line, [one(dict(bare, report=d))]) if c else self.argv(line, [signed(closure(line, [LOST]), CLOSER)], [one(dict(bare, report=d))]) for d, c in kinds])
        self.assertEqual([x[1][0]["closure" if c else "closure_authority"] for x, (_, c) in zip(said, kinds)],
                         [{"state": NO, "reason": "a_closure_record_cannot_be_read"} if c else {"finding": NO, "reason": "an_act_cannot_be_read", "acts_not_used": ["an_act_cannot_be_read"]} for _, c in kinds])
        for d in (dict(good["closure"], unresolved=[dict(LOST, record=str(i)) for i in range(16)]), dict(good["closure"], escalation={"by": "not_stated", "decision": "not_stated"}), dict(good["closure"], escalation={"by": who(3), "decision": "not_stated"}),
                  dict(good["closure"], residual=residual(considered=[{"document": str(i), "sha256": H} for i in range(16)]))):
            ac.read_closure(d)
        for x in ({"until": NOW}, {"excludes": []}, {"outcomes": [], "excludes": [out(o, "\U0001f600" * 2000) for o in ac.OPEN]}, {"mandate": mandate("not_stated", sha256="none", version="not_stated")}):
            ac.read_act(dict(good["act"], **x))
        lost = [dict(LOST, record=str(i)) for i in range(16)]                                   # the most that each can hold, and an act that ends when it starts: both readers take them
        line = decision(lost)
        c = signed(closure(line, lost, residual=residual(considered=[{"document": str(i), "sha256": H} for i in range(16)])), CLOSER)
        (_, (x,)), (_, (y,)), (_, (z,)) = self.both([self.argv(line, [c], [a]) for a in (signed(act(until=NOW), BOARD), signed(act(outcomes=[], mandate=mandate(sections=[str(i) for i in range(64)]), excludes=[out(o, "\U0001f600" * 2000) for o in ac.OPEN]), BOARD),
                                                                            one({k: v for k, v in json.loads(signed(act(), BOARD)).items() if k != "report"} | {"report": {k: v for k, v in act().items() if k != "excludes"}}))])
        self.assertEqual((y["closure_authority"]["finding"], y["closure_authority"]["excluded_by"][0]["exclusions"], z["closure_authority"]["reason"]), ("excluded", [out(clause="\U0001f600" * 2000)], "an_act_cannot_be_read"))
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
            a = act(mandate=mandate(r.choice(["all", "all", "part", "not_stated"])), outcomes=r.sample(ac.OPEN, r.randint(4, 9)), excludes=[out(o) for o in r.sample(ac.OPEN, r.choice([0, 0, 2, 5, 9]))], until=r.choice([None, None, None, NOW + 200, NOW + 50]), decisions=r.choice(["any", "any", [sha(line)], [H]]))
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
        self.assertLessEqual({"covered", "excluded", "no_act_covers_it", "a_mandate_was_not_read_whole", "the_closure_is_contradicted", "no_closure_established", "not_signed_by_that_key"}, seen["closure_authority"])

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
            return [x[1][0]["closure_authority"].get("acts", [{"does_not_cover": x[1][0]["closure_authority"].get("reason", "covered")}])[0]["does_not_cover"] or "covered" for x in got], got[1][1][0]["closure"]
        word = ["the_time_is_the_closer_s_word"]
        no = signed(act(**{"from": 0, "until": end, "outcomes": [], "excludes": [out()]}), BOARD)       # an exclusion with an end: silent of its time without the stamp, excluded with it
        yes = signed(act(**{"from": 0}), BOARD)
        for acts, want in (([no], ["the_time_of_an_exclusion_is_not_proven", "excluded"]), ([no, yes], ["the_time_of_an_exclusion_is_not_proven", "conflicting"]), ([yes], ["covered"] * 2)):
            found = [json.loads(self.python(self.argv(line, [c], acts) + more)[1])["closure_authority"] for more in ([], ["--closure-stamps", self.f(stamps[c]), "--tsa-ca", pem])]
            self.assertEqual([x.get("reason", x["finding"]) for x in found], want)
            self.assertEqual([("accepted_by" in x, "not_shown_to_exclude" in x) for x in found], [(yes in acts and no in acts, no in acts), (yes in acts and no in acts, False)])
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
