"""SPEC 32.34 (a) to (c) and 32.36: apc_spend.py against a second reading of the same tables, written here from the SPEC and sharing nothing with the
program, on generated cases. APC_SPEND_CASES sets how many (1500 unless given); the seed is fixed, so a failure can be run again."""
import contextlib
import copy
import json
import os
import random
import unittest
from unittest import mock

from tests import test_spend as S          # skips with its reason when the pack or openssl is absent
from tests import test_mandate as T
import apc_spend as sp

CASES = int(os.environ.get("APC_SPEND_CASES", "1500"))
ONE, TWO = T.USDC.lower(), S.SECOND
DAY, START = 86400, T.NOW
AMOUNTS = (100, 200, 300, 400, 500, 700)        # cents; a token unit is 10**-6, so a cent is 10**4 units


def reading(c):
    """The tables of SPEC 32.34, one transaction and one token at a time. -> (verdict, reason, also, figures)"""
    def inside(t):
        return t >= START and (c["exp"] is None or t <= c["exp"])

    first, tokens, ghosts, unseen, late, lost, two, other, counted, received = [], [], set(), set(), set(), set(), set(), set(), {}, []
    if c["hides"]:
        first.append("the_mandate_can_name_an_account_not_shown")
    if any(s["from"] > START for s in c["statements"]):
        first.append("a_statement_starts_after_the_mandate")
    said = {a: [s for s in c["statements"] if s["asset"] == a] for a in (ONE, TWO)}

    def word(a, tx):
        """what the statements of token a, together, say of tx: 'few', 'none', 'dispute' or the (time, change) they agree on"""
        if len({s["source"] for s in said[a]}) < 2:
            return "few"
        told = [s["rows"].get(tx) for s in said[a]]
        return "none" if not any(told) else "dispute" if any(x != told[0] for x in told) else told[0]
    for a in (ONE, TWO):
        if len({s["source"] for s in said[a]}) < 2:
            tokens.append("needs_the_statements_of_two_nodes:" + a)
        elif any((s["from"], s["to"], s["opening"], s["split"], list(s["rows"].items())) !=
                 (said[a][0]["from"], said[a][0]["to"], said[a][0]["opening"], said[a][0]["split"], list(said[a][0]["rows"].items())) for s in said[a]):
            tokens.append("the_nodes_disagree:" + a)
        for tx in {tx for s in said[a] for tx in s["rows"]}:
            w, mine = word(a, tx), c["shown"].get(tx, (None,))[0] == a
            if isinstance(w, str):
                continue
            if w[1] > 0 and w[0] >= START:
                received.append((w[0], tx, a, w[1]))
            if w[1] < 0 and inside(w[0]) and tx not in c["shown"]:
                unseen.add(tx)
            if w[1] < 0 and inside(w[0]) and tx in c["shown"] and not mine:
                two.add(tx)
            if w[1] < 0 and c["exp"] is not None and w[0] > c["exp"] and not mine:
                late.add(tx)
    for tx, (a, cents) in c["shown"].items():
        w = word(a, tx)
        if w in ("few", "dispute"):
            continue
        elif w == "none":
            ghosts.add(tx)
        elif w[1] > 0 or not inside(w[0]):
            lost.add(tx)
        elif -w[1] != cents * 10 ** 4:
            other.add(tx)
        else:
            counted[tx] = (w[0], cents)
    total, times = sum(x[1] for x in counted.values()), sorted(x[0] for x in counted.values())
    low, high = {"minor": (c["cap"], c["cap"]), "major": (c["cap"] * 100,) * 2, None: (c["cap"], c["cap"] * 100)}[c["unit"]]
    over = []
    if c["again"] is None:
        over += ["used_more_than_once"] * (len(times) > 1)
    else:
        over += ["max_occurrences"] * (c["again"][1] is not None and len(times) > c["again"][1])
        over += ["too_soon_for_the_frequency"] * (c["again"][0] == "DAILY" and any(b - a < DAY for a, b in zip(times, times[1:])))
    over += ["budget"] * (total > high)
    gaps = first + tokens + [name + ":" + ",".join(sorted(txs)) for name, txs in (
        ("payments_not_shown", unseen), ("no_node_reports_a_payment_shown", ghosts), ("a_payment_is_not_in_the_statement_within_the_mandate", lost), ("the_account_paid_after_the_mandate", late),
        ("one_transaction_pays_in_two_tokens", two), ("the_statement_moves_another_amount", other)) if txs] + \
        ["mandate_status_too_old:" + tx for tx in sorted(counted, key=lambda t: (counted[t][0], t)) if tx in c["old"]] + \
        ["recurrence_frequency_unknown"] * (c["again"] is not None and c["again"][0] == "SOMETIMES") + \
        ["budget_unit_ambiguous"] * (low < total <= high)
    if not c["asked"]:
        gaps.append("the_nodes_asked_are_not_declared")
    else:
        gaps += ["a_statement_of_a_node_not_declared:" + n for n in sorted({s["source"] for s in c["statements"]}) if n not in c["asked"]]
        gaps += ["a_node_asked_gives_no_statement:%s:%s" % (n, a) for a in (ONE, TWO) for n in sorted(c["asked"]) if n not in [s["source"] for s in said[a]]]
    figures = {"nodes_asked": sorted(c["asked"]), "payments": len(times), "total": total, "not_counted": sorted(set(c["shown"]) - set(counted)), "received": sorted(received),
               "as_of": min(s["to"] for s in c["statements"]) if c["statements"] else None}
    if over:
        return "mandate_exceeded", over[0], gaps[0] if gaps else None, figures
    if gaps:
        return "not_established", gaps[0], None, None
    return "mandate_respected", None, None, dict(figures, final=c["exp"] is not None and figures["as_of"] > c["exp"])


class Rule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Six payments signed once, under one mandate; what the verifier and the pack say of them is kept, the terms are set case by case."""
        t = cls.terms = S.Terms("test_total_and_unit")
        t.setUp()
        cls.addClassCleanup(t.tearDown)
        o = t.opened([S.RANGE, S.budget(100), S.again(), t.only])
        cls.docs, cls.reports, cls.hops = {}, {}, {}
        mod = sp.apc_mandate._load()[0]
        for cents in AMOUNTS:
            d = t.pay(o, cents)
            tx = d["settlement"]["transaction"]
            rep = sp.apc_verify.verify_bundle(copy.deepcopy(d))
            m = rep["mandate"]
            cls.docs[tx], cls.reports[tx] = d, rep
            for name in (m["open"], m["closed"]):
                cls.hops[id(d["mandate"]), name] = sp.apc_guard._hop(mod, d["mandate"], name)
        cls.cents = dict(zip(cls.docs, AMOUNTS))

    @contextlib.contextmanager
    def terms_of(self, c):
        cons = [S.RANGE, {"type": "payment.budget", "currency": "USD", "max": c["cap"]}, self.terms.only]
        if c["again"] is not None:
            cons.append(S.again(*c["again"]))

        def hop(mod, member, name):
            content, key, ident = self.hops[id(member), name]
            return (dict(content, constraints=cons) if "constraints" in content else content), key, ident

        def report(doc):
            rep = self.reports[doc["settlement"]["transaction"]]
            return dict(rep, mandate=dict(rep["mandate"], time=dict(rep["mandate"]["time"], exp=c["exp"])))
        with mock.patch.object(sp.apc_guard, "_hop", hop), mock.patch.object(sp.apc_verify, "verify_bundle", report), \
                mock.patch.object(sp, "_hides_an_instrument", lambda *a: c["hides"]), \
                mock.patch.object(sp.apc_guard, "status_unknown", lambda mod, member, *a, **k: "mandate_status_too_old" if member in old else None):
            old = [self.docs[tx]["mandate"] for tx in c["old"]]
            yield

    def statement(self, s):
        moves = [{"transaction": tx, "time": t, "change": v} for tx, (t, v) in s["rows"].items()]
        parts = [moves[:s["split"]], moves[s["split"]:]] if s["split"] else [moves]
        return {"format": "apc-spend-statement/1", "source": s["source"], "network": S.NET, "asset": s["asset"], "account": self.terms.payer,
                "from_time": s["from"], "to_time": s["to"], "accounts": [
                    {"address": "%s-%d" % (self.terms.payer, i), "opening": s["opening"], "closing": s["opening"] + sum(m["change"] for m in p), "movements": p}
                    for i, p in enumerate(parts)]}

    def run_program(self, c):
        docs = []
        for tx, (asset, _) in c["shown"].items():
            d = self.docs[tx]
            if asset != d["payment_payload"]["accepted"]["asset"].lower():        # the member `mandate` stays the same object: its reading is kept
                d = dict(d, payment_payload=dict(d["payment_payload"], accepted=dict(d["payment_payload"]["accepted"], asset=asset)))
            docs.append(d)
        with self.terms_of(c):
            return sp.spend(docs, T.USER.jwk, [self.statement(s) for s in c["statements"]], c["unit"], asked=c["asked"])

    def honest(self, r):
        """A mandate, an account, and nodes that all say the same of it; everything in it true, not everything shown."""
        exp = r.choice((START + 3600, START + 3 * DAY, None))
        end = exp or START + 3 * DAY
        edge = (START - 1, START, START + 1, end - 1, end, end + 1)

        def when(outside=False):
            return r.choice(edge) if outside else r.choice((START, end, r.randint(START, end), START + DAY * r.randint(0, 3), START + DAY * r.randint(1, 2) - 1)) \
                if end > START + DAY else r.choice((START, end, r.randint(START, end)))
        ledger, shown = {ONE: {}, TWO: {}}, {}
        for tx in r.sample(sorted(self.docs), r.randint(1, 5)):
            a = r.choice((ONE, ONE, ONE, TWO))
            t = min(when(r.random() < 0.04), end + 1)
            ledger[a][tx] = (t, -self.cents[tx] * 10 ** 4)
            if r.random() < 0.88 or not shown:
                shown[tx] = (a, self.cents[tx])
        for i in range(r.choice((0, 0, 0, 1, 2))):
            ledger[r.choice((ONE, TWO))]["0x%064x" % (10 ** 6 + i)] = (when(r.random() < 0.6), r.choice((-5, 5, 7 * 10 ** 6)))
        spent = [self.cents[tx] for tx in shown]
        near = sum(r.sample(spent, r.randint(max(1, len(spent) - 1), len(spent))))
        unit = r.choice(("minor", "minor", "major", None))
        cap = near + r.choice((-1, 0, 0, 1, 1)) if unit == "minor" else r.choice((near // 100 + r.choice((-1, 0, 0, 1)), near + r.choice((-1, 0, 1))))
        n = len(spent)
        again = r.choice((None, ("ON_DEMAND", None), ("ON_DEMAND", None), ("ON_DEMAND", None), ("ON_DEMAND", max(1, n + r.choice((-1, 0, 1)))), ("DAILY", None)))
        nodes, frm, to = r.choice((2, 2, 3)), r.choice((START, START - 1, START - 50)), r.choice((end, end + 1, end + 60))
        sts = []
        for a in (ONE, TWO):
            rows = {tx: x for tx, x in sorted(ledger[a].items(), key=lambda y: y[1][0]) if frm <= x[0] <= to}
            split = r.randint(0, len(rows))
            sts += [{"source": "n%d" % i, "asset": a, "from": frm, "to": to, "opening": 10 ** 12, "split": split, "rows": dict(rows)} for i in range(nodes)]
        return {"exp": exp, "cap": max(cap, 0), "unit": unit, "again": again, "shown": shown, "statements": sts, "asked": ["n%d" % i for i in range(nodes)], "hides": False, "old": set()}

    def lie(self, r, s):
        """One change to what one node says (now and then none)."""
        rows = s["rows"]
        what = r.choice(("drop", "amount", "time", "invent", "sign", "from", "to", "opening", "split", "order", "all"))
        tx = r.choice(sorted(rows)) if rows else None
        if what == "invent":
            new = r.choice(sorted(self.docs) + ["0x" + "f" * 64])
            rows[new] = (r.randint(s["from"], s["to"]), -r.choice(AMOUNTS) * 10 ** 4)
        elif what == "from":
            s["from"] += r.choice((-1, 1))
        elif what == "to":
            s["to"] += r.choice((-1, 1))
        elif what == "opening":
            s["opening"] += 1
        elif what == "split":
            s["split"] = r.randint(0, len(rows))
        elif what == "all":
            rows.clear()
        elif what == "order":
            s["rows"] = dict(sorted(rows.items(), key=lambda y: y[0]))
        elif tx is not None:
            t, v = rows[tx]
            if what == "drop":
                del rows[tx]
            else:
                rows[tx] = {"amount": (t, v + r.choice((-10 ** 4, -1, 1, 10 ** 4)) or 1), "time": (t + r.choice((-1, 1, 3600)), v), "sign": (t, -v)}[what]
        s["rows"] = {k: x for k, x in s["rows"].items() if s["from"] <= x[0] <= s["to"] and x[1]}
        s["split"] = min(s["split"], len(s["rows"]))

    def check(self, c):
        got = self.run_program(c)
        verdict, reason, also, figures = reading(c)
        self.assertEqual((got["verdict"], got.get("reason"), got.get("also")), (verdict, reason, also), (got, c))
        if figures is not None:
            mine = {k: got.get(k) for k in figures}
            mine["not_counted"] = got.get("not_counted", [])
            mine["received"] = [(x["time"], x["transaction"], x["asset"], x["units"]) for x in got["received"]]
            self.assertEqual(mine, figures, c)
        return got

    def test_the_program_and_the_tables(self):
        r, seen = random.Random(3500), {}
        for _ in range(CASES):
            c = self.honest(r)
            for _ in range(r.choice((0, 0, 1, 1, 2, 3))):                       # any node, several at once: one tampered alike is enough to be believed
                s = r.choice(c["statements"])
                self.lie(r, s)
                if r.random() < 0.15:
                    for x in c["statements"]:
                        if x["asset"] == s["asset"]:
                            x.update({k: copy.deepcopy(v) for k, v in s.items() if k != "source"})
            if r.random() < 0.06:
                c["statements"].pop(r.randrange(len(c["statements"])))
            if r.random() < 0.04:
                r.choice(c["statements"])["source"] = "n0"
            if r.random() < 0.05:
                tx = r.choice(sorted(c["shown"]))
                c["shown"][tx] = (TWO if c["shown"][tx][0] == ONE else ONE, c["shown"][tx][1])      # the bundle names the other token
            if r.random() < 0.1:                                                    # no declaration, a node that is silent, one that is not declared
                c["asked"] = r.choice(([], c["asked"] + ["n9"], c["asked"][:-1]))
            c["hides"] = r.random() < 0.03
            c["old"] = {tx for tx in c["shown"] if r.random() < 0.03}
            if c["again"] is not None and r.random() < 0.04:
                c["again"] = ("SOMETIMES", c["again"][1])
            got = self.check(c)
            k = (got["verdict"], (got.get("reason") or "").split(":")[0], (got.get("also") or "").split(":")[0])
            seen[k] = seen.get(k, 0) + 1
        # the bench reaches every verdict, every breach alone and with a dispute, and every gap: not a pass on nothing
        for k in [("mandate_respected", "", "")] + [("mandate_exceeded", w, g) for w in ("budget", "used_more_than_once", "max_occurrences", "too_soon_for_the_frequency")
                                                    for g in ("", "the_nodes_disagree")] + [("not_established", w, "") for w in (
                "the_nodes_disagree", "payments_not_shown", "no_node_reports_a_payment_shown", "the_nodes_asked_are_not_declared", "a_statement_of_a_node_not_declared",
                "a_node_asked_gives_no_statement", "needs_the_statements_of_two_nodes", "the_account_paid_after_the_mandate", "a_statement_starts_after_the_mandate",
                "a_payment_is_not_in_the_statement_within_the_mandate", "the_statement_moves_another_amount", "budget_unit_ambiguous", "mandate_status_too_old",
                "the_mandate_can_name_an_account_not_shown", "recurrence_frequency_unknown")]:
            self.assertGreater(seen.get(k, 0), 0, (k, seen))
        if os.environ.get("APC_SPEND_CASES"):
            print(json.dumps({" / ".join(k): v for k, v in sorted(seen.items())}, indent=1))

    def test_what_one_node_can_do_and_what_leaving_out_can_do(self):
        """SPEC 32.34 (c), said of the program alone, without the second reading."""
        r, seen = random.Random(3501), {}
        for _ in range(CASES):
            c = self.honest(r)
            true = self.run_program(c)["verdict"]
            shuffled = dict(c, shown=dict(r.sample(sorted(c["shown"].items()), len(c["shown"]))), statements=r.sample(c["statements"], len(c["statements"])))
            self.assertEqual(self.run_program(shuffled), self.run_program(c))
            bad, who = copy.deepcopy(c), r.choice(sorted({s["source"] for s in c["statements"]}))
            for _ in range(r.randint(1, 3)):                                     # one node, in one token or in both
                for s in bad["statements"]:
                    if s["source"] == who and r.random() < 0.7:
                        self.lie(r, s)
            got = self.run_program(bad)["verdict"]
            self.assertIn(got, (true, "not_established"), (c, bad))
            changed = [s for s, x in zip(bad["statements"], c["statements"]) if self.statement(s) != self.statement(x)]
            if changed:
                self.assertNotEqual(got, "mandate_respected", bad)
            self.assertEqual(self.run_program(dict(bad, statements=r.sample(bad["statements"], len(bad["statements"]))))["verdict"], got)
            inside = {tx for s in c["statements"] for tx, x in s["rows"].items() if x[0] >= START and (c["exp"] is None or x[0] <= c["exp"])}
            for tx in inside & set(c["shown"]):                                  # a payment left out that the nodes know
                less = self.run_program(dict(c, shown={k: v for k, v in c["shown"].items() if k != tx})) if len(c["shown"]) > 1 else {"verdict": ""}
                self.assertNotEqual(less["verdict"], "mandate_respected", (tx, c))
            for i in range(len(c["statements"])):                                # a statement left out
                fewer = self.run_program(dict(c, statements=c["statements"][:i] + c["statements"][i + 1:]))["verdict"]
                self.assertIn(fewer, (true, "not_established"))
                self.assertNotEqual(fewer, "mandate_respected")                  # every node asked is named: none can fall silent (SPEC 32.36)
            silent = [s for s in bad["statements"] if s["source"] != who]
            self.assertNotEqual(self.run_program(dict(bad, statements=silent))["verdict"], "mandate_respected")      # the one that answered otherwise, left out
            seen[true, got] = seen.get((true, got), 0) + 1
        for k in (("mandate_exceeded", "mandate_exceeded"), ("mandate_exceeded", "not_established"), ("mandate_respected", "not_established")):
            self.assertGreater(seen.get(k, 0), 0, seen)
        if os.environ.get("APC_SPEND_CASES"):
            print({" -> ".join(k): v for k, v in sorted(seen.items())})


if __name__ == "__main__":
    unittest.main()
