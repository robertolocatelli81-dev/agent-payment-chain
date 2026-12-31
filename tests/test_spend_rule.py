"""SPEC 32.34 (a) to (c), 32.36 and 32.37: apc_spend.py against a second reading of the same tables, written here from the SPEC and sharing nothing with the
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
    """The tables of SPEC 32.34, 32.36 and 32.37, one transaction and one token of one account at a time.
    -> (verdict, reason, also, figures, rows); a row is (transaction, account, token, units, cents, settled_at, state, over, reasons, total_so_far)."""
    def inside(t):
        return t >= START and (c["exp"] is None or t <= c["exp"])

    named = c["accounts"]
    places = [(w, a) for w in sorted(named) for a in (ONE, TWO)]
    said = {p: [s for s in c["statements"] if (s["account"], s["asset"]) == p] for p in places}

    def name(p):
        return p[1] if len(named) == 1 else "%s:%s:%s" % (S.NET, *p)

    def few(p):
        return len({s["source"] for s in said[p]}) < 2

    def differ(p):
        same = [(s["from"], s["to"], s["opening"], s["split"], list(s["rows"].items())) for s in said[p]]
        return any(x != same[0] for x in same)
    why = {p: "needs_the_statements_of_two_nodes:" + name(p) if few(p) else "the_nodes_disagree:" + name(p) if differ(p) else None for p in places}

    def word(p, tx):
        """what the statements of a token of an account, together, say of tx: 'none', 'unsure' or the (time, change) they agree on"""
        told = [s["rows"].get(tx) for s in said[p]]
        return "unsure" if few(p) or any(x != told[0] for x in told) else told[0] or "none"
    rows, received, lists = [], [], {k: set() for k in ("unseen", "ghosts", "lost", "after", "late", "tokens", "accounts", "other")}
    for p in places:
        for tx in sorted({tx for s in said[p] for tx in s["rows"]}):
            w, mine = word(p, tx), c["shown"].get(tx, ((None, None), 0))[0] == p
            if w == "unsure":
                if not mine and any(tx in s["rows"] and s["rows"][tx][1] < 0 and s["rows"][tx][0] >= START for s in said[p]):
                    rows.append((tx, *p, None, None, None, "not_agreed", [], [why[p]], None))
            elif w[1] > 0 and w[0] >= START:
                received.append((w[0], tx, *p, w[1]))
            elif w[1] < 0 and not mine and inside(w[0]):
                if tx not in c["shown"]:
                    lists["unseen"].add(tx)
                    rows.append((tx, *p, -w[1], None, w[0], "not_shown", [], ["payments_not_shown"], None))
                else:
                    lists["tokens" if c["shown"][tx][0][0] == p[0] else "accounts"].add(tx)
            elif w[1] < 0 and not mine and w[0] >= START:
                lists["late"].add(tx)
                rows.append((tx, *p, -w[1], None, w[0], "after_the_mandate", [], ["the_account_paid_after_the_mandate"], None))
    counted, left = [], []
    for tx, (p, cents) in c["shown"].items():
        w = word(p, tx)
        if w == "none" or (w == "unsure" and not few(p) and not any(tx in s["rows"] for s in said[p])):
            kind, reason = "ghosts", "no_node_reports_a_payment_shown"
        elif w == "unsure":
            kind, reason = None, why[p]
        elif w[1] > 0 or w[0] < START:
            kind, reason = "lost", "a_payment_is_not_in_the_statement_within_the_mandate"
        elif not inside(w[0]):
            kind, reason = "after", "a_payment_settled_after_the_mandate"
        elif -w[1] != cents * 10 ** 4:
            kind, reason = "other", "the_statement_moves_another_amount"
        else:
            counted.append((w[0], tx, p, cents))
            continue
        lists[kind or "lost"] |= {tx} if kind else set()
        left.append(tx)
        rows.append((tx, *p, cents * 10 ** 4, cents, w[0] if isinstance(w, tuple) else None, "not_counted", [], [reason], None))
    counted.sort()
    low, high = {"minor": (c["cap"], c["cap"]), "major": (c["cap"] * 100,) * 2, None: (c["cap"], c["cap"] * 100)}[c["unit"]]
    past, stale = set(), []
    for i, (t, tx, p, cents) in enumerate(counted):
        total = sum(x[3] for x in counted[:i + 1])
        over = {"used_more_than_once": c["again"] is None and i > 0, "max_occurrences": c["again"] is not None and c["again"][1] is not None and i + 1 > c["again"][1],
                "too_soon_for_the_frequency": c["again"] is not None and c["again"][0] == "DAILY" and i > 0 and t - counted[i - 1][0] < DAY, "budget": total > high}
        over = [k for k in over if over[k]]
        past |= set(over)
        stale += ["mandate_status_too_old:" + tx] * (tx in c["old"])
        rows.append((tx, *p, cents * 10 ** 4, cents, t, "counted", over, ["mandate_status_too_old"] * (tx in c["old"]) + ["budget_unit_ambiguous"] * (low < total <= high), total))
    total = sum(x[3] for x in counted)
    over = [k for k in ("used_more_than_once", "max_occurrences", "too_soon_for_the_frequency", "budget") if k in past]
    gaps = ["the_mandate_can_name_an_account_not_shown"] * c["hides"] + ["a_statement_starts_after_the_mandate"] * any(s["from"] > START for s in c["statements"]) + \
        [why[p] for p in places if why[p]] + [k + ":" + ",".join(sorted(lists[x])) for k, x in (
            ("payments_not_shown", "unseen"), ("no_node_reports_a_payment_shown", "ghosts"), ("a_payment_is_not_in_the_statement_within_the_mandate", "lost"),
            ("a_payment_settled_after_the_mandate", "after"), ("the_account_paid_after_the_mandate", "late"), ("one_transaction_pays_in_two_tokens", "tokens"),
            ("one_transaction_pays_from_two_accounts", "accounts"), ("the_statement_moves_another_amount", "other")) if lists[x]] + stale + \
        ["recurrence_frequency_unknown"] * (c["again"] is not None and c["again"][0] == "SOMETIMES") + ["budget_unit_ambiguous"] * (low < total <= high)
    sources = {s["source"] for s in c["statements"]}
    if not c["asked"]:
        gaps.append("the_nodes_asked_are_not_declared")
    else:
        gaps += ["a_statement_of_a_node_not_declared:" + n for n in sorted(sources) if n not in c["asked"]]
        gaps += ["a_node_asked_gives_no_statement:%s:%s" % (n, name(p)) for p in places for n in sorted(c["asked"]) if n not in {s["source"] for s in said[p]}]
    paid = {p: sum(x[3] for x in counted if x[2] == p) * 10 ** 4 for p in places}
    came = {p: sum(x[4] for x in received if x[2:4] == p) for p in places}
    figures = {"nodes_asked": sorted(c["asked"]), "payments": len(counted), "total": total, "not_counted": sorted(left), "received": sorted(received),
               "by_token": [(*p, paid[p], came[p], paid[p] - came[p]) for p in places],
               "as_of": min(s["to"] for s in c["statements"]) if c["statements"] else None}
    rows.sort(key=lambda r: (r[5] is None, r[5] or 0, r[0], r[2], r[1]))
    if over:
        return "mandate_exceeded", over[0], over[1:] + gaps, figures, rows
    if gaps:
        return "not_established", gaps[0], gaps[1:], figures, rows
    return "mandate_respected", None, [], dict(figures, final=c["exp"] is not None and figures["as_of"] > c["exp"]), rows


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
        cons = [S.RANGE, {"type": "payment.budget", "currency": "USD", "max": c["cap"]},
                dict(self.terms.only, allowed=[dict(self.terms.inst, id="%s:%s" % (S.NET, w)) for w in c["accounts"]])]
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
        return {"format": "apc-spend-statement/1", "source": s["source"], "network": S.NET, "asset": s["asset"], "account": s["account"],
                "from_time": s["from"], "to_time": s["to"], "accounts": [
                    {"address": "%s-%d" % (s["account"], i), "opening": s["opening"], "closing": s["opening"] + sum(m["change"] for m in p), "movements": p}
                    for i, p in enumerate(parts)]}

    def run_program(self, c, more=()):
        docs = list(more)
        for tx, ((who, asset), _) in c["shown"].items():
            d = self.docs[tx]                       # the member `mandate` stays the same object: its reading is kept
            pp = d["payment_payload"]
            auth = dict(pp["payload"]["authorization"], **{"from": who})
            docs.append(dict(d, payment_payload=dict(pp, accepted=dict(pp["accepted"], asset=asset), payload=dict(pp["payload"], authorization=auth))))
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
        accounts = [self.terms.payer] + ["0x" + "ab" * 20] * (r.random() < 0.3)
        ledger, shown = {(w, a): {} for w in sorted(accounts) for a in (ONE, TWO)}, {}
        for tx in r.sample(sorted(self.docs), r.randint(1, 5)):
            a = (r.choice(accounts), r.choice((ONE, ONE, ONE, TWO)))
            t = min(when(r.random() < 0.04), end + 1)
            ledger[a][tx] = (t, -self.cents[tx] * 10 ** 4)
            if r.random() < 0.88 or not shown:
                shown[tx] = (a, self.cents[tx])
        for i in range(r.choice((0, 0, 0, 1, 2))):
            ledger[r.choice(sorted(ledger))]["0x%064x" % (10 ** 6 + i)] = (when(r.random() < 0.6), r.choice((-5, 5, 7 * 10 ** 6)))
        spent = [self.cents[tx] for tx in shown]
        near = sum(r.sample(spent, r.randint(max(1, len(spent) - 1), len(spent))))
        unit = r.choice(("minor", "minor", "major", None))
        cap = near + r.choice((-1, 0, 0, 1, 1)) if unit == "minor" else r.choice((near // 100 + r.choice((-1, 0, 0, 1)), near + r.choice((-1, 0, 1))))
        n = len(spent)
        again = r.choice((None, ("ON_DEMAND", None), ("ON_DEMAND", None), ("ON_DEMAND", None), ("ON_DEMAND", max(1, n + r.choice((-1, 0, 1)))), ("DAILY", None)))
        nodes, frm, to = r.choice((2, 2, 3)), r.choice((START, START - 1, START - 50)), r.choice((end, end + 1, end + 60))
        sts = []
        for a in ledger:
            rows = {tx: x for tx, x in sorted(ledger[a].items(), key=lambda y: y[1][0]) if frm <= x[0] <= to}
            split = r.randint(0, len(rows))
            sts += [{"source": "n%d" % i, "account": a[0], "asset": a[1], "from": frm, "to": to, "opening": 10 ** 12, "split": split, "rows": dict(rows)} for i in range(nodes)]
        return {"exp": exp, "cap": max(cap, 0), "unit": unit, "again": again, "shown": shown, "accounts": accounts, "statements": sts, "asked": ["n%d" % i for i in range(nodes)], "hides": False, "old": set()}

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
        verdict, reason, also, figures, rows = reading(c)
        self.assertEqual((got["verdict"], got.get("reason"), got["also"]), (verdict, reason, also), (got, c))
        mine = {k: got.get(k) for k in figures}
        mine["received"] = [(x["time"], x["transaction"], x["account"], x["asset"], x["units"]) for x in got["received"]]
        mine["by_token"] = [tuple(x[k] for k in ("account", "asset", "paid", "received", "net")) for x in got["by_token"]]
        self.assertEqual(mine, figures, c)
        self.assertEqual([tuple(x[k] for k in ("transaction", "account", "asset", "units", "amount", "settled_at", "state", "over", "reasons", "total_so_far"))
                          for x in got["by_payment"]], rows, c)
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
                        if (x["account"], x["asset"]) == (s["account"], s["asset"]):
                            x.update({k: copy.deepcopy(v) for k, v in s.items() if k != "source"})
            if r.random() < 0.06:
                c["statements"].pop(r.randrange(len(c["statements"])))
            if r.random() < 0.04:
                r.choice(c["statements"])["source"] = "n0"
            if r.random() < 0.05:
                tx = r.choice(sorted(c["shown"]))
                p, cents = c["shown"][tx]                                       # the bundle names the other token, or the other account
                c["shown"][tx] = (r.choice([x for x in ((w, a) for w in c["accounts"] for a in (ONE, TWO)) if x != p]), cents)
            if r.random() < 0.1:                                                    # no declaration, a node that is silent, one that is not declared
                c["asked"] = r.choice(([], c["asked"] + ["n9"], c["asked"][:-1]))
            c["hides"] = r.random() < 0.03
            c["old"] = {tx for tx in c["shown"] if r.random() < 0.03}
            if c["again"] is not None and r.random() < 0.04:
                c["again"] = ("SOMETIMES", c["again"][1])
            got = self.check(c)
            names = {(got["verdict"], x.split(":")[0]) for x in [got.get("reason") or ""] + got["also"]}
            for k in names | {(got["verdict"], got.get("reason"), "disputed" if (got["verdict"], "the_nodes_disagree") in names else "alone" if not got["also"] else "more")} | {
                    ("row", x["state"]) for x in got["by_payment"]}:
                seen[k] = seen.get(k, 0) + 1
        # the bench reaches every verdict, every breach alone and with a dispute, every gap of the tables read again here and every state of a row
        # of 32.37 but `cannot_be_used` (a bundle not read here); `held` and `not_paid` (32.48) are in tests/test_spend.py
        gaps = ("the_nodes_disagree", "payments_not_shown", "no_node_reports_a_payment_shown", "the_nodes_asked_are_not_declared", "a_statement_of_a_node_not_declared",
                "a_node_asked_gives_no_statement", "needs_the_statements_of_two_nodes", "the_account_paid_after_the_mandate", "a_statement_starts_after_the_mandate",
                "a_payment_is_not_in_the_statement_within_the_mandate", "a_payment_settled_after_the_mandate", "the_statement_moves_another_amount", "budget_unit_ambiguous",
                "one_transaction_pays_in_two_tokens", "one_transaction_pays_from_two_accounts", "mandate_status_too_old", "the_mandate_can_name_an_account_not_shown",
                "recurrence_frequency_unknown")
        for k in [("mandate_respected", "")] + [("mandate_exceeded", w, g) for w in ("budget", "used_more_than_once", "max_occurrences", "too_soon_for_the_frequency")
                                                for g in ("alone", "disputed")] + [(v, g) for g in gaps for v in ("mandate_exceeded", "not_established")] + [
                ("row", x) for x in ("counted", "not_counted", "not_shown", "after_the_mandate", "not_agreed")]:
            self.assertGreater(seen.get(k, 0), 0, k)
        if os.environ.get("APC_SPEND_CASES"):
            print(json.dumps({" / ".join(x or "" for x in k): v for k, v in sorted(seen.items(), key=str)}, indent=1))

    def test_what_one_node_can_do_and_what_leaving_out_can_do(self):
        """SPEC 32.34 (c), said of the program alone, without the second reading."""
        r, seen = random.Random(3501), {}
        for _ in range(CASES):
            c = self.honest(r)
            whole = self.run_program(c)
            true = whole["verdict"]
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
            rows, given = whole["by_payment"], [x for x in whole["by_payment"] if x["state"] in ("counted", "not_counted", "cannot_be_used")]     # SPEC 32.37
            done = [x for x in rows if x["state"] == "counted"]
            self.assertEqual(sorted(x["transaction"] for x in given), sorted(c["shown"]))
            self.assertEqual((len(done), done[-1]["total_so_far"] if done else 0), (whole["payments"], whole["total"]))
            self.assertEqual({w for x in rows for w in x["over"]}, {w for w in [whole.get("reason")] + whole["also"] if w in sp.LIMITS})
            dry = copy.deepcopy(c)                                               # what comes in changes no verdict, no total and no reason
            for s in dry["statements"]:
                s["rows"] = {tx: x for tx, x in s["rows"].items() if x[1] < 0}
                s["split"] = 0
            less = self.run_program(dry)
            self.assertEqual([less.get(k) for k in ("verdict", "reason", "also", "total", "by_payment")], [whole.get(k) for k in ("verdict", "reason", "also", "total", "by_payment")])
            past = whole["verdict"] == "mandate_exceeded"
            junk = self.run_program(c, more=[{"bundle_version": "apc-0.1"}])     # what cannot be used never passes, and hides no limit that is past
            self.assertEqual((junk["verdict"], junk["reason"], junk["total"]), ("mandate_exceeded", whole["reason"], whole["total"]) if past else ("not_established", "not_a_payment_with_a_mandate", whole["total"]))
            self.assertEqual(junk["also"], ["not_a_payment_with_a_mandate"] + whole["also"] if past else [x for x in [whole.get("reason")] + whole["also"] if x])
            seen[true, got] = seen.get((true, got), 0) + 1
        for k in (("mandate_exceeded", "mandate_exceeded"), ("mandate_exceeded", "not_established"), ("mandate_respected", "not_established")):
            self.assertGreater(seen.get(k, 0), 0, seen)
        if os.environ.get("APC_SPEND_CASES"):
            print({" -> ".join(k): v for k, v in sorted(seen.items())})


if __name__ == "__main__":
    unittest.main()
