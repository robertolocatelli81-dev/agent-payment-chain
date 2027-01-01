"""People, agents, blocks and nodes together: generated histories of one account, and four things that must hold in every one of them.

A history has one or two mandates (each signed by its own person for its own agent), up to five payments at different times, a stop of the
mandate or none, and one or two nodes, of which one may lie. The rule is written again here.

1. `mandate_respected` only when every debit of the account in the time of the mandate is shown, is of that mandate, and the total is in the cap.
2. A complete and honest history in the cap is `mandate_respected`.
3. Payments in order that two agreeing nodes report, over the cap, are `mandate_exceeded`, whatever else is in the history.
4. `mandate_exceeded` is never the work of another: a thief, a stranger or a node cannot bring it about.
"""
import collections
import copy
import os
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import test_spend as S

T, G, CAP = S.T, S.G, 30                           # the cap in dollars; a payment is 10
KINDS = ("ok", "wrong_agent", "other_person", "too_much", "other_payee", "before_the_signature", "after_the_end", "hidden", "shown_twice", "of_the_second_mandate")
BREACH = {"too_much", "other_payee"}                # broken by the agent the person named, under its own signature


class ManyHands(S.Terms):
    def history(self, r):
        people, agents = [T.USER, self.person], [T.AGENT, self.agent]
        stop = r.choice((None, None, "before", "not_seen", "old_list"))
        end = T.NOW + 3000
        cons = [S.RANGE, S.budget(CAP), S.again(), self.only]
        content = T.open_content(cons, exp=end)
        mine = G.names_a_list(content) if stop else T.issue(content)
        theirs = T.issue(T.open_content(cons, exp=end, cnf={"jwk": agents[1].jwk}), key=people[1])
        docs, debits, kinds = [], [], []
        plan = ["ok"] * r.randint(1, 5)
        for i in r.sample(range(len(plan)), min(len(plan), r.choice((0, 0, 1, 1, 2, 5)))):
            plan[i] = r.choice(KINDS)
        for i, kind in enumerate(plan):
            at = T.NOW + 100 + 50 * i
            o, person, agent = (theirs, people[1], agents[1]) if kind in ("other_person", "of_the_second_mandate") else (mine, people[0], agents[0])
            if kind == "wrong_agent":
                agent = agents[1]                   # a thief with the mandate in hand and a key the person did not name
            cents = 6000 if kind == "too_much" else 1000
            self.n += 1
            hop, chain = T.present(o, T.closed_content(cents, payment_instrument=self.inst), key=agent, nonce="h%d" % self.n)
            arts, keys = [("open_payment", o), ("closed_payment", hop)], {"open_payment": person.jwk, "closed_payment": agent.jwk}
            if stop and o is mine:
                issued = {"before": at - 90, "not_seen": at - 10, "old_list": at - 400}[stop]
                with mock.patch.object(T, "AGENT", agent):
                    pack = G.sealed_pack(o, hop, issued, int(stop == "before"))
            else:
                pack = T.pack(arts, keys)
            pay = T.payload("before any mandate %d" % self.n if kind == "before_the_signature" else chain, cents * 10000, **({"to": "0x" + "ab" * 20} if kind == "other_payee" else {}))
            tx = "0x%064x" % self.n
            d = {"bundle_version": "apc-0.1", "payment_payload": pay, "mandate": {"profile": S.am.PROFILE, "pack": pack, "chain": chain}, "settlement": {"transaction": tx}}
            debits.append((d, end + 50 if kind == "after_the_end" else at))
            docs += [d] * {"hidden": 0, "shown_twice": 2}.get(kind, 1)
            kinds.append(kind)
        sheets = [copy.deepcopy(x) for x in self.said(debits, start=T.NOW, end=end + 100)]
        node = r.choice(("agree", "agree", "agree", "one_lies", "only_one"))
        if node == "one_lies":                      # the second node keeps a debit for itself
            sheets[1]["accounts"][0] = dict(sheets[1]["accounts"][0], movements=sheets[1]["accounts"][0]["movements"][1:])
            sheets[1]["accounts"][0]["closing"] -= sheets[0]["accounts"][0]["movements"][0]["change"]
        return docs, sheets[:1] if node == "only_one" else sheets, kinds, stop, node

    def test_four_rules_in_every_history(self):
        self.person, self.agent = type(T.USER)(), type(T.USER)()
        r, seen = random.Random(int(os.environ.get("APC_HANDS_SEED") or 1)), collections.Counter()
        for _ in range(int(os.environ.get("APC_HANDS_CASES") or 150)):
            docs, sheets, kinds, stop, node = self.history(r)
            if not docs:
                continue
            got = S.spend(docs, T.USER.jwk, sheets + self.said(asset=S.SECOND, end=T.NOW + 3100)[:len(sheets)], "major", T.OTHER.jwk)
            case = (kinds, stop, node, got["verdict"], got.get("reason"), got["also"])
            good = sum(k in ("ok", "shown_twice") for k in kinds)
            honest = set(kinds) == {"ok"} and node == "agree" and stop in (None, "not_seen")
            over = 10 * sum(k == "ok" for k in kinds) > CAP and node == "agree" and stop in (None, "not_seen")
            if got["verdict"] == "mandate_respected":
                self.assertTrue(set(kinds) <= {"ok", "shown_twice"} and node == "agree" and stop in (None, "not_seen") and 10 * good <= CAP, case)
            if honest:
                self.assertEqual(got["verdict"], "mandate_exceeded" if over else "mandate_respected", case)
            if over:
                self.assertEqual(got["verdict"], "mandate_exceeded", case)
            if got["verdict"] == "mandate_exceeded":
                self.assertTrue(10 * good > CAP or BREACH & set(kinds) or stop == "before", case)
            seen.update([got["verdict"], ("reason", str(got.get("reason")).split(":")[0]), *(("kind", k) for k in kinds), ("stop", stop), ("node", node)])
        if os.environ.get("SHOW"):
            print(*sorted(seen.items(), key=str), sep="\n")
        for k in ("mandate_respected", "mandate_exceeded", "not_established", *(("kind", k) for k in KINDS)):
            self.assertGreater(seen[k], 0, k)


for name in dir(S.Terms):                           # only the test above, not those of the class whose helpers it uses
    if name.startswith("test_"):
        setattr(ManyHands, name, None)

if __name__ == "__main__":
    unittest.main()
