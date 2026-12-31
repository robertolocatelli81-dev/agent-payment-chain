"""SPEC 32.30 (f): all the payments of a mandate against every movement of the account (apc_spend.py). The Base Sepolia
round was paid by the author on 2026-12-27 (test EURC), with what two nodes said of the account. The Solana one is built and signed
here by test keys: no chain saw it."""
import contextlib
import copy
import hashlib
import itertools
import io
import json
import os
import random
import shutil
import tempfile
import unittest
import zlib
from unittest import mock

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
from tests.svm_built import Key as SolKey, built
import apc_mandate as am
import apc_spend as sp
import apc_statement as ss

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures_spend")
sol = ss.sol


def load(name, d=D):
    with open(os.path.join(d, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


def spend(docs, key, sts, *a, **k):
    """apc_spend.spend with every node that gave a statement declared as asked, and no other, unless `asked` says it (SPEC 32.36)."""
    k.setdefault("asked", sorted({s["source"] for s in sts if isinstance(s, dict) and "source" in s}))
    return sp.spend(docs, key, sts, *a, **k)


def solana_round(d, listed=None):
    """The same round on Solana, written in `d` with the names of the real one: 9, 8 and 3 cents under a mandate of 20 in all."""
    net, exp = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", T.NOW + 3600
    payer, mint = SolKey(2).addr, SolKey(4).addr
    inst = dict(T.INSTRUMENT, id=net + ":" + payer, payee_address=SolKey(3).addr)
    o = (T.issue if listed is None else G.names_a_list)(T.open_content([{"type": "payment.amount_range", "currency": "USD", "max": 10}, {"type": "payment.budget", "currency": "USD", "max": 20},
                                {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 3},
                                {"type": "payment.allowed_payment_instruments", "allowed": [inst]}], exp=exp))
    out, moves = {"user": T.USER.jwk}, []
    for i, cents in ((0, 9), (2, 8), (4, 3)):
        hop, chain = T.present(o, T.closed_content(cents, payment_instrument=inst), nonce="s%d" % i)
        clock = bytes([15, 0, 4]) + exp.to_bytes(8, "little", signed=True) + bytes([5])         # Lighthouse: the chain's clock <= exp
        doc = built(chain=True, amount=cents * 10000, guards=(clock,), memo=hashlib.sha256(chain.encode()).hexdigest().encode())
        pack = T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, None)
        if listed:
            pack = G.sealed_pack(o, hop, **listed)
        out[str(i)] = dict(doc, mandate={"profile": am.PROFILE, "pack": pack, "chain": chain})
        moves.append({"transaction": doc["settlement"]["transaction"], "time": T.NOW + 60 * (i + 1), "change": -cents * 10000})
    for n in (1, 2):
        out["node%d" % n] = {"format": sp.FORMAT, "source": "n%d" % n, "network": net, "asset": mint, "account": payer, "from_time": T.NOW, "to_time": exp + 60,
                             "accounts": [{"address": sol.ata(payer, mint, sol.SPL_TOKEN), "opening": 250000, "closing": 50000, "movements": moves}]}
    for k, v in out.items():
        with open(os.path.join(d, "solana_%s.json" % k), "w", encoding="utf-8") as f:
            json.dump(v, f)


class Spend(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.dir)
        solana_round(cls.dir)
        for n in os.listdir(D):
            shutil.copy(os.path.join(D, n), cls.dir)

    def setUp(self):
        p = mock.patch.dict(am.SVM_ASSETS, {("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", SolKey(4).addr): ("USDC", 6)}, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.all = {n: ([load("%s_%d" % (n, i), self.dir) for i in (0, 2, 4)], load(n + "_user", self.dir), [load("%s_node%d" % (n, i), self.dir) for i in (1, 2)])
                    for n in ("solana", "base_sepolia")}

    def ask(self, docs, key, sts, unit="minor"):
        r = spend(copy.deepcopy(docs), key, sts, unit)
        return r.get("reason", r["verdict"])

    def test_a_mandate_that_can_be_revoked_needs_its_status_at_each_payment(self):
        """The three payments are 60, 180 and 300 s after T.NOW; `listed` is the list's token in each pack ({}: none sealed)."""
        for listed, key, want in (({}, T.OTHER.jwk, "mandate_status_not_captured"), ({"iat": T.NOW}, T.OTHER.jwk, "mandate_respected"),
                                  ({"iat": T.NOW - 1}, T.OTHER.jwk, "mandate_status_too_old"), ({"iat": T.NOW}, None, "mandate_status_key_not_given"),
                                  ({"iat": T.NOW + 61}, T.OTHER.jwk, "mandate_status_later_than_the_payment"),
                                  ({"iat": T.NOW, "signer": T.AGENT}, T.OTHER.jwk, "mandate_status_not_signed_by_the_status_key"),
                                  ({"iat": T.NOW, "value": 1}, T.OTHER.jwk, "paid_after_the_revocation")):
            with self.subTest(want), tempfile.TemporaryDirectory() as d:
                solana_round(d, listed)
                r = spend([load("solana_%d" % i, d) for i in (0, 2, 4)], T.USER.jwk, [load("solana_node%d" % i, d) for i in (1, 2)], "minor", key, stop_cancels_signed=True)
                self.assertEqual(r.get("reason", r["verdict"]).split(":")[0], want, r)

    def test_the_status_named_by_the_pack(self):
        """SPEC 32.31: the name is given only for a payment that is on the chain, for any status but `valid`, and with a
        status key only when that key signed the token. `edit` rewrites checks of the verifier's report."""
        real = sp.apc_verify.verify_bundle

        def ask(listed, key=T.OTHER.jwk, edit=None):
            def edited(doc):
                rep = real(doc)
                rep["checks"].update(edit or {})
                return rep
            with tempfile.TemporaryDirectory() as d, mock.patch.object(sp.apc_verify, "verify_bundle", edited):
                solana_round(d, listed)
                docs = [load("solana_%d" % i, d) for i in (0, 2, 4)]
                r = spend(docs, T.USER.jwk, [load("solana_node%d" % i, d) for i in (1, 2)], "minor", key, stop_cancels_signed=True)
                return r.get("reason", r["verdict"]).replace(docs[0]["settlement"]["transaction"], "TX")

        def two_bits(v):
            return {"iat": T.NOW, "status_list": {"bits": 2, "lst": T.b64u(zlib.compress(bytes([v << 6])))}}
        revoked, not_shown = {"iat": T.NOW, "value": 1}, "payment_not_shown_executed_under_the_mandate"
        self.assertEqual(ask({"iat": T.NOW}), "mandate_respected")
        self.assertEqual(ask(revoked), "paid_after_the_revocation")            # the blocks are 60, 180 and 300 s after the list (SPEC 32.46)
        self.assertEqual(ask(two_bits(1)), "paid_after_the_revocation")
        self.assertEqual(ask(two_bits(2)), "mandate_status_suspended:TX")
        self.assertEqual(ask(two_bits(3)), "mandate_status_application_specific:TX")
        self.assertEqual(ask(dict(revoked, signer=T.AGENT)), "mandate_status_not_signed_by_the_status_key:TX")
        self.assertEqual(ask(dict(revoked, signer=T.AGENT), key=None), "mandate_status_invalid:TX")       # no key given: the pack's word
        for k in ("T1", "C1", "C2", "C3"):
            self.assertEqual([ask(x, edit={k: "not_evaluated:x"}) for x in (revoked, {"iat": T.NOW}, two_bits(2))], [not_shown] * 3, k)
        self.assertEqual(ask(revoked, edit={"MP2": "not_evaluated:ap2_evidence_pack_check_not_run"}), not_shown)

    def test_the_status_options(self):
        with tempfile.TemporaryDirectory() as d:
            solana_round(d, {"iat": T.NOW - 1})
            for n, v in (("k", T.OTHER.jwk), ("bad", {"kty": "x"})):
                with open(os.path.join(d, n + ".json"), "w", encoding="utf-8") as f:
                    json.dump(v, f)
            p = {n: os.path.join(d, n + ".json") for n in ("k", "bad", "solana_user", "solana_node1", "solana_node2", "solana_0", "solana_2", "solana_4")}
            base = ["apc_spend.py", "--user-key", p["solana_user"], "--statement", p["solana_node1"], "--statement", p["solana_node2"], "--budget-unit", "minor", "--asked", "n1", "--asked", "n2"]
            for a, rc in ((["--status-key", p["k"]], 2), (["--status-key", p["k"], "--status-max-age", "301"], 0), (["--status-key", p["bad"]], 64),
                          (["--status-key", p["k"], "--status-max-age", "-1"], 64), (["--status-key", p["k"], "--status-key", p["k"]], 64),
                          (["--status-max-age", "9", "--status-max-age", "9"], 64), (["--status-key", p["k"], "--status-max-age", "+301"], 64),
                          (["--status-key", p["k"], "--status-max-age", "3_01"], 64),
                          (["--clock-tolerance", "+1"], 64), (["--clock-tolerance", "1", "--clock-tolerance", "1"], 64), (["--clock-tolerance", ""], 64)):
                with self.subTest(a), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(sp.main(base + a + [p["solana_0"], p["solana_2"], p["solana_4"]]), rc)

    def test_a_payment_the_chain_s_clock_refused(self):
        """6001 is Lighthouse's AssertionFailed, what Solana answers when the mandate has ended"""
        import apc_verify
        d = copy.deepcopy(self.all["solana"][0][0])
        self.assertEqual(apc_verify.verify_bundle(d)["checks"]["MP6"], "verified")
        d["chain_tx"]["meta"]["err"] = {"InstructionError": [4, {"Custom": 6001}]}
        r = apc_verify.verify_bundle(d)
        self.assertEqual((r["verdict"], r["checks"]["C1"], r["checks"]["C2"]), ("chain_failed", "verified", "failed:transaction_error"))

    def test_the_rounds(self):
        for n, (docs, key, sts) in self.all.items():
            with self.subTest(n):
                r = spend(docs, key, sts, "minor")
                self.assertEqual((r["verdict"], r["payments"], r["total"], r["final"]), ("mandate_respected", 3, 20, True), r)
                early = [dict(s, to_time=max(m["time"] for a in s["accounts"] for m in a["movements"])) for s in copy.deepcopy(sts)]
                self.assertFalse(spend(docs, key, early, "minor")["final"])     # the mandate still open
                self.assertTrue(self.ask(docs[:2], key, sts).startswith("payments_not_shown:"))
                self.assertEqual(self.ask(docs + docs[:1], key, sts), "a_payment_is_given_twice")
                self.assertEqual(self.ask(docs, T.OTHER.jwk, sts), "open_mandate_not_signed_by_the_user_key")
                self.assertTrue(self.ask(docs, key, sts[:1] * 2).startswith("needs_the_statements_of_two_nodes:"))
                unsent = {k: v for k, v in docs[0].items() if k not in ("settlement", "chain_tx", "inclusion")}
                r = spend(copy.deepcopy([unsent] + docs[1:]), key, sts, "minor")         # an attempt, and a debit that may be its own (SPEC 32.48 (c))
                self.assertEqual((r["verdict"], r["reason"].split(":")[0], r["also"][0].split(":")[0], r["held"]), ("not_established", "payments_not_shown", "an_attempt_can_still_be_paid", 9))
                if n == "base_sepolia":                         # C3 alone: the transaction without the token's Transfer log
                    bare = dict(docs[0], chain_tx={k: v for k, v in docs[0]["chain_tx"].items() if k != "log_transfer"})
                    self.assertEqual(self.ask([bare] + docs[1:], key, sts), "payment_not_shown_executed_under_the_mandate")
                for part in ("settlement", "chain_tx"):         # an absent part is not among the checks `not_evaluated`: it is asked for here
                    self.assertEqual(self.ask([{k: v for k, v in docs[0].items() if k not in (part, "inclusion")}] + docs[1:], key, sts),
                                     "payment_not_shown_executed_under_the_mandate")

    def test_the_round_of_base_sepolia_event_by_event(self):
        """SPEC 32.55, on the chain: the two nodes asked again on 2026-12-30 with format 2. The same movements, each with its index; and one payment left out is named by it."""
        docs, user = [load("base_sepolia_%d" % i) for i in (0, 2, 4)], load("base_sepolia_user")
        old, new = ([load("base_sepolia_node%d%s" % (i, x)) for i in (1, 2)] for x in ("", "_format2"))
        for a, b in zip(old, new):
            self.assertEqual([(m["transaction"], m["time"], m["change"]) for x in a["accounts"] for m in x["movements"]], [(m["transaction"], m["time"], m["change"]) for m in b["accounts"][0]["movements"]])
        r = spend(docs, user, new)
        self.assertEqual((r["verdict"], r["total"], [x["index"] for x in r["by_payment"]]), ("mandate_respected", 20, [int(d["chain_tx"]["log_transfer"]["logIndex"], 16) for d in docs]))
        left = new[0]["accounts"][0]["movements"][-1]
        r = spend(docs[:2], user, new)
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "payments_not_shown:%s#%d" % (left["transaction"], left["index"])))

    def test_the_reading_that_ends_at_the_expiry(self):
        """Asked by XFuel-Lab: the same three payments, read by two nodes up to the mandate's last second, and after it."""
        docs, key, sts = self.all["base_sepolia"]
        early = [load("base_sepolia_node%d_at_expiry" % i) for i in (1, 2)]
        a, b = spend(docs, key, early, "minor"), spend(docs, key, sts, "minor")
        self.assertEqual((a["verdict"], a["total"], a["as_of"], a["final"]), ("mandate_respected", 20, 1798384234, False))
        self.assertEqual((b["verdict"], b["total"], b["as_of"], b["final"]), ("mandate_respected", 20, 1798388510, True))
        self.assertEqual(self.ask(docs, key, [early[0], sts[1]]).split(":")[0], "the_nodes_disagree")
        just = [dict(s, to_time=s["to_time"] + 1) for s in early]                                  # by hand: one second more
        self.assertTrue(spend(docs, key, just, "minor")["final"])

    def test_the_row_of_one_that_cannot_be_used_on_solana(self):
        """base58: upper and lower case are two transactions."""
        docs, key, sts = self.all["solana"]
        docs = [{k: v for k, v in docs[0].items() if k != "mandate"}] + docs[1:]
        r = spend(copy.deepcopy(docs), key, sts, "minor")
        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("not_established", "not_a_payment_with_a_mandate", []))
        self.assertEqual([x["settled_at"] is None for x in r["by_payment"]], [False] * 3)

    def test_a_payment_inside_another_call(self):
        """SPEC 32.34 (d): one transaction, the payment and an unrelated debit of 1 unit beside it, in a block made for the test. The verifier finds
        the payment by (authorizer, nonce) in the logs; the spend is not established on them. No statement is given here: beside statements and other
        payments it is in test_a_payment_inside_another_call_beside_the_others."""
        import sys
        sys.path.insert(0, os.path.join(T.ROOT, "tools"))
        import synth_mandate_block as sb
        import time
        now = int(time.time())
        with tempfile.TemporaryDirectory() as d:
            tsa = T.LocalTSA(d)
            with mock.patch.dict(sp.apc_verify.__dict__, {"AP2_TSA_CERT": [tsa.crt]}):
                for batch in (False, True):
                    with open(sb.make(d, now + 600, 2000, tsa, "x", batch=batch), encoding="utf-8") as f:
                        doc = json.load(f)
                    c = T.run(doc)["checks"]
                    self.assertEqual([c[k] for k in ("B1", "B2", "B3", "L2.sig", "T1", "C1", "C2", "C3")],
                                     ["verified"] * 5 + ["not_applicable:indirect_call" if batch else "verified"] + ["verified"] * 2)
                    r = spend([doc], T.USER.jwk, [])
                    self.assertEqual(r["verdict"], "not_established")
                    self.assertEqual(r["reason"] == "payment_inside_another_call:" + doc["settlement"]["transaction"], batch, r)

    def test_statements(self):
        for n, (docs, key, sts) in self.all.items():
            def both(f):
                out = copy.deepcopy(sts)
                for s in out:
                    f(s)
                return out
            moves = [m for a in sts[0]["accounts"] for m in a["movements"]]
            outs = [m["transaction"] for m in moves if m["change"] < 0]
            self.assertEqual(len(outs), 3)

            def drop(s):                                # both nodes hide a payment: the balance gives it away
                for a in s["accounts"]:
                    a["movements"] = [m for m in a["movements"] if m["transaction"] != outs[1]]

            def drop_and_mend(s):
                drop(s)
                for a in s["accounts"]:
                    a["closing"] = a["opening"] + sum(m["change"] for m in a["movements"])

            def other(k, v):
                return lambda s: s.__setitem__(k, v)

            def amount(s):
                for a in s["accounts"]:
                    for m in a["movements"]:
                        if m["transaction"] == outs[0]:
                            m["change"] -= 1
                            a["opening"] += 1
            with self.subTest(n):
                self.assertTrue(self.ask(docs, key, both(drop)).startswith("the_movements_do_not_give_the_balance:"))
                self.assertTrue(self.ask(docs, key, both(drop_and_mend)).startswith("no_node_reports_a_payment_shown:"))
                self.assertTrue(self.ask(docs, key, both(amount)).startswith("the_statement_moves_another_amount:"))
                self.assertEqual(self.ask(docs, key, both(other("account", "0x" + "11" * 20))), "a_statement_is_of_another_account_or_token")
                self.assertEqual(self.ask(docs, key, both(other("network", "eip155:1"))), "a_statement_is_of_another_account_or_token")
                self.assertEqual(self.ask(docs, key, both(lambda s: s.__setitem__("from_time", s["from_time"] + 1))), "a_statement_starts_after_the_mandate")
                one = copy.deepcopy(sts)
                one[1]["to_time"] += 1
                self.assertTrue(self.ask(docs, key, one).startswith("the_nodes_disagree:"))
                two = both(lambda s: s["accounts"][0]["movements"][0].__setitem__("transaction", outs[0].swapcase()))
                self.assertEqual(self.ask(docs, key, two) == "mandate_respected", n == "base_sepolia")     # 0x.. is one in any case
                if n == "base_sepolia":                 # the same transaction in two spellings would hide one of the two
                    def twice(s):
                        a = s["accounts"][0]
                        a["movements"].append(dict(a["movements"][0], transaction=outs[0].upper(), change=1))
                        a["closing"] += 1
                    with self.assertRaises(ValueError):
                        self.ask(docs, key, both(twice))
                def st(**kw):
                    return dict({"format": sp.FORMAT, "source": "a", "network": "eip155:1", "asset": "x", "account": "y", "from_time": 5, "to_time": 9, "accounts": []}, **kw)

                def acc(mv, **kw):
                    return dict({"address": "y", "opening": 10, "closing": 10 + sum(m["change"] for m in mv), "movements": mv}, **kw)

                def mv(tx="t", time=5, change=-1, **kw):
                    return dict({"transaction": tx, "time": time, "change": change}, **kw)
                top = (1 << 256) - 1
                self.assertEqual(sp.read_statement(st(from_time=9, accounts=[acc([mv(time=9)], opening=top, closing=top - 1), acc([mv(time=9, change=1), mv("u", 9, 3)], address="z")])),
                                 {"t": (9, 0), "u": (9, 3)})
                self.assertEqual(len(sp.read_statement(st(network="solana:x", accounts=[acc([mv("T"), mv("t", change=2)])]))), 2)     # base58: two transactions
                for bad in (st(from_time=10), st(accounts=[acc([mv(), mv()])]), st(accounts=[acc([mv(change=True)])]), st(accounts=[acc([mv(time=4)])]),
                            st(accounts=[acc([mv(time=10)])]), st(accounts=[acc([mv()]), acc([mv(time=6)], address="z")]), st(accounts=[acc([], more=1)]),
                            st(accounts=[acc([mv(more=1)])]), st(accounts=[acc([], opening=top + 1, closing=top + 1)]), st(accounts=[acc([mv("T"), mv("t", change=2)])])):
                    with self.assertRaises(ValueError):
                        sp.read_statement(bad)
                for bad in (dict(sts[0], more=1), dict(sts[0], format="x"), dict(sts[0], accounts=None), dict(sts[0], from_time=True),
                            dict(sts[0], accounts=sts[0]["accounts"] * 2), dict(sts[0], to_time=0), [], None):
                    with self.assertRaises(ValueError):
                        self.ask(docs, key, [bad, sts[1]])

    def test_past_the_mandate(self):
        """The terms read with lower limits: the same payments are then too many, too much or too close."""
        docs, key, sts = self.all["solana"]
        hop, change = sp.apc_guard._hop, {}

        def lower(mod, member, name):
            content, jwk, ident = hop(mod, member, name)
            content = copy.deepcopy(content)
            for x in content.get("constraints", []):
                x.update(change.get(x["type"], {}))
            content["constraints"] = [x for x in content.get("constraints", []) if x["type"] not in change.get("without", ())]
            return content, jwk, ident
        sp.apc_guard._hop = lower
        try:
            for how, want in (({"payment.budget": {"max": 19}}, "budget"), ({"payment.agent_recurrence": {"max_occurrences": 2}}, "max_occurrences"),
                              ({"payment.agent_recurrence": {"frequency": "DAILY"}}, "too_soon_for_the_frequency"),
                              ({"without": ("payment.agent_recurrence",)}, "used_more_than_once"),
                              ({"without": ("payment.budget",)}, "mandate_without_a_total"),
                              ({"without": ("payment.budget", "payment.amount_range", "payment.agent_recurrence")}, "used_more_than_once"),
                              ({"without": ("payment.allowed_payment_instruments",)}, "the_mandate_does_not_name_one_account"),
                              ({"payment.budget": {"max": 0.001}}, "not_evaluated:budget_unit"),
                              ({"payment.agent_recurrence": {"frequency": "SOMETIMES"}}, "recurrence_frequency_unknown")):
                change.clear()
                change.update(how)
                with self.subTest(want):
                    self.assertEqual(self.ask(docs, key, sts), want)
            change.clear()
            change.update({"without": ("payment.budget", "payment.amount_range", "payment.agent_recurrence")})
            r = spend(copy.deepcopy(docs), key, sts, "minor")
            self.assertEqual((r["verdict"], r["also"]), ("mandate_exceeded", ["mandate_without_an_amount_limit"]))      # three uses of a mandate for one
            change.clear()
            change.update({"payment.budget": {"max": 19}})
            self.assertEqual(self.cli("solana", more=["--budget-unit", "minor"]), (1, "mandate_exceeded"))
            self.assertEqual(self.cli("solana"), (2, "not_established"))
            # SPEC 32.33 (e): the payments shown are over by themselves, so the one left out does not hide the breach
            tx = docs[2]["settlement"]["transaction"]
            for how, want in (({"payment.budget": {"max": 16}}, "budget"), ({"payment.agent_recurrence": {"max_occurrences": 1}}, "max_occurrences"),
                              ({"payment.agent_recurrence": {"frequency": "DAILY"}}, "too_soon_for_the_frequency"),
                              ({"without": ("payment.agent_recurrence",)}, "used_more_than_once")):
                change.clear()
                change.update(how)
                r = spend(copy.deepcopy(docs[:2]), key, sts, "minor")
                self.assertEqual((r["verdict"], r["reason"], r["also"][-1], r["total"], r["payments"]),
                                 ("mandate_exceeded", want, "payments_not_shown:" + tx, 17, 2))
            change.clear()
            change.update({"payment.budget": {"max": 17}})      # exactly the limit is not over: what is missing stays the answer
            self.assertEqual(self.ask(docs[:2], key, sts), "payments_not_shown:" + tx)
            change.update({"payment.agent_recurrence": {"frequency": "SOMETIMES"}})
            self.assertEqual(self.ask(docs[:2], key, sts), "payments_not_shown:" + tx)
        finally:
            sp.apc_guard._hop = hop

    def cli(self, n, bundles=(0, 2, 4), nodes=("node1", "node2"), more=(), user="user", asked=None):
        def f(x):
            return os.path.join(self.dir, "%s_%s.json" % (n, x))
        argv = ["apc_spend.py", "--user-key", f(user)] + [x for i in nodes for x in ("--statement", f(i))] + [
            x for i in (sorted({s["source"] for s in self.all[n][2]}) if asked is None else asked) for x in ("--asked", i)] + list(more) + [f(i) for i in bundles]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = sp.main(argv)
        return rc, json.loads(out.getvalue())["verdict"] if out.getvalue().startswith("{") else err.getvalue().strip().split(": ")[-1]

    def test_the_exit_says_the_verdict(self):
        for n in self.all:
            with self.subTest(n):
                self.assertEqual(self.cli(n, more=["--budget-unit", "minor"]), (0, "mandate_respected"))
                self.assertEqual(self.cli(n, more=["--budget-unit", "major"]), (0, "mandate_respected"))
                self.assertEqual(self.cli(n), (0, "mandate_respected"))
                self.assertEqual(self.cli(n, bundles=(0, 2)), (2, "not_established"))
                self.assertEqual(self.cli(n, nodes=("node1", "node1")), (2, "not_established"))
                self.assertEqual(self.cli(n, nodes=()), (2, "not_established"))              # SPEC 32.47: a proof that is not there, not a usage error
                docs, key, sts = self.all[n]
                r = sp.spend(copy.deepcopy(docs), key, [], "minor", asked=())
                self.assertEqual((r["reason"].split(":")[0], r["as_of"], r["payments"], r["total"], len(r["not_counted"])), ("needs_the_statements_of_two_nodes", None, 0, 0, 3))
                self.assertEqual({x["state"] for x in r["by_payment"]}, {"not_counted"})
                r = sp.spend(copy.deepcopy(docs) + [{}], key, [], "minor", asked=())
                self.assertEqual((r["verdict"], r["reason"], r["also"][0].split(":")[0]), ("not_established", "not_a_payment_with_a_mandate", "needs_the_statements_of_two_nodes"))
                self.assertEqual(self.cli(n, more=["--budget-unit", "minor", "--budget-unit", "minor"]), (64, "an option is given twice"))
                self.assertEqual(self.cli(n, more=["--user-key", os.path.join(self.dir, n + "_user.json")]), (64, "an option is given twice"))
                self.assertEqual(self.cli(n, more=["--budget-unit", "maj"])[0], 64)
                self.assertEqual(self.cli(n, more=["--state", "x"])[0], 64)
                self.assertEqual(self.cli(n, nodes=("node1", "user")), (64, "not apc-spend-statement/1"))
                self.assertEqual(self.cli(n, more=["--budget", "minor"])[0], 64)
                self.assertEqual(self.cli(n, bundles=("nowhere",))[0], 64)
        self.assertEqual(self.cli("solana", asked=()), (2, "not_established"))            # SPEC 32.36: nobody said which nodes were asked
        self.assertEqual(self.cli("solana", asked=("n1", "n2", "n3")), (2, "not_established"))
        for bad in (("n1", "n2", "n2"), ("n1", "n2", "")):
            self.assertEqual(self.cli("solana", asked=bad), (64, "an empty name, or the same node twice"))
        real = sp.spend
        sp.spend = lambda *a: {}["an error of this program"]
        try:
            self.assertEqual(self.cli("solana")[0], 70)       # never Python's own 1, which here reads `mandate_exceeded`
        finally:
            sp.spend = real
        self.assertEqual(self.cli("solana", user="0"), (64, "not a P-256 public key in JWK form"))
        self.assertEqual(self.ask([{k: v for k, v in self.all["solana"][0][0].items() if k != "mandate"}], *self.all["solana"][1:]), "not_a_payment_with_a_mandate")

    def test_names_account(self):
        sol, a = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "A" * 40
        for i, net, payer, want in (("eip155:1:0x" + a, "eip155:1", "0x" + a.lower(), True), ("eip155:2:0x" + a, "eip155:1", "0x" + a.lower(), False),
                                    ("eip155:1:0x" + "b" * 40, "eip155:1", "0x" + a.lower(), False), ("x402-base-usdc", "eip155:1", "0x" + a, None),
                                    (sol + ":" + "B" * 43, sol, "B" * 43, True), (sol + ":" + "b" * 43, sol, "B" * 43, False),
                                    ("eip155:1:0x" + a, sol, "B" * 43, False), (None, sol, "B" * 43, None),
                                    ("eip155:1:0x" + a + "0", "eip155:1", "0x" + a.lower(), None), ("eip155:1:0x" + a + "zz", "eip155:1", "0x" + a.lower(), None),
                                    ("eip155:1:0x" + a + "\n", "eip155:1", "0x" + a.lower(), None)):
            self.assertIs(am.names_account({"id": i}, net, payer), want, i)
        inst = dict(T.INSTRUMENT, id="eip155:8453:0x" + "1" * 40)
        self.assertIs(am.names_account(inst, "eip155:8453", "0x" + "2" * 40), False)


class OverTheTotal(unittest.TestCase):
    """tests/fixtures_over_the_total: 8, 5 and 2 cents under a cap of 10, on Base Sepolia; the guard stopped the second, it was sent all the same."""
    F = os.path.join(os.path.dirname(D), "fixtures_over_the_total")

    def ask(self, shown, nodes=("node1", "node2")):
        return spend([load("paid_%d" % i, self.F) for i in shown], load("user", self.F), [n if isinstance(n, dict) else load(n, self.F) for n in nodes], "minor")

    def test_the_four_answers(self):
        tx = [load("paid_%d" % i, self.F)["settlement"]["transaction"] for i in range(3)]
        for nodes in (("node1", "node2"), ("node1_at_expiry", "node2_at_expiry")):
            for shown, verdict, total, left in (((0, 1, 2), "mandate_exceeded", 15, []), ((0, 1), "mandate_exceeded", 13, [2]),
                                                ((0, 2), "not_established", None, [1]), ((1,), "not_established", None, [0, 2])):
                for order in (shown, shown[::-1]):
                    r = self.ask(order, nodes)
                    missing = "payments_not_shown:" + ",".join(sorted(tx[i] for i in left))
                    self.assertEqual((r["verdict"], r["reason"], r["also"]), (verdict, "budget", [missing] if left else []) if total else (verdict, missing, []))
                    sofar, rows = 0, []                     # SPEC 32.37: one row for each, the payment sent against a "stop" (1) too
                    for i, cents in enumerate((8, 5, 2)):
                        sofar += cents * (i in shown)
                        rows.append((tx[i], "counted", ["budget"] * (sofar > 10), [], sofar) if i in shown else (tx[i], "not_shown", [], ["payments_not_shown"], None))
                    self.assertEqual([tuple(x[k] for k in ("transaction", "state", "over", "reasons", "total_so_far")) for x in r["by_payment"]], rows)
                    self.assertEqual((r["total"], [(x["paid"], x["received"], x["net"]) for x in r["by_token"]]), (sofar, [(sofar * 10 ** 4, 0, sofar * 10 ** 4)]))

    def test_one_node_without_a_debit(self):
        """The nodes agreed on that day: here a debit is taken by hand out of what the second one said."""
        for i, total in ((0, None), (1, None), (2, 13)):        # of 15 what is left is 7, 10 (the cap exactly) and 13
            two = load("node2", self.F)
            a = two["accounts"][0]
            a["closing"] -= a["movements"].pop(i)["change"]
            r = self.ask((0, 1, 2), ("node1", two))
            self.assertEqual((r["verdict"], ([r["reason"]] + r["also"])[1 if total else 0].split(":")[0]), ("mandate_exceeded" if total else "not_established", "the_nodes_disagree"))
            self.assertEqual((r["total"], [x["state"] for x in r["by_payment"]].count("not_counted")), ((7, 10, 13)[i], 1))

    def test_the_guard_s_records_and_what_its_pay_does_not_show(self):
        import apc_decisions as ad
        with open(os.path.join(self.F, "decisions.jsonl"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        with open(os.path.join(self.F, "guard_key.txt"), encoding="utf-8") as f:
            out, good = ad.check(lines, f.read().strip())
        self.assertEqual((good, [(x["verdict"], x["reason"], "pay_does_not_show" in x) for x in out]),
                         (True, [("allowed", None, True), ("refused", "budget_exceeded", False), ("allowed", None, True)]))
        for i, x in enumerate(out):         # what the guard was asked is the payment before it was sent
            d = {k: v for k, v in load("paid_%d" % i, self.F).items() if k not in ("settlement", "chain_tx", "inclusion")}
            asked = json.dumps(dict(d, bundle_version="apc-0.2"), sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(hashlib.sha256(asked).hexdigest(), x["bundle_sha256"])


NET, SECOND = "eip155:8453", "0x" + "ee" * 20
RANGE = {"type": "payment.amount_range", "currency": "USD", "max": 5000}


def apc_purchase(doc):
    mod = am._load()[0]
    return sp.apc_guard._hop(mod, doc["mandate"], "closed_payment")[0]["transaction_id"]


def budget(v):
    return {"type": "payment.budget", "currency": "USD", "max": v}


def again(f="ON_DEMAND", n=None):
    return dict({"type": "payment.agent_recurrence", "frequency": f}, **({} if n is None else {"max_occurrences": n}))


class Terms(unittest.TestCase):
    """spend() on mandates signed by the test keys of tests/test_mandate.py. That each payment executed is put over the report
    (T1, C1-C3 `verified`, no chain is asked): what is tried here is the reading of the mandate and of the statements."""

    def setUp(self):
        self.real, self.n, self.payer, self.key = sp.apc_verify.verify_bundle, 0, T.addr(T.PAYER).lower(), T.PAYER

        def executed(doc):
            rep = self.real({k: v for k, v in doc.items() if k != "settlement"})
            rep["checks"].update({k: "verified" for k in ("T1", "C1", "C2", "C3")})
            rep["not_evaluated"] = [k for k in rep["not_evaluated"] if k not in ("T1", "C1", "C2", "C3")]
            return rep
        sp.apc_verify.verify_bundle = executed
        self.inst = dict(T.INSTRUMENT, id="%s:%s" % (NET, self.payer), payee_address=T.PAYEE)
        self.only = {"type": "payment.allowed_payment_instruments", "allowed": [self.inst]}
        self.usual = [RANGE, budget(100), again(), self.only]
        sp.apc_assets.ASSETS[NET, SECOND] = sp.apc_assets.ASSETS[NET, T.USDC]       # a second dollar token on this network

    def tearDown(self):
        sp.apc_verify.verify_bundle, T.PAYER = self.real, self.key
        del sp.apc_assets.ASSETS[NET, SECOND]

    def opened(self, cons=None, **kw):
        c = T.open_content(self.usual if cons is None else cons, **kw)
        return T.issue({k: v for k, v in c.items() if v is not None})

    def pay(self, o, cents=1000, inst=None, extra=()):
        self.n += 1
        hop, chain = T.present(o, T.closed_content(cents, payment_instrument=inst or self.inst), nonce="n%d" % self.n)
        arts = [("open_payment", o), ("closed_payment", hop)] + list(extra)
        keys = dict({n: T.USER.jwk for n, _ in arts}, closed_payment=T.AGENT.jwk)
        return {"bundle_version": "apc-0.1", "payment_payload": T.payload(chain, cents * 10000),
                "mandate": {"profile": am.PROFILE, "pack": T.pack(arts, keys, None), "chain": chain}, "settlement": {"transaction": "0x%064x" % self.n}}

    def said(self, moves=(), start=T.NOW, end=T.NOW + 3600, asset=T.USDC, account=None):
        """Two nodes' statements of one token. moves: (bundle or transaction, time[, change]); a bundle moves its own amount."""
        mv = [{"transaction": m[0]["settlement"]["transaction"] if isinstance(m[0], dict) else m[0], "time": m[1],
               "change": m[2] if len(m) > 2 else -int(m[0]["payment_payload"]["payload"]["authorization"]["value"])} for m in moves]
        st = {"format": sp.FORMAT, "network": NET, "asset": asset, "account": account or self.payer, "from_time": start, "to_time": end, "accounts": [
            {"address": self.payer, "opening": 10 ** 12, "closing": 10 ** 12 + sum(m["change"] for m in mv), "movements": mv}]}
        return [dict(st, source=s) for s in "ab"]

    def ask(self, docs, sts, unit="major", whole=False):
        r = spend(copy.deepcopy(docs), T.USER.jwk, sts + ([] if any(s["asset"] == SECOND for s in sts) else self.said(asset=SECOND, start=0)), unit)
        return r if whole else r.get("reason", r["verdict"])

    def test_the_table_of_solana_tokens(self):
        """Spend pays its Solana round in a mint of its own, so the real row is held here (SPEC 31.9)"""
        self.assertEqual(am.SVM_ASSETS, {("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"): ("USDC", 6), ("hedera:mainnet", "0.0.456858"): ("USDC", 6), ("hedera:testnet", "0.0.429274"): ("USDC", 6)})

    def test_total_and_unit(self):
        o = self.opened()
        d = [self.pay(o, c) for c in (1000, 2000, 3000, 4000, 1000)]

        def at(docs):
            return self.said([(x, T.NOW + i) for i, x in enumerate(docs)])
        self.assertEqual([self.ask(d[:2], at(d[:2]), u) for u in ("major", None, "minor")], ["mandate_respected", "budget_unit_ambiguous", "budget"])
        self.assertEqual(self.ask(d[:4], at(d[:4])), "mandate_respected")                   # 100.00 of 100
        self.assertEqual([self.ask(d, at(d), u) for u in ("major", None)], ["budget", "budget"])
        r = self.ask(d[:2], at(d[:2]), whole=True)
        self.assertEqual((r["payments"], r["total"], r["currency"], r["network"], r["nodes"]), (2, 3000, "USD", NET, ["a", "b"]))
        self.assertTrue(self.ask(d[:1], at(d[:2])).startswith("payments_not_shown:"))
        self.assertTrue(self.ask(d[:2], at(d[:1])).startswith("no_node_reports_a_payment_shown:"))
        for change in (-10 ** 7 - 1, -10 ** 7 + 1):
            self.assertTrue(self.ask(d[:1], self.said([(d[0], T.NOW, change)])).startswith("the_statement_moves_another_amount:"))

    def test_what_comes_back_is_told_and_not_subtracted(self):
        o = self.opened()
        d = [self.pay(o, 5000), self.pay(o, 4000), self.pay(o, 2000)]
        back = [("0xback", T.NOW + 5, 3 * 10 ** 7), ("0xbefore", 1, 7)]
        r = self.ask(d, self.said([(x, T.NOW + i) for i, x in enumerate(d)] + back, start=1), whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["total"], r["also"]), ("mandate_exceeded", "budget", 11000, []))
        self.assertEqual([(x["paid"], x["received"], x["net"]) for x in r["by_token"]], [(11 * 10 ** 7, 3 * 10 ** 7, 8 * 10 ** 7), (0, 0, 0)])   # gross and net: 80 net under a cap of 100 is still over
        self.assertEqual([(x["transaction"], x["time"], x["units"]) for x in r["received"]], [("0xback", T.NOW + 5, 3 * 10 ** 7)])
        r = self.ask(d[:1], self.said([(d[0], T.NOW)] + back[:1]), whole=True)
        self.assertEqual((r["verdict"], r["total"], len(r["received"])), ("mandate_respected", 5000, 1))
        late = self.said([(x, T.NOW + i) for i, x in enumerate(d)] + [("0xlate", T.NOW + 4000, -5)], end=T.NOW + 5000)
        r = self.ask(d, late, whole=True)
        self.assertEqual((r["verdict"], r["also"]), ("mandate_exceeded", ["the_account_paid_after_the_mandate:0xlate"]))
        self.assertEqual(self.ask(d[:1], self.said([(d[0], T.NOW), ("0xlate", T.NOW + 4000, -5)], end=T.NOW + 5000)),
                         "the_account_paid_after_the_mandate:0xlate")

    def test_received_at_the_edges(self):
        """From the first second of the mandate, not before; after `exp` too, up to the end of the statements; in time order; each token."""
        o = self.opened()
        d = [self.pay(o, 5000)]
        back = [("0xz", T.NOW, 1), ("0xb", T.NOW - 1, 2), ("0xa", T.NOW + 3601, 3), ("0xc", T.NOW + 7, 4)]
        r = self.ask(d, self.said([(d[0], T.NOW)] + back, start=T.NOW - 5, end=T.NOW + 5000) + self.said([("0xother", T.NOW + 8, 5)], asset=SECOND, start=0), whole=True)
        self.assertEqual((r["verdict"], r["total"]), ("mandate_respected", 5000))
        self.assertEqual([(x["transaction"], x["time"], x["asset"], x["units"]) for x in r["received"]],
                         [("0xz", T.NOW, T.USDC.lower(), 1), ("0xc", T.NOW + 7, T.USDC.lower(), 4), ("0xother", T.NOW + 8, SECOND, 5), ("0xa", T.NOW + 3601, T.USDC.lower(), 3)])

    def test_two_defects_at_once(self):
        """Each defect alone was tried; TruceHQ asked for two (x402 issue 3500). Shown over the limit and something else wrong."""
        o = self.opened()
        d = [self.pay(o, 5000), self.pay(o, 4000), self.pay(o, 2000)]
        rows, end = [(x, T.NOW + i) for i, x in enumerate(d)], T.NOW + 5000
        hidden, late = ("0xhidden", T.NOW + 9, -5), ("0xlate", T.NOW + 4000, -5)
        for more, also in (([], []), ([hidden], ["payments_not_shown:0xhidden"]), ([late], ["the_account_paid_after_the_mandate:0xlate"]),
                           ([hidden, late], ["payments_not_shown:0xhidden", "the_account_paid_after_the_mandate:0xlate"])):
            for docs, over in ((d, True), (d[:2], False)):
                with self.subTest(also=also, over=over):
                    r = self.ask(docs, self.said(rows[:len(docs)] + more, end=end), whole=True)
                    self.assertEqual((r["verdict"], r["also"] if over else [r.get("reason")] + r["also"]),
                                     ("mandate_exceeded", also) if over else ("not_established", also) if also else ("mandate_respected", [None]))
        # sources in conflict, or one source: no verdict on the total, and a reason of its own
        good, less = self.said(rows, end=end), self.said(rows[:2], end=end)
        self.assertTrue(self.ask(d, [good[0], less[1]]).startswith("the_nodes_disagree:"))
        self.assertTrue(self.ask(d, good[:1]).startswith("needs_the_statements_of_two_nodes:"))

    def test_nodes_that_disagree_and_a_breach(self):
        """The rule TruceHQ gave (x402 issue 3500, SPEC 32.34): only the debits every node reports alike; the breach holds on those or not at all."""
        o = self.opened()
        d = [self.pay(o, 5000), self.pay(o, 4000), self.pay(o, 2000)]
        tx = [x["settlement"]["transaction"] for x in d]
        full = [(x, T.NOW + i) for i, x in enumerate(d)]
        other = {"missing": lambda i: full[:i] + full[i + 1:], "amount": lambda i: full[:i] + [(d[i], T.NOW + i, -10 ** 7)] + full[i + 1:],
                 "time": lambda i: full[:i] + [(d[i], T.NOW + i + 7)] + full[i + 1:]}
        for how, f in other.items():
            for i in range(3):                              # 110 of 100; without the third, 90; without the second, 70: any one in dispute and it is not shown
                for sts in ([self.said(full)[0], self.said(f(i))[1]], [self.said(f(i))[0], self.said(full)[1]]):
                    self.assertEqual(self.ask(d, sts), "the_nodes_disagree:" + T.USDC.lower(), (how, i))
        d.append(self.pay(o, 1500))
        tx.append(d[3]["settlement"]["transaction"])
        full.append((d[3], T.NOW + 3))
        for how, f in other.items():                        # 125 of 100
            for i, left in ((0, 7500), (1, 8500), (2, 10500), (3, 11000)):
                for sts in ([self.said(full)[0], self.said(f(i))[1]], [self.said(f(i))[0], self.said(full)[1]],
                            self.said(full) + [dict(self.said(f(i))[0], source="c")]):      # two against one is no majority
                    r = self.ask(d, sts, whole=True)
                    if left > 10000:
                        self.assertEqual((r["verdict"], r["reason"], r["also"][:1], r["total"], r["payments"], r["not_counted"]),
                                         ("mandate_exceeded", "budget", ["the_nodes_disagree:" + T.USDC.lower()], left, 3, [tx[i]]), (how, i))
                    else:
                        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "the_nodes_disagree:" + T.USDC.lower()), (how, i))
        invented = [("0x%064x" % 77, T.NOW + 5, -9 * 10 ** 7)]                                   # a debit one node alone tells, shown or not
        self.assertEqual(self.ask(d[:2], [self.said(full[:2])[0], self.said(full[:2] + invented)[1]]), "the_nodes_disagree:" + T.USDC.lower())
        longer = [self.said(full[:3])[0], self.said(full[:3], end=T.NOW + 3601)[1]]                # only the end of the reading differs
        r = self.ask(d[:3], longer, whole=True)
        self.assertEqual((r["verdict"], r["also"], r["total"], r["not_counted"]), ("mandate_exceeded", ["the_nodes_disagree:" + T.USDC.lower()], 11000, []))
        self.assertEqual(self.ask(d[:2], [self.said(full[:2])[0], self.said(full[:2], end=T.NOW + 3601)[1]]), "the_nodes_disagree:" + T.USDC.lower())

    def test_the_nodes_asked_are_declared(self):
        """SPEC 32.36: the statement of a node that answered otherwise cannot be left out in silence, and what cannot be seen is in the answer."""
        o = self.opened()
        d = [self.pay(o, 5000), self.pay(o, 2000)]
        full = [(x, T.NOW + i) for i, x in enumerate(d)]
        hidden = full + [("0xhidden", T.NOW + 9, -5)]
        three = self.said(full) + [dict(self.said(hidden)[0], source="c")]
        second = [dict(s, source=n) for n in "abc" for s in self.said(asset=SECOND, start=0)[:1]]

        def ask(sts, asked):
            return spend(copy.deepcopy(d), T.USER.jwk, sts, "major", asked=asked)

        def no(r):
            self.assertEqual(r["verdict"], "not_established")
            return r["reason"]
        self.assertEqual(no(ask(three + second, "abc")), "the_nodes_disagree:" + T.USDC.lower())
        for sts in (three[:2] + second[:2], three[:2] + second):                                     # what c said is left out, in one token or in both
            self.assertEqual(no(ask(sts, "abc")), "a_node_asked_gives_no_statement:c:" + T.USDC.lower())
        self.assertEqual(no(ask(three[:2] + second[:2], ())), "the_nodes_asked_are_not_declared")
        self.assertEqual(no(ask(three[:2] + second[:2], "a")), "a_statement_of_a_node_not_declared:b")
        r = ask(three[:2] + second[:2], "ab")                                                        # c not named: nothing can see it, and the answer says so
        self.assertEqual((r["verdict"], r["nodes_asked"], r["does_not_show"]), ("mandate_respected", ["a", "b"], [*sp.DOES_NOT_SHOW, sp.NOT_DELIVERED, sp.STOP_NOT_SHOWN[1], sp.PURCHASES]))
        self.assertEqual([x[:2] for x in r["statements"]], [["a", T.USDC], ["a", SECOND], ["b", T.USDC], ["b", SECOND]])
        self.assertEqual(r["statements"][0][2], hashlib.sha256(json.dumps(three[0], sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        d.append(self.pay(o, 4000))                                                                  # 110 of 100: a silent node hides no breach
        over = self.said(full + [(d[2], T.NOW + 2)])
        for asked, also in (("ab", []), ("abc", ["a_node_asked_gives_no_statement:c:" + x for x in (T.USDC.lower(), SECOND)]), ((), ["the_nodes_asked_are_not_declared"])):
            r = ask(over + second[:2], asked)
            self.assertEqual((r["verdict"], r["also"], r["does_not_show"]), ("mandate_exceeded", also, [sp.DOES_NOT_SHOW[0], sp.NOT_DELIVERED, sp.STOP_NOT_SHOWN[1], sp.PURCHASES]))
        r = spend(copy.deepcopy(d), T.USER.jwk, self.said(full) + second[:2], "major")               # a payment in the bundles that no node knows
        self.assertEqual(no(r), "no_node_reports_a_payment_shown:" + d[2]["settlement"]["transaction"])

    def test_a_mandate_that_names_two_accounts(self):
        """SPEC 32.37 (c): one mandate, one total, the statements of every account it names."""
        first, second = self.payer, T.addr(T.PAYER + 1).lower()
        two = [self.inst, dict(self.inst, id="EIP155:8453:0X" + second[2:].upper())]                 # the same account in another spelling

        def opened(allowed, cap=100, **kw):
            return self.opened([RANGE, budget(cap), again(), {"type": "payment.allowed_payment_instruments", "allowed": allowed}], **kw)

        def round_of(o):
            a = self.pay(o, 5000)
            T.PAYER = self.key + 1
            b = self.pay(o, 4000, inst=two[1])
            T.PAYER = self.key
            return [a, b]

        def sts(d, more=(), into=()):
            return self.said([(d[0], T.NOW)] + list(more)) + self.said([(d[1], T.NOW + 1)] + list(into), account=second) + self.said(asset=SECOND) + self.said(asset=SECOND, account=second)
        d = round_of(opened(two))
        r = self.ask(d, sts(d), whole=True)
        self.assertEqual((r["verdict"], r["total"], r["accounts"], r["network"]), ("mandate_respected", 9000, sorted("%s:%s" % (NET, w) for w in (first, second)), NET))
        self.assertEqual([(x["account"], x["amount"], x["total_so_far"]) for x in r["by_payment"]], [(first, 5000, 5000), (second, 4000, 9000)])
        self.assertEqual({(x["account"], x["asset"]): x["net"] for x in r["by_token"]}, {(first, T.USDC): 5 * 10 ** 7, (second, T.USDC): 4 * 10 ** 7, (first, SECOND): 0, (second, SECOND): 0})
        for gone in range(4):                                                                        # any one of the four pairs left out, or one of its two nodes
            s = sts(d)
            p = "%s:%s:%s" % (NET, s[2 * gone]["account"], s[2 * gone]["asset"])
            self.assertEqual(self.ask(d, s[:2 * gone] + s[2 * gone + 2:]), "needs_the_statements_of_two_nodes:" + p)
            self.assertEqual(self.ask(d, s[:2 * gone] + s[2 * gone + 1:]), "needs_the_statements_of_two_nodes:" + p)
        self.assertEqual(self.ask(d[:1], sts(d)), "payments_not_shown:" + d[1]["settlement"]["transaction"])      # what the other account paid counts too
        e = round_of(opened(two, 80))
        r = self.ask(e, sts(e), whole=True)                                                          # 50 and 40, each within 80
        self.assertEqual((r["verdict"], r["reason"], [x["over"] for x in r["by_payment"]]), ("mandate_exceeded", "budget", [[], ["budget"]]))
        inner = [("0xinner", T.NOW + 5, -7)], [("0xinner", T.NOW + 5, 7)]                            # from one of the two to the other
        self.assertEqual(self.ask(d, sts(d, *inner)), "payments_not_shown:0xinner")
        both = sts(d, into=[(d[0]["settlement"]["transaction"], T.NOW, -5)])                          # one transaction that takes from both
        self.assertEqual(self.ask(d, both), "one_transaction_pays_from_two_accounts:" + d[0]["settlement"]["transaction"])
        far = dict(self.inst, id="eip155:84532:" + first)                                            # the other account is on another network
        usdc, x = "0x036cbd53842c5426634e7929541ec2318f3dcf7e", self.pay(opened([self.inst, far]))
        here = self.said([(x, T.NOW)]) + self.said(asset=SECOND)
        there = [dict(s, network="eip155:84532") for s in self.said(asset=usdc)]
        r = self.ask([x], here + there, whole=True)
        self.assertEqual((r["verdict"], r["network"], len(r["by_token"])), ("mandate_respected", None, 3))
        self.assertEqual(self.ask([x], here), "needs_the_statements_of_two_nodes:eip155:84532:%s:%s" % (first, usdc))
        with mock.patch.dict(sp.apc_assets.ASSETS, {("eip155:84532", T.USDC): ("USDC", 6)}):          # one address, the same token address, two networks
            came = [dict(s, network="eip155:84532") for s in self.said([("0xback", T.NOW + 1, 7)])]
            r = self.ask([x], here + there + came, whole=True)
            self.assertEqual({(y["network"], y["asset"]): y["received"] for y in r["by_token"] if y["received"]}, {("eip155:84532", T.USDC): 7})
        x = self.pay(opened([self.inst, dict(far, id="eip155:999999999:" + first)]))                 # no token of the currency is known there: not silence
        self.assertEqual(self.ask([x], self.said([(x, T.NOW)])), "no_token_of_the_currency_known_on:eip155:999999999")
        with mock.patch.dict(sp.apc_assets.ASSETS, {("eip155:999999999", "0x" + "ee" * 20): ("EURC", 6)}):       # nor one of another currency
            self.assertEqual(self.ask([x], self.said([(x, T.NOW)])), "no_token_of_the_currency_known_on:eip155:999999999")

    def test_which_time_counts(self):
        """Asked by XFuel-Lab (SPEC 32.37 (b)): signed at T.NOW, before the end of the mandate, settled at its last second, or one second after it."""
        o, exp = self.opened(), T.NOW + 3600
        d = [self.pay(o), self.pay(o)]
        tx = d[1]["settlement"]["transaction"]
        for when, want, state in ((exp, None, "counted"), (exp + 1, "a_payment_settled_after_the_mandate:" + tx, "not_counted")):
            r = self.ask(d, self.said([(d[0], T.NOW + 5), (d[1], when)], end=exp + 9), whole=True)
            self.assertEqual((r["verdict"], r.get("reason"), r["also"]), ("mandate_respected" if want is None else "not_established", want, []))
            self.assertEqual([(x["signed_at"], x["settled_at"], x["state"]) for x in r["by_payment"]], [(T.NOW, T.NOW + 5, "counted"), (T.NOW, when, state)])
        real = sp.apc_verify.verify_bundle                 # what the agent wrote as the time of signing decides nothing

        def signed(at):
            def f(doc):
                rep = real(doc)
                rep["mandate"]["closed_hop"]["iat"] = at
                return rep
            with mock.patch.object(sp.apc_verify, "verify_bundle", f):
                r = self.ask(d, self.said([(d[0], T.NOW + 5), (d[1], exp)]), whole=True)
            return [x.pop("signed_at") for x in r["by_payment"]], r
        (a, first), (b, later), (c, none) = signed(1), signed(exp + 10 ** 6), signed("1")
        self.assertEqual((a, b, c), ([1, 1], [exp + 10 ** 6] * 2, [None, None]))
        self.assertTrue(first == later == none)

    def test_every_reason_and_what_cannot_be_used(self):
        """SPEC 32.37 (e), (f), 32.64: one that cannot be used does not hide the rest, wherever it is given, and never lets the answer pass."""
        o = self.opened()
        d, bad, other = [self.pay(o, 5000), self.pay(o, 4000), self.pay(o, 2000)], self.pay(self.opened([again(), self.only]), 6000), self.pay(self.opened([RANGE, budget(50), again(), self.only]))
        rows = [(x, T.NOW + i) for i, x in enumerate(d)]
        why = "check_failed:MP3=failed:recurrence_without_amount_range_or_budget"
        for docs in ([bad] + d, d + [bad], d[:1] + [bad] + d[1:]):
            r = self.ask(docs, self.said(rows + [("0xhidden", T.NOW + 9, -5)]), whole=True)
            self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), ("mandate_exceeded", "budget", [why, "payments_not_shown:0xhidden"], 11000))
            self.assertEqual([x["state"] for x in r["by_payment"]], ["counted"] * 3 + ["not_shown", "cannot_be_used"])
            self.assertEqual((r["by_payment"][-1]["transaction"], r["by_payment"][-1]["reasons"]), (bad["settlement"]["transaction"], [why]))
        r = self.ask([bad, other, bad], self.said(rows), whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["also"][:1]), ("not_established", why, ["payments_not_shown:" + ",".join(sorted(x["settlement"]["transaction"] for x in d))]))
        r = self.ask([None, bad, bad] + d, self.said(rows), whole=True)                              # each reason once, what cannot be used before the limits
        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("mandate_exceeded", "budget", ["not_a_payment_with_a_mandate", why]))
        r = self.ask([bad, None], self.said(rows), whole=True)                                       # nothing usable at all
        self.assertEqual((r["verdict"], r["reason"], r["also"], "total" in r), ("not_established", why, ["not_a_payment_with_a_mandate"], False))
        self.assertEqual([x["transaction"] for x in r["by_payment"]], [None, bad["settlement"]["transaction"]])
        r = self.ask(d[:2], self.said(rows[:2]) + [dict(self.said(rows[:2])[0], account="0x" + "77" * 20)], whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), ("not_established", "a_statement_is_of_another_account_or_token", [], 9000))

    def stopped(self):
        """One mandate that names a status list, one payment, and its bundle with the list of any second and value."""
        o, made = G.names_a_list(T.open_content([RANGE, budget(100), again(), self.only])), {}
        d = self.pay(o)

        def seal(iat, value, **kw):
            k = iat, value, str(kw)
            if k not in made:
                pack = G.sealed_pack(o, d["mandate"]["chain"].split("~~")[1], T.NOW + iat, value, **kw)
                made[k] = dict(d, mandate=dict(d["mandate"], pack=pack))
            return made[k]

        def ask(lists, block, max_age=300, key=T.OTHER.jwk, more=(), tolerance=sp.CLOCK_TOLERANCE, cancels=True):       # what a stop does to a payment already signed is tried apart, below
            return spend(copy.deepcopy([seal(*x[:2], **(x[2] if len(x) > 2 else {})) for x in lists]), T.USER.jwk, self.said([(d, T.NOW + block), *more]) + self.said(asset=SECOND), "major", key, max_age, tolerance=tolerance, stop_cancels_signed=cancels)
        return ask, d["settlement"]["transaction"]

    def test_a_stop_between_the_list_and_the_block(self):
        """SPEC 32.37 (g): the list at 0, the stop at 5, the block at 15. Not seen with the list from before it, and the answer says so."""
        ask, tx = self.stopped()
        stop = "mandate_status_invalid:" + tx
        r = ask([(0, 0)], 15)
        self.assertEqual((r["verdict"], r["does_not_show"]), ("mandate_respected", [*sp.DOES_NOT_SHOW, sp.NOT_DELIVERED, sp.STOP_NOT_SHOWN[0]]))
        self.assertEqual(r["by_payment"][0]["status"], [{"artifact": "open_payment", "status_as_of": T.NOW, "age": 15}])
        r = ask([(5, 1)], 15)                                                                        # 10 s: within the tolerance of the clocks (SPEC 32.46)
        self.assertEqual((r["verdict"], r["reason"], r["by_payment"][0]["status"]), ("not_established", stop, [{"artifact": "open_payment", "status_as_of": T.NOW + 5, "age": 10}]))
        for lists in ([(0, 0), (5, 1)], [(5, 1), (0, 0)], [(0, 0), (0, 0), (5, 1)]):                 # the one that shows the stop wins, and the payment's own row has it
            r = ask(lists, 15)
            self.assertEqual((r["verdict"], stop in [r["reason"]] + r["also"]), ("not_established", True))
            self.assertEqual([x["reasons"] for x in r["by_payment"] if x["state"] == "counted"], [["mandate_status_invalid"]])
        r = ask([(0, 0)], 15, max_age=14)
        self.assertEqual((r["verdict"], r["reason"], r["by_payment"][0]["status"][0]["age"]), ("not_established", "mandate_status_too_old:" + tx, 15))
        r = ask([(0, 1)], 200)
        self.assertEqual((r["verdict"], r["reason"]), ("mandate_exceeded", "paid_after_the_revocation"))      # positive control of what follows
        read, verify, given = sp.apc_v1.read, sp.apc_verify.verify_bundle, []                        # the verifier is asked both times of the bundle as given: an x402 v1 one has rules of its own (SPEC 32.42 (c))
        with mock.patch.object(sp.apc_v1, "read", lambda d, *a, **k: dict(read(d, *a, **k), as_read=1)), \
                mock.patch.object(sp.apc_verify, "verify_bundle", lambda d, *a, **k: given.append("as_read" not in d) or verify(d, *a, **k)):
            r = ask([(0, 1)], 200)
            self.assertEqual((r["verdict"], r["reason"]), ("mandate_exceeded", "paid_after_the_revocation"))
        self.assertEqual(given, [True, True])
        o = G.names_a_list(T.open_content([RANGE, budget(100), again(), self.only]))                 # two payments that claim one transaction are not one payment with two lists
        two = [self.pay(o), self.pay(o)]
        for x, value in zip(two, (0, 1)):
            x["mandate"]["pack"] = G.sealed_pack(o, x["mandate"]["chain"].split("~~")[1], T.NOW, value)
        two[1]["settlement"] = two[0]["settlement"]
        for docs in (two, two[::-1]):
            r = spend(copy.deepcopy(docs), T.USER.jwk, self.said([(two[0], T.NOW + 200)]) + self.said(asset=SECOND), "major", T.OTHER.jwk)
            self.assertEqual((r["verdict"], r["reason"], r["payments"]), ("not_established", "two_payments_in_one_transaction_and_no_index", 1))
        for lists, also in (([(0, 1), (100, 0)], []), ([(100, 0), (0, 1)], []), ([(0, 1), (0, 0)], []),         # a list as late, or later, says valid: the draft does not say that INVALID is for good (SPEC 32.46 (c))
                            ([(0, 1), (250, 0)], ["mandate_status_later_than_the_payment:" + tx])):
            r = ask(lists, 200)
            self.assertEqual((r["verdict"], sorted([r["reason"]] + r["also"]), r["by_payment"][0]["over"]), ("not_established", sorted([stop] + also), []), lists)
        for lists in ([(100, 1), (0, 0)], [(0, 0), (100, 1)], [(0, 1), (100, 0, {"signer": T.AGENT})]):         # valid before it, or by another key: still proven
            r = ask(lists, 200)
            self.assertEqual((r["verdict"], r["reason"]), ("mandate_exceeded", "paid_after_the_revocation"), lists)
        r = ask([(0, 0)], 15, key=None)                                                              # nobody's word on the list: no age
        self.assertEqual((r["verdict"], r["reason"], r["by_payment"][0]["status"]),
                         ("not_established", "mandate_status_key_not_given:" + tx, [{"artifact": "open_payment", "status_as_of": None, "age": None}]))
        r = ask([(0, 0)], 15, more=[("0xhidden", T.NOW + 20, -5)])
        self.assertEqual([x["status"] is None for x in r["by_payment"]], [False, True])
        r = ask([(0, 0, {"exp": T.NOW + 3000})], 3100, max_age=9999)                                 # the list had ended at the block: it says nothing then, not even its age; 3000: the pack is sealed by the real clock, and a slow suite gets here late
        self.assertEqual((r["verdict"], r["by_payment"][0]["status"]), ("not_established", [{"artifact": "open_payment", "status_as_of": None, "age": None}]))
        r = ask([(0, 0), (5, 1), (6, 1, {"signer": T.AGENT})], 15)      # two more bundles, each wrong in its way
        self.assertEqual([x["reasons"] for x in r["by_payment"] if x["state"] == "counted"], [["mandate_status_invalid", "mandate_status_not_signed_by_the_status_key:" + tx]])
        o = G.names_a_list(T.open_content([RANGE, budget(30), again(), self.only]))                  # past the limit, with a debit nobody shows: it has no list to speak of
        d = [self.pay(o, 2000), self.pay(o, 2000)]
        for x in d:
            x["mandate"]["pack"] = G.sealed_pack(o, x["mandate"]["chain"].split("~~")[1], T.NOW)
        r = spend(d, T.USER.jwk, self.said([(d[0], T.NOW + 1), (d[1], T.NOW + 2), ("0xhidden", T.NOW + 3, -5)]) + self.said(asset=SECOND), "major", T.OTHER.jwk)
        self.assertEqual((r["verdict"], r["does_not_show"]), ("mandate_exceeded", [sp.DOES_NOT_SHOW[0], sp.NOT_DELIVERED, sp.STOP_NOT_SHOWN[0], sp.PURCHASES]))

        def hop(mod, member, names, at, key, max_age, seen):                                         # both hops can name a list, and the first one not hold
            seen.append({"artifact": names[0], "status_as_of": {"open": None, "closed": 7}[names[0]], "status_snapshot_sha256": None})
            return {"open": "wrong", "closed": "mandate_status_invalid"}[names[0]]
        with mock.patch.object(sp.apc_guard, "status_unknown", hop):
            for tolerance, stopped, why in ((2, 7, ["wrong"]), (3, None, ["wrong", "mandate_status_invalid"])):      # a stop proven by one hop is not hidden by the other
                got = sp._status({"status": [(None, None, (("open", "o"), ("closed", "c")))]}, 10, None, 300, tolerance)
                self.assertEqual(([x["age"] for x in got[0]], got[1:]), ([None, 3], (stopped, why)))

    def test_every_order_of_list_stop_and_block(self):
        """Generated: a list is issued valid before the stop and revoked from it on; one or two bundles of the payment. The rule of SPEC 32.46 is written again here."""
        r, (ask, tx), seen = random.Random(32), self.stopped(), {}
        for _ in range(int(os.environ.get("APC_STOP_CASES") or 400)):
            block, stop, tolerance = r.choice((0, 15, 61, 62, 299, 300, 301, 302, 600)), r.choice((1, 5, 15, 16, 300, 301, 9999)), r.choice((60, 60, 0, 10, 300))
            lists = [(x, int(x >= stop)) for x in r.choices((0, 1, 5, 15, 16, 300, 301), k=r.choice((1, 1, 2)))]
            got = ask(lists, block, tolerance=tolerance)
            proven = any(v and tolerance < block - x <= 300 for x, v in lists)
            whys = ["mandate_status_" + ("too_old" if block - x > 300 else "invalid" if v else "later_than_the_payment") + ":" + tx for x, v in lists
                    if block - x > 300 or (v and block - x <= tolerance) or x > block]
            whys = list(dict.fromkeys(whys))
            if len(lists) > 1 and not any(v for _, v in lists):
                whys.insert(0, "a_payment_is_given_twice")
                whys = [w for w in whys if w == whys[0] or w in ["mandate_status_%s:%s" % (k, tx) for k in (
                    ["too_old"] * (block - lists[0][0] > 300) + ["later_than_the_payment"] * (lists[0][0] > block))]]      # the first one stays
            want = ("mandate_exceeded", ["paid_after_the_revocation"] + whys) if proven else ("not_established", whys) if whys else ("mandate_respected", [None])
            self.assertEqual((got["verdict"], [got.get("reason")] + got["also"]), want, (lists, stop, block, tolerance))
            self.assertEqual(ask(lists[::-1], block, tolerance=tolerance)["verdict"], got["verdict"], (lists, block))
            row = got["by_payment"][0]
            self.assertEqual(row["reasons"], [w.split(":")[0] for w in whys if ":" in w])
            self.assertEqual((row["over"], got["clock_tolerance"], sp.STOPPED in got.get("does_not_show", [])), (["paid_after_the_revocation"] * proven, tolerance, proven))
            if want[0] == "mandate_respected":
                self.assertIn(sp.STOP_NOT_SHOWN[0], got["does_not_show"])
                self.assertEqual([x["age"] for x in row["status"]], [block - lists[0][0]])
            k = (want[1][0] or "").split(":")[0], len(lists)
            seen[k] = seen.get(k, 0) + 1
        for k in (("", 1), ("paid_after_the_revocation", 1), ("paid_after_the_revocation", 2), ("mandate_status_invalid", 1), ("mandate_status_invalid", 2),
                  ("a_payment_is_given_twice", 2), ("mandate_status_too_old", 1), ("mandate_status_later_than_the_payment", 1)):
            self.assertGreater(seen.get(k, 0), 0, (k, seen))

    def test_what_does_not_prove_a_payment_after_a_revocation(self):
        """SPEC 32.46 (b): one row of its table at a time; the first is the positive control."""
        ask, tx = self.stopped()
        two = {"status_list": {"bits": 2, "lst": T.b64u(zlib.compress(bytes([2 << 6])))}}           # entry 3, suspended
        stop, exceeded = "mandate_status_invalid:" + tx, ("mandate_exceeded", "paid_after_the_revocation")
        for lists, block, kw, want in (([(0, 1)], 100, {}, exceeded), ([(0, 1)], 61, {}, exceeded), ([(0, 1)], 60, {}, ("not_established", stop)),
                                       ([(0, 1)], 1, {"tolerance": 0}, exceeded), ([(0, 1)], 0, {"tolerance": 0}, ("not_established", stop)),
                                       ([(1, 1)], 0, {"tolerance": 0}, ("not_established", stop)), ([(0, 1)], 300, {}, exceeded),
                                       ([(0, 1)], 301, {}, ("not_established", "mandate_status_too_old:" + tx)), ([(0, 1)], 301, {"max_age": 301}, exceeded),
                                       ([(0, 0, two)], 100, {}, ("not_established", "mandate_status_suspended:" + tx)),
                                       ([(0, 1, {"signer": T.AGENT})], 100, {}, ("not_established", "mandate_status_not_signed_by_the_status_key:" + tx)),
                                       ([(0, 1)], 100, {"key": None}, ("not_established", stop)),
                                       ([(0, 1, {"exp": T.NOW + 3000})], 3100, {"max_age": 9999}, ("not_established", "mandate_status_token_expired_at_capture:" + tx)),
                                       ([(0, 1, {"exp": T.NOW + 3000})], 2999, {"max_age": 9999}, exceeded)):
            with self.subTest(lists=lists, block=block, **{k: str(v) for k, v in kw.items()}):
                r = ask(lists, block, **kw)
                self.assertEqual((r["verdict"], r["reason"]), want)
        r = ask([(0, 1)], 100, more=[("0xhidden", T.NOW + 20, -5)])                                  # with a gap beside it: the breach is said first
        self.assertEqual((r["verdict"], r["reason"], r["also"]), (*exceeded, ["payments_not_shown:0xhidden"]))
        self.assertEqual(r["does_not_show"], [sp.DOES_NOT_SHOW[0], sp.NOT_DELIVERED, sp.STOPPED])
        r = ask([(0, 0, {"signer": T.AGENT}), (0, 1)], 100)                                          # another bundle of it with a list nobody vouches for: named, and it hides nothing
        self.assertEqual((r["verdict"], r["reason"], r["also"]), (*exceeded, ["mandate_status_not_signed_by_the_status_key:" + tx]))
        r = ask([(0, 1), (0, 1, {"signer": T.AGENT})], 100)                                          # what cannot be used is left out and named, and hides nothing (SPEC 32.64)
        self.assertEqual((r["verdict"], r["reason"], r["also"]), (*exceeded, ["mandate_status_not_signed_by_the_status_key:" + tx]))

    def test_signed_before_the_stop_and_settled_after(self):
        """SPEC 32.54: both rules on the same evidence. Without a word of the mandate on what is already signed the answer goes neither way; nobody's silence makes it respected."""
        ask, tx = self.stopped()
        real, at = sp.apc_verify.verify_bundle, [None]

        def signed(doc):
            rep = real(doc)
            if rep["mandate"].get("closed_hop"):
                rep["mandate"]["closed_hop"]["iat"] = at[0]
            return rep
        gap = {"before_the_stop": "signed_before_stop_settled_after"}
        with mock.patch.object(sp.apc_verify, "verify_bundle", signed):
            for at[0], tolerance, word in ((T.NOW - 61, 60, "before_the_stop"), (T.NOW - 60, 60, "the_clocks_can_differ"), (T.NOW, 60, "the_clocks_can_differ"), (T.NOW + 60, 60, "the_clocks_can_differ"),
                                           (T.NOW + 61, 60, "after_the_stop"), (T.NOW - 1, 0, "before_the_stop"), (T.NOW, 0, "the_clocks_can_differ"), (T.NOW + 1, 0, "after_the_stop"), (None, 60, "not_stated"), ("x", 60, "not_stated")):
                for cancels in (False, True):
                    with self.subTest(at=at[0], tolerance=tolerance, cancels=cancels):
                        r = ask([(0, 1)], 200, tolerance=tolerance, cancels=cancels)
                        breach = cancels or word == "after_the_stop"
                        why = gap.get(word, "settled_after_the_stop_and_not_shown_when_signed")
                        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("mandate_exceeded", "paid_after_the_revocation", []) if breach else ("not_established", why + ":" + tx, []))
                        row, = [x for x in r["by_payment"] if x["state"] == "counted"]
                        self.assertEqual((row["over"], row["reasons"]), (["paid_after_the_revocation"], []) if breach else ([], [why]))
                        self.assertEqual(row["stop"], {"stopped_at": T.NOW, "signed_at": at[0] if type(at[0]) is int else None, "settled_at": T.NOW + 200, "settled_after": 200, "signed": word,
                                                       "executable_until": T.NOW + 3599, "clock_tolerance": tolerance})
                        self.assertEqual((r["stop_cancels_signed"], r["budget_unit"], r["clock_tolerance"]), (True if cancels else "not_stated", "major", tolerance))
            at[0] = T.NOW - 900
            r = ask([(0, 1)], 200, cancels=False, more=[("0xhidden", T.NOW + 20, -5)])                  # beside a payment nobody shows
            self.assertEqual((r["verdict"], sorted(x.split(":")[0] for x in [r["reason"]] + r["also"])), ("not_established", ["payments_not_shown", "signed_before_stop_settled_after"]))
            r = ask([(0, 1)], 60, cancels=False)                                                        # settled within the tolerance: not shown to be after the stop at all
            self.assertEqual((r["reason"], r["by_payment"][0]["stop"]), ("mandate_status_invalid:" + tx, None))
            self.assertIsNone(ask([(0, 0)], 15)["by_payment"][0]["stop"])

    def test_a_limit_past_beside_a_payment_signed_before_the_stop(self):
        o = G.names_a_list(T.open_content([RANGE, budget(30), again(), self.only]))
        d = [self.pay(o, 2000), self.pay(o, 2000)]
        for x in d:
            x["mandate"]["pack"] = G.sealed_pack(o, x["mandate"]["chain"].split("~~")[1], T.NOW + 100, 1)
        r = spend(d, T.USER.jwk, self.said([(d[0], T.NOW + 1), (d[1], T.NOW + 200)]) + self.said(asset=SECOND), None, T.OTHER.jwk)
        tx = [x["settlement"]["transaction"] for x in d]
        self.assertEqual((r["verdict"], r["reason"], r["budget_unit"]), ("mandate_exceeded", "budget", "not_given"))
        self.assertEqual(r["also"], ["mandate_status_invalid:" + tx[0], "signed_before_stop_settled_after:" + tx[1]])

    def test_a_list_for_each_hop(self):
        """SPEC 32.46 (b): the open mandate names one list and the closed one another; what one proves is not hidden by the other."""
        lists = {n: "https://status.example/" + n for n in ("open_payment", "closed_payment")}
        o = T.issue(T.open_content([RANGE, budget(100), again(), self.only]), top={"status": {"status_list": {"idx": 3, "uri": lists["open_payment"]}}})
        d = T.disc(T.closed_content(1000, payment_instrument=self.inst))
        hop = T.AGENT.jws({"alg": "ES256", "typ": "kb+sd-jwt"}, {
            "_sd_alg": "sha-256", "delegate_payload": [{"...": T.digest(d)}], "iat": T.NOW, "aud": "a", "nonce": "n", "sd_hash": T.b64u(hashlib.sha256(o.encode("ascii")).digest()),
            "status": {"status_list": {"idx": 3, "uri": lists["closed_payment"]}}}) + "~" + d + "~"
        chain, arts = o[:-1] + "~~" + hop, [("open_payment", o), ("closed_payment", hop)]
        for (first, second), want, also in (((1, 0), "mandate_exceeded", []), ((0, 1), "mandate_exceeded", []), ((1, 1), "mandate_exceeded", []), ((0, 0), "mandate_respected", []),
                                            ((2, 1), "mandate_exceeded", ["mandate_status_suspended"]), ((1, 2), "mandate_exceeded", ["mandate_status_suspended"]),
                                            ((2, 0), "not_established", []), ((0, 2), "not_established", [])):
            tokens = {n: T.OTHER.jws({"alg": "ES256", "typ": "statuslist+jwt"}, {"sub": lists[n], "iat": T.NOW, "status_list": {"bits": 2, "lst": T.b64u(zlib.compress(bytes([v << 6])))}})
                      for n, v in zip(lists, (first, second))}
            with tempfile.TemporaryDirectory() as t:
                f = os.path.join(t, "p.json")
                T.AP2.build_evidence([{"name": n, "sd_jwt": x} for n, x in arts], f, keys={"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk},
                                     status_keys=dict.fromkeys(lists, T.OTHER.jwk), status_tokens=tokens)
                with open(f, encoding="utf-8") as fh:
                    pack = json.load(fh)
            doc = {"bundle_version": "apc-0.1", "payment_payload": T.payload(chain, 1000 * 10000), "mandate": {"profile": am.PROFILE, "pack": pack, "chain": chain}, "settlement": {"transaction": "0x%064x" % 7}}
            r = spend([doc], T.USER.jwk, self.said([(doc, T.NOW + 100)]) + self.said(asset=SECOND), "major", T.OTHER.jwk, stop_cancels_signed=True)
            self.assertEqual((r["verdict"], [x.split(":")[0] for x in r["also"]]), (want, also), (first, second, r.get("reason")))
            self.assertEqual([len(x["status"]) for x in r["by_payment"] if x["state"] == "counted"], [2] * (want != "not_established"))

    def test_the_names_in_a_pack_are_nobody_s_word(self):
        """SPEC 32.46 (c): two bundles of one payment, the second with the names of its two hops exchanged. A hop is the bytes its signer signed:
        a list that says valid of the closed mandate, under the name the other pack gives the open one, undoes no revocation."""
        lists = {"o": "https://status.example/o", "c": "https://status.example/c"}
        o = T.issue(T.open_content([RANGE, budget(100), again(), self.only]), top={"status": {"status_list": {"idx": 3, "uri": lists["o"]}}})
        d = T.disc(T.closed_content(1000, payment_instrument=self.inst))
        hop = T.AGENT.jws({"alg": "ES256", "typ": "kb+sd-jwt"}, {
            "_sd_alg": "sha-256", "delegate_payload": [{"...": T.digest(d)}], "iat": T.NOW, "aud": "a", "nonce": "n", "sd_hash": T.b64u(hashlib.sha256(o.encode("ascii")).digest()),
            "status": {"status_list": {"idx": 3, "uri": lists["c"]}}}) + "~" + d + "~"
        chain = o[:-1] + "~~" + hop

        def doc(names, said):
            """`names`: what the pack calls the open and the closed hop; `said`: (value, seconds after NOW) of the list of each."""
            tokens = {n: T.OTHER.jws({"alg": "ES256", "typ": "statuslist+jwt"}, {"sub": lists[k], "iat": T.NOW + at, "status_list": {"bits": 2, "lst": T.b64u(zlib.compress(bytes([v << 6])))}})
                      for n, k, (v, at) in zip(names, "oc", said)}
            with tempfile.TemporaryDirectory() as t:
                f = os.path.join(t, "p.json")
                T.AP2.build_evidence([{"name": n, "sd_jwt": x} for n, x in zip(names, (o, hop))], f, keys=dict(zip(names, (T.USER.jwk, T.AGENT.jwk))),
                                     status_keys=dict.fromkeys(names, T.OTHER.jwk), status_tokens=tokens)
                with open(f, encoding="utf-8") as fh:
                    pack = json.load(fh)
            return {"bundle_version": "apc-0.1", "payment_payload": T.payload(chain, 1000 * 10000), "mandate": {"profile": am.PROFILE, "pack": pack, "chain": chain}, "settlement": {"transaction": "0x%064x" % 7}}
        usual, exchanged = ("open_payment", "closed_payment"), ("closed_payment", "open_payment")
        for docs, want in (([doc(usual, ((1, 0), (0, 0)))], "paid_after_the_revocation"),                                               # positive control
                           ([doc(usual, ((1, 0), (0, 0))), doc(exchanged, ((1, 0), (0, 150)))], "paid_after_the_revocation"),           # the closed one valid later, under the open one's name
                           ([doc(exchanged, ((1, 0), (0, 150))), doc(usual, ((1, 0), (0, 0)))], "paid_after_the_revocation"),
                           ([doc(usual, ((1, 0), (0, 0))), doc(exchanged, ((0, 150), (0, 0)))], "mandate_status_invalid"),              # the open one valid later, under the closed one's name: no proof
                           ([doc(exchanged, ((0, 150), (0, 0))), doc(usual, ((1, 0), (0, 0)))], "mandate_status_invalid")):
            r = spend(docs, T.USER.jwk, self.said([(docs[0], T.NOW + 200)]) + self.said(asset=SECOND), "major", T.OTHER.jwk, stop_cancels_signed=True)
            self.assertEqual(r.get("reason", r["verdict"]).split(":")[0], want, [x["status"] for x in r["by_payment"]])

    def bundle(self, o, purchase, cents=1000, sent=True, payee=None, pid=None, before=T.NOW + 600):
        """One payment, or with sent=False one attempt, for `purchase`; `pid` is x402's payment-identifier, which nobody signs."""
        self.n += 1
        hop, chain = T.present(o, T.closed_content(cents, payment_instrument=self.inst, transaction_id=purchase, **({"payee": payee} if payee else {})), nonce="p%d" % self.n)
        d = {"bundle_version": "apc-0.1", "payment_payload": T.payload(chain, cents * 10000, before=before),
             "mandate": {"profile": am.PROFILE, "pack": T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, None), "chain": chain}}
        if pid:
            d["payment_payload"]["extensions"] = {"payment-identifier": {"info": {"required": False, "id": pid}}}
        return dict(d, settlement={"transaction": "0x%064x" % self.n}) if sent else d

    def test_two_payments_for_one_purchase(self):
        """SPEC 32.48 (b): the name of the purchase that the agent signed; the amounts, the order and the bundles beside them change nothing.
        Two payments for one purchase are a gap and never a limit: paid in two parts, or paid, refunded and paid again, is no breach of the mandate."""
        o, other = self.opened(), dict(T.MERCHANT, id="other-merchant", name="Other", website="https://other.example")
        a, tx = self.bundle(o, "one"), lambda d: d["settlement"]["transaction"]
        for b, twice, why in ((self.bundle(o, "one"), True, []), (self.bundle(o, "one", 700), True, []), (self.bundle(o, "two"), False, []),
                             (self.bundle(o, "one", payee=dict(T.MERCHANT, name="another name")), True, []),
                             (self.bundle(o, "one", payee=other), False, ["one_purchase_with_two_payees"])):
            for docs in ([a, b], [b, a]):
                for more in ([], [("0xhidden", T.NOW + 9, -5)], [("0xback", T.NOW + 2, 10 ** 7)]):      # the last: the first payment came back before the second
                    r = self.ask(docs, self.said([(a, T.NOW + 1), (b, T.NOW + 3)] + more), whole=True)
                    why = ["one_purchase_paid_twice"] * twice + why
                    gaps = ["payments_not_shown:0xhidden"] * (more[:1] == [("0xhidden", T.NOW + 9, -5)]) + [w + ":" + tx(b) for w in why]
                    want = ("not_established", gaps) if gaps else ("mandate_respected", [None])
                    self.assertEqual((r["verdict"], [r.get("reason")] + r["also"]), want)
                    rows = [x for x in r["by_payment"] if x["state"] == "counted"]
                    self.assertEqual([(x["over"], x["reasons"]) for x in rows], [([], []), ([], why)])
                    self.assertEqual([x["purchase"]["transaction_id"] for x in rows], [apc_purchase(d) for d in (a, b)])
                    self.assertIn(sp.PURCHASES, r["does_not_show"])
                    self.assertEqual(len(r["received"]), more[:1] == [("0xback", T.NOW + 2, 10 ** 7)])
                    why = why[twice:]
        r = self.ask([a], self.said([(a, T.NOW + 1)]), whole=True)
        self.assertNotIn(sp.PURCHASES, r["does_not_show"])
        three = [self.bundle(o, p) for p in ("one", "two", "one")]                        # not only the one before
        r = self.ask(three, self.said([(d, T.NOW + i) for i, d in enumerate(three)]), whole=True)
        self.assertEqual([(x["over"], x["reasons"]) for x in r["by_payment"]], [([], []), ([], []), ([], ["one_purchase_paid_twice"])])
        four = three + [self.bundle(o, "one")]                                            # said once in its row, whatever the number of payments before it
        r = self.ask(four, self.said([(d, T.NOW + i) for i, d in enumerate(four)]), whole=True)
        self.assertEqual((r["verdict"], r["by_payment"][3]["reasons"], len(r["also"])), ("not_established", ["one_purchase_paid_twice"], 1))
        o = self.opened([RANGE, budget(90), again(), self.only])
        over = [self.bundle(o, "big", 5000), self.bundle(o, "big", 5000)]                 # with a limit that is past, the limit is the reason and this is beside it
        r = self.ask(over, self.said([(d, T.NOW + i) for i, d in enumerate(over)]), whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["also"], r["by_payment"][1]["over"]), ("mandate_exceeded", "budget", ["one_purchase_paid_twice:" + tx(over[1])], ["budget"]))
        self.assertNotIn("one_purchase_paid_twice", sp.LIMITS)
        nameless = [self.bundle(o, "") for _ in range(2)]                                 # an empty name names nothing
        r = self.ask(nameless, self.said([(d, T.NOW + i) for i, d in enumerate(nameless)]), whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("not_established", "a_payment_names_no_purchase:" + tx(nameless[0]), ["a_payment_names_no_purchase:" + tx(nameless[1])]))
        self.assertEqual(self.ask(nameless[:1], self.said([(nameless[0], T.NOW)])), "mandate_respected")

    def test_the_x402_identifier_alone_proves_no_breach(self):
        """SPEC 32.48 (b): whoever holds a bundle can write it in, so one id on two purchases is a gap."""
        o, one, two = self.opened(), "pay_" + "a" * 20, "pay_" + "b" * 20
        for ids, want in (((one, one), "one_payment_identifier_on_two_payments"), ((one, two), "mandate_respected"), ((one, None), "mandate_respected"), ((None, None), "mandate_respected")):
            d = [self.bundle(o, "purchase-%d" % i, pid=p) for i, p in enumerate(ids)]
            r = self.ask(d, self.said([(x, T.NOW + i) for i, x in enumerate(d)]), whole=True)
            self.assertEqual((r.get("reason") or r["verdict"]).split(":")[0], want, ids)
            self.assertEqual([x["purchase"]["payment_identifier"] for x in r["by_payment"]], list(ids))
        d = [self.bundle(o, "same", pid=p) for p in (one, one)]                           # both names: the signed one decides
        self.assertEqual(self.ask(d, self.said([(x, T.NOW + i) for i, x in enumerate(d)])).split(":")[0], "one_purchase_paid_twice")

    def test_an_attempt_holds_its_amount_until_it_is_known(self):
        """SPEC 32.48 (c): signed and not shown sent. It can be paid up to the second before `validBefore`."""
        o = self.opened()
        paid, attempt = self.bundle(o, "one"), self.bundle(o, "one", 900, sent=False)
        use = lambda r: [x for x in r["by_payment"] if x["state"] in ("held", "not_paid")][0]
        for end, held in ((T.NOW + 598, True), (T.NOW + 599, True), (T.NOW + 600, False), (T.NOW + 9000, False)):
            for docs in ([paid, attempt], [attempt, paid]):
                r = self.ask(docs, self.said([(paid, T.NOW + 1)], end=end) + self.said(asset=SECOND, start=0, end=end), whole=True)
                row = use(r)
                gap = "an_attempt_can_still_be_paid:" + row["purchase"]["closed_mandate_sha256"]
                self.assertEqual((r["verdict"], [r.get("reason")] + r["also"], r["held"], r["total"], r["payments"]),
                                 ("not_established", [gap], 900, 1000, 1) if held else ("mandate_respected", [None], 0, 1000, 1), end)
                self.assertEqual((row["state"], row["transaction"], row["amount"], row["units"], row["reasons"], row["over"], row["total_so_far"]),
                                 ("held" if held else "not_paid", None, 900, 9 * 10 ** 6, [gap.split(":")[0]] * held, [], None))
        late, full = T.NOW + 9000, [(paid, T.NOW + 1)]
        self.assertEqual(self.ask([paid, attempt], self.said(full, end=late)), "mandate_respected")                      # positive control of what follows
        for sts in (self.said(full + [("0xhidden", T.NOW + 9, -9 * 10 ** 6)], end=late), self.said(full + [("0xlate", T.NOW + 4000, -5)], end=late), self.said([(paid, T.NOW + 1, -19 * 10 ** 6)], end=late),
                    self.said(full, end=late)[:1], [self.said(full, end=late)[0], self.said(full + [("0xsome", T.NOW + 9, -5)], end=late)[1]]):
            r = self.ask([paid, attempt], sts, whole=True)                                # a debit nobody explains, or no word of two nodes: it may be this one
            self.assertEqual((r["verdict"], r["held"], use(r)["state"]), ("not_established", 900, "held"))
            self.assertTrue(any(x.startswith("an_attempt_can_still_be_paid:") for x in r["also"]))
        with mock.patch.object(sp.apc_guard, "_window", lambda doc: None):                # nothing on the chain bounds it
            self.assertEqual(self.ask([paid, attempt], self.said(full, end=late), whole=True)["held"], 900)
        over = [self.bundle(o, p, c) for p, c in (("x", 5000), ("y", 4000), ("z", 2000))]
        r = self.ask(over + [attempt], self.said([(d, T.NOW + i) for i, d in enumerate(over)]) + self.said(asset=SECOND, start=0, end=T.NOW + 9), whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["held"], [x.split(":")[0] for x in r["also"]]), ("mandate_exceeded", "budget", 900, ["an_attempt_can_still_be_paid"]))
        near = self.bundle(o, "near", 5000, sent=False)                                   # held, it is no proof of a breach: 90 paid and 50 that can still be, of 100
        d = over[:2] + [near]
        r = self.ask(d, self.said([(x, T.NOW + i) for i, x in enumerate(over[:2])], end=T.NOW + 9), whole=True)
        self.assertEqual((r["verdict"], r["total"], r["held"], [x["over"] for x in r["by_payment"]]), ("not_established", 9000, 5000, [[], [], []]))

    def test_an_attempt_that_cannot_be_used(self):
        o = self.opened()
        paid, attempt = self.bundle(o, "one"), self.bundle(o, "two", sent=False)
        sts = self.said([(paid, T.NOW + 1)], end=T.NOW + 9000)
        same = {k: v for k, v in paid.items() if k != "settlement"}
        broken = copy.deepcopy(attempt)
        broken["payment_payload"]["payload"]["authorization"]["value"] = "1"
        for docs, want in (([paid, attempt], "mandate_respected"), ([paid, same], "a_payment_is_given_twice"), ([same, paid], "a_payment_is_given_twice"), ([paid, attempt, attempt], "a_payment_is_given_twice"),
                           ([paid, self.bundle(self.opened(iat=T.NOW - 1), "three", sent=False)], "two_mandates"), ([paid, broken], "check_failed"),
                           ([paid, dict(attempt, inclusion={})], "check_failed"), ([attempt], "payments_not_shown")):
            got = self.refused_or(docs, sts)
            self.assertEqual(got.split(":")[0] if want != "check_failed" or got != "refused" else want, want)
        self.assertEqual(self.ask([attempt], self.said(end=T.NOW + 9000)), "mandate_respected")       # nothing was paid under it, and nothing can be

    def test_an_attempt_beside_what_could_hide_it(self):
        o, late = self.opened(), T.NOW + 9000
        paid, attempt = self.bundle(o, "one"), self.bundle(o, "two", sent=False)
        second = self.said(asset=SECOND, start=0, end=late)

        def state(docs, sts, **kw):
            r = spend(copy.deepcopy(docs), T.USER.jwk, sts + second, "major", **kw)
            return [x["state"] for x in r["by_payment"] if x["transaction"] is None], r
        for more, want in (([("0xback", T.NOW + 9, 5)], "not_paid"), ([("0xbefore", T.NOW - 1, -5)], "not_paid"), ([("0xfirst", T.NOW, -5)], "held")):      # what came in, and what left before the mandate
            self.assertEqual(state([paid, attempt], self.said([(paid, T.NOW + 1)] + more, start=T.NOW - 9, end=late))[0], [want], more)
        # the same signed payment, sent and not: the one that is on the chain is counted, in whatever order
        same = {k: v for k, v in paid.items() if k != "settlement"}
        for docs in ([same, paid], [paid, same]):
            r = state(docs, self.said([(paid, T.NOW + 1)], end=late))[1]
            self.assertEqual((r["verdict"], r["reason"], r["total"], r["payments"], r["held"]), ("not_established", "a_payment_is_given_twice", 1000, 1, 0))
        # a mandate that names no account: the one of the attempt is read
        bare = self.bundle(self.opened([RANGE, budget(100), again()]), "three", sent=False)
        states, r = state([bare], self.said(end=late))
        self.assertEqual((states, r["verdict"], r["reason"], r["accounts"]), (["not_paid"], "not_established", "the_mandate_does_not_name_one_account", [NET + ":" + self.payer]))
        # an attempt whose mandate can name an account not shown
        with mock.patch.object(sp, "_hides_an_instrument", lambda mod, member, name: member["chain"] == attempt["mandate"]["chain"]):
            r = state([paid, attempt], self.said([(paid, T.NOW + 1)], end=late))[1]
            self.assertEqual((r["verdict"], r["reason"]), ("not_established", "the_mandate_can_name_an_account_not_shown"))
        # something that says it was sent is not an attempt, whatever it is
        with mock.patch.object(sp.apc_verify, "verify_bundle", self.real):
            self.assertEqual(state([attempt], self.said(end=T.NOW + 9))[0], ["held"])                   # positive control
            for part in sorted(sp.SENT):                # an empty member: the verifier refuses the bundle, and a refusal is no attempt
                with self.assertRaises(sp.apc_verify.Refusal, msg=part):
                    state([dict(attempt, **{part: {}})], self.said(end=T.NOW + 9))
            said = {"signers": ["0x" + "11" * 20], "source": "https://facilitator.example/supported", "fetched": "2026-12-28T00:00:00Z"}
            r = state([dict(attempt, bundle_version="apc-0.3", facilitator=said)], self.said(end=T.NOW + 9))[1]      # one the verifier reads: named as sent and not shown
            self.assertEqual((r["verdict"], r["reason"], [x["state"] for x in r["by_payment"]]), ("not_established", "payment_not_shown_executed_under_the_mandate", ["cannot_be_used"]))
        # revoked: the token does not know it
        o = G.names_a_list(T.open_content(self.usual))
        revoked = self.bundle(o, "four", sent=False)
        for value in (0, 1):
            revoked["mandate"]["pack"] = G.sealed_pack(o, revoked["mandate"]["chain"].split("~~")[1], T.NOW, value)
            for end, want in ((T.NOW + 9, "held"), (late, "not_paid")):
                self.assertEqual(state([revoked], self.said(end=end), status_key=T.OTHER.jwk)[0], [want], value)

    def refused_or(self, docs, sts):
        try:
            return self.ask(docs, sts)
        except sp.apc_verify.Refusal:
            return "refused"

    def test_every_mix_of_payments_and_attempts(self):
        """Generated: purchases, identifiers, attempts and the end of the statements at random; the rule of SPEC 32.48 is written again here."""
        o, r, seen = self.opened(), random.Random(48), {}
        for _ in range(int(os.environ.get("APC_PURCHASE_CASES") or 90)):
            specs = [(r.choice("abc"), r.choice((None, "x" * 16, "y" * 16)), r.random() < 0.7, r.choice((T.NOW + 100, T.NOW + 600))) for _ in range(r.choice((1, 2, 3, 3, 4)))]
            docs = [self.bundle(o, p, 10 * (i + 1), sent, pid=pid, before=before) for i, (p, pid, sent, before) in enumerate(specs)]
            end = r.choice((T.NOW + 50, T.NOW + 99, T.NOW + 100, T.NOW + 599, T.NOW + 600))
            paid = [(d, T.NOW + i) for i, (d, s) in enumerate(zip(docs, specs)) if s[2]]
            twice = any(a[0] == b[0] for a, b in itertools.combinations([s for s in specs if s[2]], 2))
            alike = any(a[0] != b[0] and a[1] and a[1] == b[1] for a, b in itertools.combinations([s for s in specs if s[2]], 2))
            held = sum(10 * (i + 1) for i, s in enumerate(specs) if not s[2] and end <= s[3] - 1)
            want = "not_established" if twice or alike or held else "mandate_respected"
            shuffled = r.sample(docs, len(docs))
            got = self.ask(shuffled, self.said(paid, end=end) + self.said(asset=SECOND, start=0, end=end), whole=True)
            self.assertEqual((got["verdict"], got["held"], got["payments"]), (want, held, len(paid)), (specs, end))
            seen[want, bool(held)] = seen.get((want, bool(held)), 0) + 1
        self.assertEqual(len(seen), 3, seen)

    def test_the_row_of_a_payment_that_cannot_be_used(self):
        """SPEC 32.37 (a): shown, so never `payments_not_shown`; the statements say what it moved, by its transaction as each network writes it."""
        o, seen = self.opened(), ("transaction", "state", "reasons", "units", "settled_at")
        good, junk = self.pay(o), {"bundle_version": "apc-0.1", "settlement": {"transaction": "0xABcd"}}
        why = "not_a_payment_with_a_mandate"
        rows = [(good, T.NOW), ("0xabCD", T.NOW + 1, -9)]
        r = self.ask([good, junk, dict(junk, settlement={"transaction": "0xabCD"})], self.said(rows), whole=True)      # the first of two on one transaction has it
        self.assertEqual([tuple(x[k] for k in seen) for x in r["by_payment"]][1:], [("0xABcd", "cannot_be_used", [why], 9, T.NOW + 1), ("0xabCD", "cannot_be_used", [why], None, None)])
        self.assertEqual(r["also"], [])
        r = self.ask([good, junk], self.said([rows[0], ("0xabcd", T.NOW - 1, -9)], start=T.NOW - 5), whole=True)          # before the mandate: not of it
        self.assertEqual([x["settled_at"] for x in r["by_payment"]], [T.NOW, None])
        r = self.ask([good, good], self.said(rows[:1]) + self.said([(good, T.NOW, -7)], asset=SECOND), whole=True)        # given twice, and good the first time
        self.assertEqual((r["reason"], r["also"]), ("a_payment_is_given_twice", ["one_transaction_pays_in_two_tokens:" + good["settlement"]["transaction"]]))
        self.assertEqual([(x["state"], x["settled_at"]) for x in r["by_payment"]], [("counted", T.NOW), ("cannot_be_used", None)])

    def events(self, moves, asset=T.USDC, account=None, start=T.NOW, end=T.NOW + 3600):
        """Two nodes' statements in format 2. moves: (bundle or transaction, index, time[, change[, the other address]])."""
        mv = [{"transaction": m[0]["settlement"]["transaction"] if isinstance(m[0], dict) else m[0], "index": m[1], "time": m[2],
               "change": m[3] if len(m) > 3 else -int(m[0]["payment_payload"]["payload"]["authorization"]["value"]), "counterparty": m[4] if len(m) > 4 else T.PAYEE.lower()} for m in moves]
        st = {"format": sp.FORMAT2, "network": NET, "asset": asset.lower(), "account": account or self.payer, "from_time": start, "to_time": end, "accounts": [
            {"address": (account or self.payer).lower(), "opening": 10 ** 12, "closing": 10 ** 12 + sum(m["change"] for m in mv), "movements": mv}]}
        return [dict(st, source=s) for s in "ab"]

    def at(self, doc, index, tx=None):
        """The payment with the place of its Transfer event, and in another payment's transaction when `tx` is that payment."""
        return dict(doc, settlement=(tx or doc)["settlement"], chain_tx={"network": NET, "log_transfer": {"logIndex": hex(index)}})

    def test_a_movement_is_a_chain_a_transaction_and_an_index(self):
        """SPEC 32.55, on the table that AMEP published for AP2 issue 424 (stafordtituss, 2026-12-30): what is given, what the account shows, the answer."""
        real, o = sp.apc_verify.verify_bundle, self.opened()
        with mock.patch.object(sp.apc_verify, "verify_bundle", lambda doc, *a, **k: real({k: v for k, v in doc.items() if k != "chain_tx"})):
            a, b, c = self.pay(o, 700), self.pay(o, 700), self.pay(o, 700)
            a, b, c = self.at(a, 0), self.at(b, 1, a), self.at(c, 7)
            tx, none = a["settlement"]["transaction"], self.events([], asset=SECOND, start=0)

            def ask(docs, sts):
                return self.ask(docs, sts + none, whole=True)
            for docs in ([a, b], [b, a]):                                                   # A and B in one transaction, each with its index: both kept
                r = ask(docs, self.events([(a, 0, T.NOW), (b, 1, T.NOW)]))
                self.assertEqual((r["verdict"], r["payments"], r["total"], [(x["transaction"], x["index"], x["state"]) for x in r["by_payment"]]), ("mandate_respected", 2, 1400, [(tx, 0, "counted"), (tx, 1, "counted")]))
            r = ask([a], self.events([(a, 0, T.NOW), (b, 1, T.NOW)]))                       # A, and its transaction moved twice the amount: the second transfer is named
            self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), ("not_established", "payments_not_shown:%s#1" % tx, [], 700))
            self.assertEqual([(x["index"], x["state"]) for x in r["by_payment"]], [(0, "counted"), (1, "not_shown")])
            r = ask([a, a], self.events([(a, 0, T.NOW), (c, 7, T.NOW + 5)]))                # A twice: and what it left out is still named
            self.assertEqual((r["verdict"], r["reason"], r["also"]), ("not_established", "a_payment_is_given_twice", ["payments_not_shown:%s#7" % c["settlement"]["transaction"]]))
            r = ask([a], self.events([(b, 1, T.NOW), (c, 7, T.NOW + 5)]))                   # A against two others of the same amount: neither is taken for it
            self.assertEqual((r["verdict"], r["reason"], r["also"]), ("not_established", "payments_not_shown:" + ",".join(sorted(("%s#1" % tx, "%s#7" % c["settlement"]["transaction"]))), ["no_node_reports_a_payment_shown:%s#0" % tx]))
            self.assertEqual(ask([a, self.at(b, 0, a)], self.events([(a, 0, T.NOW)]))["reason"], "two_payments_claim_one_movement")
            self.assertEqual(self.ask([a, b], self.said([(a, T.NOW, -14 * 10 ** 6)])), "two_payments_in_one_transaction_and_no_index")       # format 1 has the net alone
            r = ask([a], [self.events([(a, 0, T.NOW)])[0], self.said([(a, T.NOW)])[1]])
            self.assertEqual((r["verdict"], r["reason"].split(":")[0]), ("not_established", "the_nodes_disagree"))
            self.assertEqual(self.ask([a], self.said([(a, T.NOW)])), "mandate_respected")   # and the statements of before are read as before
            r = ask([a], self.events([(a, 0, T.NOW, -7 * 10 ** 6, "0x" + "ab" * 20)]))      # the right amount, at the right place, to somebody else
            self.assertEqual((r["verdict"], r["reason"], r["not_counted"]), ("not_established", "the_statement_pays_another_address:%s#0" % tx, [tx + "#0"]))
            self.assertEqual(ask([a], self.events([(a, 0, T.NOW, -7 * 10 ** 6 + 1)]))["reason"], "the_statement_moves_another_amount:%s#0" % tx)
            two = self.events([(a, 0, T.NOW), (tx, 3, T.NOW, -5)])                          # another event of its own transaction, in this token and in the other
            r = ask([a], two)
            self.assertEqual((r["verdict"], r["reason"]), ("not_established", "payments_not_shown:%s#3" % tx))
            self.assertEqual(self.ask([a], self.events([(a, 0, T.NOW)]) + self.events([(tx, 3, T.NOW, -5)], asset=SECOND, start=0)), "payments_not_shown:%s#3" % tx)
            r = ask([a], self.events([(a, 0, T.NOW), (tx, 2, T.NOW, 5, "0x" + "cd" * 20)]))     # what came in in the same transaction hides nothing and is subtracted from nothing
            self.assertEqual((r["verdict"], r["total"], [(x["transaction"], x["index"], x["from"], x["units"]) for x in r["received"]]), ("mandate_respected", 700, [(tx, 2, "0x" + "cd" * 20, 5)]))

            def inside(doc):
                rep = real({k: v for k, v in doc.items() if k != "chain_tx"})
                rep["checks"]["C1"] = "not_applicable:indirect_call"
                return rep
            with mock.patch.object(sp.apc_verify, "verify_bundle", inside):                 # on the chain two payments in one transaction need a contract that makes both calls (32.34 (d))
                r = ask([a, b], self.events([(a, 0, T.NOW), (b, 1, T.NOW), (tx, 5, T.NOW, -9)]))
                self.assertEqual((r["verdict"], r["reason"], "total" in r), ("not_established", "payment_inside_another_call:" + tx, False))
                self.assertEqual([(x["index"], x["state"]) for x in r["by_payment"]], [(0, "cannot_be_used"), (1, "cannot_be_used")])

    def test_a_cap_of_the_reader(self):
        """SPEC 32.59 (a): a limit that the mandate does not state, in a window that ends with each payment; never called a breach of the mandate."""
        o, h = self.opened(), 1800
        d = [self.pay(o, c) for c in (3000, 2000, 1000, 2500)]
        sts = self.said([(d[0], T.NOW), (d[1], T.NOW + h - 1), (d[2], T.NOW + h), (d[3], T.NOW + h + 1)], end=T.NOW + 2 * h) + self.said(asset=SECOND, start=0, end=T.NOW + 2 * h)

        def ask(period, docs=d, sts=sts, key=T.USER.jwk):
            r = spend(copy.deepcopy(docs), key, sts, "major", period=period)
            return r["verdict"], r.get("reason"), r["also"], r["period_cap"] and tuple(r["period_cap"][k] for k in ("highest", "reached_at", "outcome")), r
        self.assertEqual(ask(None)[:4], ("mandate_respected", None, [], None))
        # 3000+2000 at the second one; exactly half an hour after the first it is outside: 2000+1000, then 2000+1000+2500
        self.assertEqual(ask((5500, h))[:4], ("mandate_respected", None, [], (5500, T.NOW + h + 1, "within")))
        got = ask((5499, h))
        self.assertEqual(got[:4], ("over_the_reader_s_cap", "period_cap", [], (5500, T.NOW + h + 1, "over")))
        self.assertEqual((got[4]["total"], [x["over"] for x in got[4]["by_payment"]]), (8500, [[]] * 4))
        self.assertEqual(ask((5500, h + 1))[3], (6000, T.NOW + h, "over"))
        self.assertEqual(ask((3000, 1))[3], (3000, T.NOW, "within"))
        self.assertEqual(ask((2999, 1))[3], (3000, T.NOW, "over"))
        self.assertEqual(ask((5000, h), d[:2], sts[2:] + self.said([(d[0], T.NOW), (d[1], T.NOW)]))[3], (5000, T.NOW, "within"))       # two in one second
        # beside each other kind of answer
        tx = d[3]["settlement"]["transaction"]
        self.assertEqual(ask((5000, h), d[:3])[:4], ("not_established", "payments_not_shown:" + tx, [], (5000, T.NOW + h - 1, "not_established")))
        self.assertEqual(ask((4999, h), d[:3])[:4], ("over_the_reader_s_cap", "period_cap", ["payments_not_shown:" + tx], (5000, T.NOW + h - 1, "over")))
        tight = self.opened([RANGE, budget(20), again(), self.only])
        e = [self.pay(tight, 1500) for _ in range(2)]
        both = self.said([(e[0], T.NOW), (e[1], T.NOW + 1)]) + sts[2:]
        self.assertEqual(ask((2999, h), e, both)[:4], ("mandate_exceeded", "budget", [], (3000, T.NOW + 1, "over")))
        self.assertEqual(ask((3000, h), e, both)[3], (3000, T.NOW + 1, "not_established"))                      # beside a breach of the mandate it is not said to be respected
        self.assertEqual(ask((1, h), d, sts, T.OTHER.jwk)[:4], ("not_established", "open_mandate_not_signed_by_the_user_key", [], (0, None, "not_established")))
        self.assertEqual(ask((1, h), d, [])[3], (0, None, "not_established"))
        for text, want in (("5500/3600", (5500, 3600)), ("1/1", (1, 1))):
            self.assertEqual(sp.period_cap(text), want)
        for text in ("", "0/1", "1/0", "-1/1", "1", "1/", "/1", "1/1/1", "1.5/1", " 1/1", "1/1 ", "1/1\n", "01/1", "\u0661/1", "1" * 16 + "/1", "1/" + "1" * 10):
            self.assertRaises(ValueError, sp.period_cap, text)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(sp.main(["x", "--user-key", "a", "--period-cap", "0/1", "b"]), 64)
            self.assertEqual(sp.main(["x", "--user-key", "a", "--period-cap", "1/1", "--period-cap", "1/1", "b"]), 64)

    def test_what_came_back(self):
        """SPEC 32.58 (a): gross and returned apart, the total untouched; a payee is told from anybody else only where the statement names the sender."""
        real, o = sp.apc_verify.verify_bundle, self.opened()
        with mock.patch.object(sp.apc_verify, "verify_bundle", lambda doc, *a, **k: real({k: v for k, v in doc.items() if k != "chain_tx"})):
            a, far, tx = self.at(self.pay(o, 700), 0), "0x" + "cd" * 20, lambda i: "0x%064x" % (1000 + i)
            none = self.events([], asset=SECOND, start=0)
            for more, want in (([(tx(1), 0, T.NOW + 5, 3 * 10 ** 6), (tx(2), 0, T.NOW + 6, 10 ** 6, far)], (4 * 10 ** 6, 3 * 10 ** 6, [True, False])), ([(tx(2), 0, T.NOW + 6, 10 ** 6, far)], (10 ** 6, 0, [False])), ([], (0, 0, [])),
                               ([(tx(1), 0, T.NOW + 5, 9 * 10 ** 6)], (9 * 10 ** 6, 9 * 10 ** 6, [True]))):       # more than was paid
                r = self.ask([a], self.events([(a, 0, T.NOW), *more]) + none, whole=True)
                row = next(x for x in r["by_token"] if x["asset"] == T.USDC.lower())
                self.assertEqual((r["verdict"], r["total"], row["paid"], row["received"], row["returned_by_payees"], [x["from_a_payee"] for x in r["received"]]), ("mandate_respected", 700, 7 * 10 ** 6, *want))
                self.assertEqual(row["net"], row["paid"] - row["received"])
            r = self.ask([a], self.said([(a, T.NOW), ("0xback", T.NOW + 5, 5)]), whole=True)
            self.assertEqual(([x["returned_by_payees"] for x in r["by_token"]], [x["from_a_payee"] for x in r["received"]]), (["not_stated", 0], ["not_stated"]))
            small = self.opened([RANGE, budget(6), again(), self.only])                         # what came back opens no room under the total
            b = self.at(self.pay(small, 700), 0)
            r = self.ask([b], self.events([(b, 0, T.NOW), (tx(1), 0, T.NOW + 5, 7 * 10 ** 6)]) + none, whole=True)
            self.assertEqual((r["verdict"], r["reason"], r["by_token"][0]["returned_by_payees"]), ("mandate_exceeded", "budget", 7 * 10 ** 6))

    def test_the_grammar_of_format_2(self):
        x = self.at(self.pay(self.opened()), 4)
        good = self.events([(x, 4, T.NOW), (x, 5, T.NOW, 3)])[0]
        self.assertEqual(sorted(v[:2] for v in sp.read_statement(good).values()), [(T.NOW, -10 ** 7), (T.NOW, 3)])

        def bad(f):
            d = copy.deepcopy(good)
            f(d, d["accounts"][0], d["accounts"][0]["movements"])
            with self.assertRaises(ValueError):
                sp.read_statement(d)
        for f in (lambda d, a, m: m.append(dict(m[0])), lambda d, a, m: m[1].update(index=4), lambda d, a, m: m[0].pop("index"), lambda d, a, m: m[0].update(index=None), lambda d, a, m: m[0].update(index=True),
                  lambda d, a, m: m[0].update(index=-1), lambda d, a, m: m[0].update(index="4"), lambda d, a, m: m[0].update(x=1), lambda d, a, m: m[0].pop("counterparty"),
                  lambda d, a, m: m[0].update(counterparty="0x" + "AB" * 20), lambda d, a, m: m[0].update(transaction=m[0]["transaction"][:-1]), lambda d, a, m: m[0].update(transaction="0x" + "AB" * 32),
                  lambda d, a, m: m[0].update(change=0), lambda d, a, m: m[0].update(change=1.0), lambda d, a, m: m[1].update(time=T.NOW + 1), lambda d, a, m: m[1].update(time=T.NOW - 1),
                  lambda d, a, m: d["accounts"].append(copy.deepcopy(a)), lambda d, a, m: d["accounts"].clear(), lambda d, a, m: a.update(address="0x" + "11" * 20), lambda d, a, m: a.update(x=1),
                  lambda d, a, m: d.update(network="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"), lambda d, a, m: d.update(format=sp.FORMAT), lambda d, a, m: d.update(format="apc-spend-statement/3"), lambda d, a, m: d.update(x=1)):
            bad(f)
        short = copy.deepcopy(good)
        short["accounts"][0]["closing"] += 1
        with self.assertRaisesRegex(sp.Open, "the_movements_do_not_give_the_balance"):
            sp.read_statement(short)

    def test_a_payment_inside_another_call_beside_the_others(self):
        """Neither respected nor exceeded, alone and with others; a limit that the others are past is the verdict, and names it in `also` (SPEC 32.64)."""
        o, real, inside = self.opened([RANGE, budget(80), again(), self.only]), sp.apc_verify.verify_bundle, []

        def f(doc):
            rep = real(doc)
            if doc["settlement"]["transaction"] in inside:
                rep["checks"]["C1"] = "not_applicable:indirect_call"
            return rep
        d = [self.pay(o, x) for x in (5000, 4000, 1000)]                                             # 50, 40 and 10 of 80: the first two are past it
        rows = [(x, T.NOW + i) for i, x in enumerate(d)]
        with mock.patch.object(sp.apc_verify, "verify_bundle", f):
            for i, also, total in ((2, ["budget"], 9000), (0, [], 5000), (1, [], 6000)):
                inside[:] = [d[i]["settlement"]["transaction"]]
                want = "payment_inside_another_call:" + inside[0]
                for docs in itertools.permutations(d):
                    r = self.ask(docs, self.said(rows), whole=True)
                    self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), ("mandate_exceeded", also[0], [want], total) if also else ("not_established", want, [], total))
                    self.assertEqual([(x["transaction"], x["state"], x["units"], x["settled_at"]) for x in r["by_payment"]],
                                     [(y["settlement"]["transaction"], "cannot_be_used" if k == i else "counted", (5, 4, 1)[k] * 10 ** 7, T.NOW + k) for k, y in enumerate(d)])
                r = self.ask([d[i]], self.said(rows), whole=True)
                self.assertEqual((r["verdict"], r["reason"], "total" in r), ("not_established", want, False))
            r = self.ask(d, self.said(rows) + self.said([(d[1], T.NOW + 1, -7)], asset=SECOND), whole=True)       # it moves two tokens: a row for each
            self.assertEqual([(x["asset"], x["state"], x["units"]) for x in r["by_payment"]][1:3], [(T.USDC, "cannot_be_used", 4 * 10 ** 7), (SECOND, "cannot_be_used", 7)])
            r = self.ask(d, [self.said(rows)[0], self.said(rows[:1] + rows[2:])[1]], whole=True)     # the nodes differ on it: the row stays one, with no time
            self.assertEqual([(x["state"], x["settled_at"]) for x in r["by_payment"]], [("counted", T.NOW), ("counted", T.NOW + 2), ("cannot_be_used", None)])
            self.assertEqual((r["reason"], r["also"]), (want, ["the_nodes_disagree:" + T.USDC.lower()]))

    def test_an_unrelated_debit_in_the_window(self):
        """Asked by XFuel-Lab (x402 issue 3500): the payment is tied to its transaction by (authorizer, nonce); of the other debit nothing
        says whose it is, so it is never waved through as noise, and never hides a breach (SPEC 32.34 (d))."""
        o = self.opened()
        d, x = [self.pay(o, 5000), self.pay(o, 4000), self.pay(o, 2000)], self.pay(self.opened([RANGE, budget(50), again(), self.only]), 100)
        rows, noise = [(y, T.NOW + i) for i, y in enumerate(d)], ("0xnoise", T.NOW + 9, -5)
        self.assertEqual(self.ask(d[:2], self.said(rows[:2])), "mandate_respected")
        self.assertEqual(self.ask(d[:2], self.said(rows[:2] + [noise])), "payments_not_shown:0xnoise")
        self.assertEqual(self.ask(d[:2], self.said(rows[:2] + [(x, T.NOW + 9)])), "payments_not_shown:" + x["settlement"]["transaction"])
        self.assertEqual(self.ask(d[:2] + [x], self.said(rows[:2] + [(x, T.NOW + 9)])), "two_mandates")
        r = self.ask(d, self.said(rows + [noise]), whole=True)
        self.assertEqual((r["verdict"], r["total"], r["also"]), ("mandate_exceeded", 11000, ["payments_not_shown:0xnoise"]))
        tx = d[0]["settlement"]["transaction"]
        self.assertEqual(self.ask(d[:1], self.said([(d[0], T.NOW, 0)])), "no_node_reports_a_payment_shown:" + tx)       # listed, and nothing moved
        r = self.ask(d[:1], self.said([(d[0], T.NOW)], end=T.NOW + 4000) + self.said([(tx, T.NOW + 3601, -5)], asset=SECOND, start=0, end=T.NOW + 4000), whole=True)     # two times for one transaction
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "the_account_paid_after_the_mandate:" + tx))
        self.assertEqual([(x["asset"], x["state"]) for x in r["by_payment"]], [(T.USDC, "counted"), (SECOND, "after_the_mandate")])
        more = self.said([(d[0], T.NOW, -5 * 10 ** 7 - 1)])                                        # one more unit in the payment's own transaction
        self.assertEqual(self.ask(d[:1], more), "the_statement_moves_another_amount:" + d[0]["settlement"]["transaction"])

    def test_uses_and_their_spacing(self):
        o = self.opened([RANGE, budget(100), self.only])
        d = [self.pay(o), self.pay(o)]
        self.assertEqual(self.ask(d, self.said([(d[0], T.NOW), (d[1], T.NOW + 1)])), "used_more_than_once")
        self.assertEqual(self.ask(d[:1], self.said([(d[0], T.NOW)])), "mandate_respected")
        o = self.opened([RANGE, budget(100), again(n=2), self.only])
        d = [self.pay(o), self.pay(o), self.pay(o)]
        self.assertEqual(self.ask(d, self.said([(x, T.NOW + i) for i, x in enumerate(d)])), "max_occurrences")
        self.assertEqual(self.ask(d[:2], self.said([(x, T.NOW + i) for i, x in enumerate(d[:2])])), "mandate_respected")
        o = self.opened([RANGE, budget(100), again("DAILY"), self.only], exp=T.NOW + 10 ** 6)
        d = [self.pay(o), self.pay(o)]
        for docs in (d, d[::-1]):                           # in the order of the chain's times, however the bundles are given
            self.assertEqual(self.ask(docs, self.said([(d[0], T.NOW), (d[1], T.NOW + 86400)], end=T.NOW + 10 ** 6)), "mandate_respected")
        self.assertEqual(self.ask(d, self.said([(d[0], T.NOW), (d[1], T.NOW + 86399)], end=T.NOW + 10 ** 6)), "too_soon_for_the_frequency")

    def test_the_time_of_the_mandate(self):
        exp = T.NOW + 3600
        o = self.opened()
        d = [self.pay(o), self.pay(o)]
        ends = [(d[0], T.NOW), (d[1], exp)]                 # at iat and at exp: both inside
        for extra, want in (([], "mandate_respected"), ([("0xbefore", T.NOW - 1, -5)], "mandate_respected"), ([("0xafter", exp + 1, -5)], "the_account_paid_after_the_mandate:0xafter"), ([("0xback", exp + 1, 5)], "mandate_respected"),
                            ([("0xin", exp, -5)], "payments_not_shown:0xin"), ([("0xin", T.NOW, -5)], "payments_not_shown:0xin"), ([("0xcame", T.NOW + 9, 5)], "mandate_respected")):
            self.assertEqual(self.ask(d, self.said(ends + extra, start=T.NOW - 5, end=exp + 5)), want, extra)
        self.assertEqual([self.ask(d, self.said(ends, end=e) + self.said(asset=SECOND, start=0, end=e), whole=True).get("final") for e in (exp, exp + 1)], [False, True])
        self.assertEqual(self.ask(d, self.said([(d[0], T.NOW + 1), (d[1], exp)], start=T.NOW + 1)), "a_statement_starts_after_the_mandate")
        self.assertEqual(self.ask(d, self.said(ends, end=exp) + self.said(asset=SECOND, start=0, end=T.NOW + 7), whole=True)["as_of"], T.NOW + 7)
        d = [self.pay(self.opened(exp=None))]               # a mandate with no end: nothing is late, and what was paid before it began stays outside
        r = self.ask(d, self.said([(d[0], T.NOW), ("0xbefore", T.NOW - 1, -5)], start=T.NOW - 5, end=T.NOW + 10 ** 7), whole=True)
        self.assertEqual((r["verdict"], r["final"]), ("mandate_respected", False))
        o = self.opened(nbf=T.NOW + 100)                    # from the later nbf: before it no payment is the mandate's
        d = [self.pay(o)]
        self.assertEqual(self.ask(d, self.said([("0xearly", T.NOW + 99, -5), (d[0], T.NOW + 100)])), "mandate_respected")
        self.assertEqual(self.ask(d, self.said([("0xthen", T.NOW + 100, -5), (d[0], T.NOW + 100)])), "payments_not_shown:0xthen")
        o = self.opened(iat=None, exp=None)                 # no iat: from the beginning; no exp: never final
        d = [self.pay(o)]
        self.assertEqual(self.ask(d, self.said([(d[0], T.NOW)], start=1)), "a_statement_starts_after_the_mandate")
        r = self.ask(d, self.said([(d[0], T.NOW)], start=0), whole=True)
        self.assertEqual((r["verdict"], r["final"]), ("mandate_respected", False))

    def test_which_mandate_and_which_account(self):
        o = self.opened()
        d = [self.pay(o), self.pay(o), self.pay(self.opened([RANGE, budget(50), again(), self.only]))]
        two = self.said([(x, T.NOW + i) for i, x in enumerate(d)])
        self.assertEqual(self.ask(d[:2], self.said([(d[0], T.NOW), (d[1], T.NOW + 1)])), "mandate_respected")
        self.assertEqual(self.ask(d, two), "two_mandates")
        self.assertEqual(self.ask([d[0], dict(d[0], settlement={"transaction": "0x" + "cd" * 32})], two), "a_payment_is_given_twice")      # one use, two transactions
        self.assertEqual(self.ask([d[0], dict(d[1], settlement=d[0]["settlement"])], two), "two_payments_in_one_transaction_and_no_index")     # two uses, one transaction
        plain = dict(T.INSTRUMENT, payee_address=T.PAYEE)
        other = dict(self.inst, id="%s:0x%s" % (NET, "77" * 20))
        for allowed, reason in (([self.inst, plain], "the_mandate_does_not_name_one_account"), ([plain], "the_mandate_does_not_name_one_account"),
                                ([self.inst, other], "needs_the_statements_of_two_nodes:%s:%s:%s" % (NET, "0x" + "77" * 20, T.USDC)),      # SPEC 32.37 (c)
                                ([self.inst, {"...": T.digest(T.disc(other))}], "the_mandate_can_name_an_account_not_shown")):
            o = self.opened([RANGE, budget(100), again(), {"type": "payment.allowed_payment_instruments", "allowed": allowed}])
            x = self.pay(o, inst=allowed[0])
            self.assertEqual(self.ask([x], self.said([(x, T.NOW)])), reason)
        o = self.opened([RANGE, budget(100), again(), {"type": "payment.allowed_payment_instruments", "allowed": [other]}])
        x = self.pay(o, inst=other)                         # the instrument is another account than the one that paid
        self.assertEqual(self.ask([x], self.said([(x, T.NOW)])), "check_failed:MP4=failed:instrument_names_another_account")
        o = self.opened([RANGE, budget(100), again(), {"type": "payment.allowed_payment_instruments", "allowed": [plain]}])
        x = self.pay(o, inst=plain)
        T.PAYER = self.key + 1
        y = self.pay(o, inst=plain)
        self.assertEqual(self.ask([x, y], self.said([(x, T.NOW), (y, T.NOW + 1)])), "the_mandate_does_not_name_one_account")
        T.PAYER = self.key
        for cons, reason, kw in (([self.only], "mandate_without_an_amount_limit", {}), ([RANGE, self.only], "mandate_respected", {}),
                                 ([again(), self.only], "check_failed:MP3=failed:recurrence_without_amount_range_or_budget", {}),
                                 ([self.only], "mandate_respected", {"payment_amount": {"amount": 1000, "currency": "USD"}})):
            x = self.pay(self.opened(cons, **kw))
            self.assertEqual(self.ask([x], self.said([(x, T.NOW)])), reason)
        o = self.opened([self.only])                        # no limit binds the currency: one payment in dollars, one in euros
        x, y = self.pay(o), self.pay(o)
        chain = T.present(o, T.closed_content(500, payment_instrument=self.inst, payment_amount={"amount": 500, "currency": "EUR"}), nonce="eur")
        y["mandate"].update(chain=chain[1], pack=T.pack([("open_payment", o), ("closed_payment", chain[0])], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, None))
        y["payment_payload"] = T.payload(chain[1], 500 * 10000, asset=T.EURC, domain=("EURC", "2"))
        for docs in ([x, y], [y, x]):
            self.assertEqual(self.ask(docs, self.said([(x, T.NOW)])), "two_currencies")

    def test_a_check_that_is_not_verified(self):
        o = self.opened()
        bare = dict(T.INSTRUMENT, id=self.inst["id"])       # no payee_address: MP4 is not evaluated
        for x, reason in ((self.pay(o, 6000), "amount_over_the_mandate"),
                          (self.pay(self.opened([RANGE, budget(100), again(), {"type": "payment.allowed_payment_instruments", "allowed": [bare]}]), inst=bare),
                           "payment_not_shown_executed_under_the_mandate"),
                          (self.pay(o, extra=[("restriction", T.restriction(o, [dict(RANGE), {"type": "x.unknown"}]))]), "check_open:MP5,MP7"),
                          (self.pay(self.opened(self.usual + [{"type": "payment.reference", "conditional_transaction_id": "x"}])), "check_open:MP3")):
            self.assertEqual(self.ask([x], self.said([(x, T.NOW)])), reason)

    def test_purchase_payee_and_amount_are_three_findings(self):
        """SPEC 32.53 (a): what the mandate does not state is said, and never read as a match."""
        shop, other = {"type": "payment.allowed_payees", "allowed": [dict(T.MERCHANT)]}, {"type": "payment.allowed_payees", "allowed": [dict(T.MERCHANT, id="other-merchant", name="Other")]}
        exact = {"payment_amount": {"amount": 1000, "currency": "USD"}}
        for cons, kw, cents, payee, amount, want in (
                ([budget(100), self.only], {}, 1000, "not_stated", "not_stated", "mandate_respected"),            # a total is no limit of one payment
                ([RANGE, self.only], {}, 1000, "not_stated", "within", "mandate_respected"), ([RANGE, self.only], {}, 5000, "not_stated", "within", "mandate_respected"),
                ([self.only], exact, 1000, "not_stated", "equal", "mandate_respected"), ([RANGE, shop, self.only], exact, 1000, "matches", "equal", "mandate_respected"),
                ([self.only], dict(exact, payee=dict(T.MERCHANT)), 1000, "matches", "equal", "mandate_respected"),
                ([RANGE, self.only], {}, 5001, "not_stated", "over", "amount_over_the_mandate"), ([self.only], exact, 1001, "not_stated", "over", "amount_over_the_mandate"),
                ([RANGE, self.only], exact, 6000, "not_stated", "over", "amount_over_the_mandate"), ([dict(RANGE, max=900), self.only], exact, 1000, "not_stated", "over", "amount_over_the_mandate"),
                ([self.only], exact, 999, "not_stated", "differs", "check_failed:MP3=failed:preset_changed:payment_amount"),      # less than the price is not past a limit
                ([dict(RANGE, min=2000), self.only], {}, 1000, "not_stated", "differs", "check_failed:MP3=failed:amount_out_of_range"),
                ([dict(RANGE, currency="EUR"), self.only], {}, 6000, "not_stated", "differs", "check_failed:MP3=failed:currency_differs"),
                ([RANGE, other, self.only], {}, 1000, "differs", "within", "another_payee"), ([RANGE, other, self.only], {}, 6000, "differs", "over", "another_payee"),
                ([RANGE, shop, other, self.only], {}, 1000, "differs", "within", "another_payee"),
                ([budget(5), self.only], {}, 1000, "not_stated", "not_stated", "budget")):
            with self.subTest(want=want, cents=cents, payee=payee, amount=amount):
                x = self.pay(self.opened(cons, **kw), cents)
                rep = self.real({k: v for k, v in x.items() if k != "settlement"})
                self.assertEqual(rep["mandate"]["stated"], {"purchase": "not_stated", "payee": payee, "amount": amount})
                r = self.ask([x], self.said([(x, T.NOW)]), whole=True)
                self.assertEqual(r.get("reason", r["verdict"]), want)
                if not want.startswith("check_failed"):
                    self.assertEqual((r["verdict"], r["by_payment"][0]["against_the_mandate"]), ("mandate_respected" if want == "mandate_respected" else "mandate_exceeded", rep["mandate"]["stated"]))
                    self.assertEqual(set(r["by_payment"][0]["over"]), {k for k, there in (("another_payee", payee == "differs"), ("amount_over_the_mandate", amount == "over"), ("budget", want == "budget")) if there})
        x = self.pay(self.opened(self.usual + [{"type": "payment.reference", "conditional_transaction_id": "x"}]))
        self.assertEqual(self.real({k: v for k, v in x.items() if k != "settlement"})["mandate"]["stated"]["purchase"], "names_an_open_checkout")

    def test_a_limit_past_beside_something_else_wrong(self):
        """SPEC 32.53 (c), in pairs: what is proven past is said with what is missing beside it; a defect of the payment's own proof still keeps it out."""
        unknown, hidden = {"type": "x.unknown"}, {"type": "payment.allowed_payees", "allowed": [{"...": T.digest(T.disc(dict(T.MERCHANT)))}]}
        tx = lambda x: x["settlement"]["transaction"]
        for more, also in ((unknown, "a_term_of_the_mandate_is_not_read"), (hidden, "a_term_of_the_mandate_is_not_read")):
            x, y = (self.pay(self.opened([RANGE, more, self.only]), c) for c in (6000, 1000))
            r = self.ask([x], self.said([(x, T.NOW)]), whole=True)
            self.assertEqual((r["verdict"], r["reason"], r["also"], r["by_payment"][0]["reasons"]), ("mandate_exceeded", "amount_over_the_mandate", [also + ":" + tx(x)], [also]))
            self.assertEqual(self.ask([y], self.said([(y, T.NOW)])), "check_open:MP3")                    # alone, what is not read is no breach and no respect
        o = self.opened([RANGE, budget(100), again(), self.only])
        x, y = self.pay(o, 6000), self.pay(o, 1000)
        r = self.ask([x, y], self.said([(x, T.NOW), (y, T.NOW + 1), ("0xhidden", T.NOW + 9, -5)]), whole=True)
        self.assertEqual((r["verdict"], r["reason"], r["also"], [a["over"] for a in r["by_payment"]]), ("mandate_exceeded", "amount_over_the_mandate", ["payments_not_shown:0xhidden"], [["amount_over_the_mandate"], [], []]))
        r = self.ask([x], self.said(), whole=True)                                                         # signed past the limit, and paid according to nobody
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "no_node_reports_a_payment_shown:" + tx(x)))
        unsent = {k: v for k, v in x.items() if k != "settlement"}
        with mock.patch.object(sp.apc_verify, "verify_bundle", self.real):                                  # never sent: nothing was paid
            self.assertEqual(self.ask([unsent], self.said()), "check_failed:MP3=failed:amount_out_of_range")
        out = self.pay(self.opened([RANGE, {"type": "payment.allowed_payment_instruments", "allowed": [dict(T.INSTRUMENT, id="another", payee_address=T.PAYEE)]}]), 6000)
        self.assertEqual(self.ask([out], self.said([(out, T.NOW)])), "check_failed:MP3=failed:amount_out_of_range")       # one failure of another kind beside it: out, as before

    def test_every_token_of_the_currency(self):
        x = self.pay(self.opened())
        one, none = self.said([(x, T.NOW)]), self.said(asset=SECOND)
        self.assertEqual(spend([x], T.USER.jwk, one, "major").get("reason"), "needs_the_statements_of_two_nodes:" + SECOND)
        self.assertEqual(self.ask([x], one + none), "mandate_respected")
        self.assertEqual(self.ask([x], one + none[:1]), "needs_the_statements_of_two_nodes:" + SECOND)
        self.assertEqual(self.ask([x], one + none + self.said(asset=T.EURC)), "a_statement_is_of_another_account_or_token")
        self.assertEqual(self.ask([x], one + self.said(asset=SECOND, account="0x" + "77" * 20)), "a_statement_is_of_another_account_or_token")
        self.assertEqual(self.ask([x], self.said() + self.said([(x, T.NOW)], asset=SECOND)), "no_node_reports_a_payment_shown:" + x["settlement"]["transaction"])
        self.assertEqual(self.ask([x], one + self.said([(x, T.NOW)], asset=SECOND)), "one_transaction_pays_in_two_tokens:" + x["settlement"]["transaction"])
        self.assertEqual(self.ask([x], one + self.said([("0xhidden", T.NOW, -5)], asset=SECOND)), "payments_not_shown:0xhidden")


MINT, TOKEN = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", ss.TOKENS[0]
OWNER, ELSE = (sol.b58encode(sol.ed25519_public(hashlib.sha256(x).digest())) for x in (b"owner", b"else"))
ATA, FAR, AUX = sol.ata(OWNER, MINT, TOKEN), sol.ata(ELSE, MINT, TOKEN), sol.ata(OWNER, sol.SPL_TOKEN, TOKEN)
PDA = sol.ata(ELSE, sol.SPL_TOKEN, TOKEN)           # an address off the curve, as a program's
T0 = 1790000000


def tx(sig, t, moves, transfers, keys=(), err=None):
    """A transaction as a node gives it (jsonParsed). moves: {token account: (before, after)}, None where it does not exist. The first of `keys` signs."""
    ks = list(dict.fromkeys(list(keys) + list(moves) + [TOKEN] * bool(moves or transfers)))

    def bal(w):
        return [{"accountIndex": ks.index(k), "mint": MINT, "owner": OWNER, "uiTokenAmount": {"amount": str(v[w])}} for k, v in moves.items() if v[w] is not None]
    return {"sig": sig, "blockTime": t, "keys": ks, "err": err, "meta": {"preTokenBalances": bal(0), "postTokenBalances": bal(1), "innerInstructions": [{"instructions": [
        {"programId": TOKEN, "parsed": {"type": "transferChecked", "info": {"source": a, "destination": b, "tokenAmount": {"amount": str(n)}}}} for a, b, n in transfers[1:]]}]},
        "transaction": {"message": {"accountKeys": [{"pubkey": k, "signer": k in keys[:1]} for k in ks], "instructions": [
            {"programId": TOKEN, "parsed": {"type": "transfer", "info": {"source": a, "destination": b, "amount": str(n)}}} for a, b, n in transfers[:1]]}}}


def junk(sig, t, named):
    """A stranger's transaction that names these accounts and no token program, as a validator gives it: no token balances (SPEC 32.65 (a)).
    The last account named comes from a lookup table, as in a transaction of version 0."""
    x = tx(sig, t, {}, [], [ELSE, "BGUMAp9Gq7iTEuizy4pqaxsTyUCBK68MDfK752saRPUY", *named])
    x["transaction"]["message"]["accountKeys"][-1]["source"] = "lookupTable"
    x["transaction"]["message"]["instructions"] = [{"programId": "BGUMAp9Gq7iTEuizy4pqaxsTyUCBK68MDfK752saRPUY", "accounts": x["keys"][2:], "data": "3Bxs"}]
    return x


def stripped(x):
    """The same transaction from a node that hides what it moves: no token program among the keys, no balances."""
    ks = [dict(k, pubkey=ELSE if k["pubkey"] in ss.TOKENS else k["pubkey"]) for k in x["transaction"]["message"]["accountKeys"]]
    return dict(x, meta=dict(x["meta"], preTokenBalances=[], postTokenBalances=[]), transaction={"message": dict(x["transaction"]["message"], accountKeys=ks)})


class SolanaNode:
    def __init__(self, txs, hide=lambda addr, x: False, page=1000, oldest=0, no_time=(), lost=()):
        self.txs, self.hide, self.page, self.oldest, self.no_time, self.lost = sorted(txs, key=lambda x: -x["blockTime"]), hide, page, oldest, no_time, lost

    def __call__(self, url, method, params):
        if method == "getSignaturesForAddress":
            seen = [x for x in self.txs if params[0] in x["keys"] and not self.hide(params[0], x)]
            if "before" in params[1]:
                seen = seen[[x["sig"] for x in seen].index(params[1]["before"]) + 1:]
            return [{"signature": x["sig"], "blockTime": None if x["sig"] in self.no_time else x["blockTime"], "err": x.get("err")} for x in seen[:self.page]]
        if method == "getTransaction":
            if params[1]["maxSupportedTransactionVersion"] != 1 and params[0] == "p2":       # p2 is of version 1: a node refuses it to a reader of version 0; a higher ceiling would take a format nobody has read
                raise SystemExit("no answer to getTransaction: -32015")
            return next(dict(x, blockTime=None if x["sig"] in self.no_time + self.lost else x["blockTime"]) for x in self.txs if x["sig"] == params[0])
        if method == "getAccountInfo":
            now = {}
            for x in reversed(self.txs):
                for w in ("preTokenBalances", "postTokenBalances"):
                    now.update({x["keys"][b["accountIndex"]]: None for b in x["meta"]["preTokenBalances"]} if w[1] == "r" else
                               {x["keys"][b["accountIndex"]]: b for b in x["meta"][w]})
            b = now.get(params[0])
            return {"value": b and {"owner": TOKEN, "data": {"parsed": {"info": {"tokenAmount": b["uiTokenAmount"], "owner": b["owner"], "mint": b["mint"]}}}}}
        return {"getFirstAvailableBlock": lambda: self.oldest, "getBlocks": lambda: [params[0]], "getBlockTime": lambda: params[0]}[method]()


class EvmNode:
    """A block every 2 s from T0; logs: (block, transaction, from, to, value), or (block, transaction, payer, None, nonce) for an AuthorizationUsed; the account starts with 1000."""
    def __init__(self, logs, head=5000, final=4000, drop=lambda x: False, cap=10 ** 9):
        self.logs, self.head, self.final, self.drop, self.cap, self.asked = logs, head, final, drop, cap, []

    def __call__(self, url, method, params, tries=8):
        if method == "eth_chainId":
            return hex(84532)
        if method == "eth_blockNumber":
            return hex(self.head)
        if method == "eth_getBlockByNumber":
            n = self.final if params[0] == "finalized" else int(params[0], 16)
            return {"number": hex(n), "timestamp": hex(T0 + 2 * n)}
        if method == "eth_getLogs":
            span = int(params[0]["toBlock"], 16) - int(params[0]["fromBlock"], 16) + 1
            self.asked.append(span)
            if span > self.cap:
                raise SystemExit("block range too large")
            lo, hi, tp = int(params[0]["fromBlock"], 16), int(params[0]["toBlock"], 16), params[0]["topics"]
            out = []
            for i, x in enumerate(self.logs):
                top = [ss.USED, "0x" + x[2][2:].rjust(64, "0"), x[4]] if x[3] is None else [ss.TRANSFER] + ["0x" + a[2:].rjust(64, "0") for a in x[2:4]]
                if lo <= x[0] <= hi and all(t in (None, top[j]) for j, t in enumerate(tp)) and not self.drop(x):
                    out.append({"blockNumber": hex(x[0]), "logIndex": hex(i), "transactionHash": x[1], "topics": top, "data": "0x" if x[3] is None else hex(x[4])})
            return out
        who = "0x" + params[0]["data"][-40:]
        return hex(1000 + sum(v * ((c == who) - (a == who)) for b, _, a, c, v in self.logs if c is not None and b <= int(params[1], 16)))


class Statement(unittest.TestCase):
    """apc_statement.py against nodes that omit, cut, cap, lag, or show a transaction that hides a payment."""
    OUT = [(ATA, FAR, 10)]
    TXS = [tx("fund0", T0 - 900, {ATA: (None, 40)}, [(FAR, ATA, 40)], [ELSE]), tx("fund", T0 - 500, {ATA: (40, 100)}, [(FAR, ATA, 70), (ATA, FAR, 10)], [ELSE]),
           tx("failed", T0, {ATA: (100, 100)}, OUT, [OWNER], err={"InstructionError": [0, "Custom"]}), tx("p1", T0, {ATA: (100, 90)}, OUT, [OWNER]),
           tx("p2", T0 + 200, {ATA: (90, 80)}, OUT, [OWNER]), tx("p3", T0 + 9000, {ATA: (80, 70)}, OUT, [OWNER])]

    def tearDown(self):
        ss.rpc = self.rpc

    def setUp(self):
        self.rpc = ss.rpc

    def solana(self, node, end=T0 + 9500, owner=OWNER, swap=()):
        ss.rpc = lambda url, method, params: dict(swap)[params[0]] if method == "getTransaction" and params[0] in swap else node(url, method, params)
        try:
            return [(a["opening"], a["closing"], [(m["transaction"], m["change"]) for m in a["movements"]]) for a in ss.solana("", MINT, owner, T0, end)]
        except SystemExit as e:
            return str(e).replace(ATA, "ATA")

    def evm(self, node, end=T0 + 7000):
        ss.rpc = node
        try:
            a, = ss.evm("", "eip155:84532", "0x" + "aa" * 20, "0x" + "11" * 20, T0 + 100, end)
            return a["opening"], a["closing"], [(m["transaction"], m["change"]) for m in a["movements"]]
        except SystemExit as e:
            return str(e)

    def test_solana(self):
        whole = [(100, 70, [("p1", -10), ("p2", -10), ("p3", -10)])]
        self.assertEqual(self.solana(SolanaNode(self.TXS)), whole)
        self.assertEqual(self.solana(SolanaNode(self.TXS, page=1)), whole)                  # a node that caps its pages
        self.assertEqual(self.solana(SolanaNode(self.TXS), end=T0 + 300), [(100, 80, [("p1", -10), ("p2", -10)])])
        for name in ("p1", "p2", "p3"):                                                     # one left out, the last included
            self.assertIn(self.solana(SolanaNode(self.TXS, hide=lambda a, x: x["sig"] == name), end=T0 + 300 if name == "p3" else T0 + 9500), (
                "a movement is missing before p%d" % (int(name[1]) + 1), "the balance is not the one of the last movement: ATA"))
        self.assertEqual(self.solana(SolanaNode(self.TXS, hide=lambda a, x: x["blockTime"] < T0 + 5000)),      # a node that keeps the last hours only
                         "the node's history of ATA does not go back to FROM")
        spent = self.TXS + [tx("p4", T0 + 9100, {ATA: (70, 0)}, [(ATA, FAR, 70)], [OWNER])]
        for txs in (self.TXS, spent):                                                       # a node that lists nothing of an account that is there
            self.assertEqual(self.solana(SolanaNode(txs, hide=lambda a, x: True)), "the node has the account ATA and lists no transaction of it")
        self.assertEqual(self.solana(SolanaNode([], hide=lambda a, x: True)), [])           # no account at all
        late = [tx("back", T0 + 9200, {ATA: (0, 5)}, [(FAR, ATA, 5)], [ELSE])]               # it was there, empty, before the first one listed
        self.assertEqual(self.solana(SolanaNode(spent + late, hide=lambda a, x: x["sig"] != "back")), "the node's history of ATA does not go back to FROM")
        back = spent + [tx("refill", T0 + 9200, {ATA: (0, 100)}, [(FAR, ATA, 100)], [ELSE])]
        shut = spent + [tx("close", T0 + 9200, {ATA: (0, None)}, [], [OWNER])]
        for txs in (spent, back, shut):                 # it lists the payments under the owner that signed them, and not under the account: empty, refilled, closed
            self.assertEqual(self.solana(SolanaNode(txs, hide=lambda a, x: a == ATA and x["blockTime"] >= T0)), "the node lists p1, and not among the transactions of ATA")
            self.assertEqual(self.solana(SolanaNode(txs, hide=lambda a, x: a == ATA)), "the node lists p1, and not among the transactions of ATA")
        lent = [self.TXS[0], tx("ok", T0 - 100, {ATA: (40, 40)}, [], [OWNER]), tx("taken", T0 + 50, {ATA: (40, 0)}, [(ATA, FAR, 40)], [ELSE]),
                tx("given", T0 + 60, {ATA: (0, 40)}, [(FAR, ATA, 40)], [ELSE])]      # before FROM the owner lets a delegate spend; the delegate's payment is not the owner's to list
        self.assertEqual(self.solana(SolanaNode(lent)), [(40, 40, [("taken", -40), ("given", 40)])])
        self.assertEqual(self.solana(SolanaNode(lent[:3], hide=lambda a, x: a == ATA)), "the node lists ok, and not among the transactions of ATA")
        self.assertEqual(self.solana(SolanaNode(lent, hide=lambda a, x: a == ATA and x["sig"] != "fund0")), "the node lists ok, and not among the transactions of ATA")
        made = self.TXS[:5] + [tx("made", T0 + 300, {ATA: (80, 75), AUX: (None, 5)}, [(ATA, AUX, 5)], [OWNER]), tx("taken", T0 + 400, {AUX: (5, 0)}, [(AUX, FAR, 5)], [ELSE])]
        done = self.TXS + [tx("fund2", T0 - 400, {AUX: (None, 50)}, [(FAR, AUX, 50)], [ELSE]), tx("taken", T0 + 300, {AUX: (50, 0)}, [(AUX, FAR, 50)], [ELSE]),
                           tx("close", T0 + 400, {AUX: (0, None)}, [], [OWNER])]
        for txs, name in ((made, "made"), (done, "close")):                                 # the owner's transaction that makes the account, or closes it, is all that shows it
            self.assertEqual(len(self.solana(SolanaNode(txs))), 2)
            self.assertEqual(self.solana(SolanaNode(txs, hide=lambda a, x: a == AUX)), "the node lists %s, and not among the transactions of %s" % (name, AUX))
        same = [self.TXS[0], tx("in", T0 - 100, {ATA: (40, 45)}, [(FAR, ATA, 5)], [ELSE]), tx("ok", T0 - 100, {ATA: (40, 40)}, [], [OWNER])]
        self.assertEqual(self.solana(SolanaNode(same)), [(45, 45, [])])                  # two in one second before FROM: the owner's last is not the account's last
        tail = self.TXS[:2] + [tx("no", T0 - 100, {ATA: (100, 100)}, self.OUT, [OWNER], err={"InstructionError": [0, "Custom"]})] + self.TXS[2:]
        self.assertEqual(self.solana(SolanaNode(tail, page=1)), whole)                      # a page that ends on a failed one before FROM is not the end
        dust = SolanaNode([])                                                               # the address holds lamports and is no token account
        self.assertEqual(self.solana(lambda u, m, p: {"value": {"owner": "1" * 32, "data": ["", "base64"]}} if m == "getAccountInfo" else dust(u, m, p)), [])
        away = tx("away", T0 - 800, {ATA: (40, 40)}, [], [OWNER])                            # the owner of an account can be changed (SetAuthority): it is another's from then on
        away["meta"]["postTokenBalances"][0]["owner"] = ELSE
        theirs = tx("theirs", T0 - 700, {ATA: (40, 45)}, [(FAR, ATA, 5)], [ELSE])
        for b in theirs["meta"]["preTokenBalances"] + theirs["meta"]["postTokenBalances"]:
            b["owner"] = ELSE
        self.assertEqual(self.solana(SolanaNode([self.TXS[0], away])), [(0, 0, [])])
        self.assertEqual(self.solana(SolanaNode([self.TXS[0], away, theirs])), [(0, 0, [])])
        self.assertEqual(self.solana(SolanaNode([self.TXS[0], away, theirs, tx("idle", T0 - 600, {}, [], [OWNER])])), [])
        again = tx("again", T0 - 600, {AUX: (None, 7)}, [], [ELSE])                         # an address closed and made again for another mint is not this token's
        again["meta"]["postTokenBalances"][0]["mint"] = TOKEN
        used = [self.TXS[0], tx("aux", T0 - 800, {AUX: (None, 9)}, [(FAR, AUX, 9)], [OWNER]), tx("shut", T0 - 700, {AUX: (9, None)}, [(AUX, FAR, 9)], [OWNER]), again]
        self.assertEqual(sorted(self.solana(SolanaNode(used))), [(0, 0, []), (40, 40, [])])
        self.assertEqual(self.solana(SolanaNode(self.TXS, oldest=T0 - 1999)), "this node's history does not go back to FROM")
        self.assertEqual(self.solana(SolanaNode(self.TXS, oldest=T0 - 2000)), whole)
        self.assertEqual(self.solana(SolanaNode(self.TXS, no_time=("p2",))), "the node gives no time for a transaction of ATA")
        self.assertEqual(self.solana(SolanaNode(self.TXS, lost=("p2",))), "the node lists p2 and does not have it, or gives no time for it")
        for pre, post, moves in ((90, 95, [(ATA, FAR, 10), (FAR, ATA, 15)]), (90, 90, [(FAR, ATA, 10), (ATA, FAR, 10)])):   # a payment out, covered by one in
            self.assertEqual(self.solana(SolanaNode(self.TXS[:4] + [tx("mix", T0 + 200, {ATA: (pre, post)}, moves, [OWNER])])),
                             "mix moves the token into the account and out of it: not a statement")
        self.assertEqual(self.solana(SolanaNode(self.TXS[:4] + [tx("odd", T0 + 200, {ATA: (90, 80)}, [], [OWNER])])),
                         "odd moves the token in a way this tool does not read")
        own = [tx("fund2", T0 - 400, {AUX: (None, 50)}, [(FAR, AUX, 50)], [ELSE]), tx("spent", T0 + 300, {AUX: (50, 0)}, [(AUX, FAR, 50)], [ELSE]),
               tx("moved", T0 + 400, {ATA: (80, 75), AUX: (0, 5)}, [(ATA, AUX, 5)], [OWNER])]
        got = self.solana(SolanaNode(self.TXS[:5] + own))               # another account of the owner, spent by a delegate; then one to the other
        self.assertEqual(sorted(got), [(50, 5, [("spent", -50), ("moved", 5)]), (100, 75, [("p1", -10), ("p2", -10), ("moved", -5)])])
        self.assertEqual(self.solana(SolanaNode(self.TXS + own[:2])), whole)                # the limit: no transaction of the owner shows that account
        gone = [tx("moved", T0 + 300, {ATA: (80, 75), AUX: (None, 5)}, [(ATA, AUX, 5)], [OWNER]), tx("closed", T0 + 400, {AUX: (5, None)}, [(AUX, FAR, 5)], [OWNER])]
        got = self.solana(SolanaNode(self.TXS[:5] + gone))              # an account the node no longer lists: the owner's transactions show it
        self.assertEqual(sorted(got), [(0, 0, [("moved", 5), ("closed", -5)]), (100, 75, [("p1", -10), ("p2", -10), ("moved", -5)])])

    def test_a_stranger_names_the_account(self):
        """SPEC 32.65 (a): a transaction that names no token program moves nothing, wherever it stands; what a node hides behind one is still an error"""
        whole = [(100, 70, [("p1", -10), ("p2", -10), ("p3", -10)])]
        times = {"before the first": T0 - 950, "the last before FROM": T0 - 1, "the first after FROM": T0, "between two payments": T0 + 100, "the last": T0 + 9400, "after TO": T0 + 9600}
        for named in ([ATA], [OWNER], [ATA, OWNER], [OWNER, ATA]):
            for page in (1000, 2, 1):
                for n in range(1, len(times) + 1):
                    for some in itertools.combinations(times, n) if page == 1 or n < 3 else [tuple(times)]:
                        got = self.solana(SolanaNode(self.TXS + [junk("j%d" % i, times[w], named) for i, w in enumerate(some)], page=page))
                        self.assertEqual(got, whole, (named, page, some))
        many = [junk("m%d" % i, T0 - 400 + i, [ATA]) for i in range(30)]                       # pages with nothing else before FROM
        self.assertEqual(self.solana(SolanaNode(self.TXS + many, page=7)), whole)
        self.assertEqual(self.solana(SolanaNode(self.TXS + many, page=7, lost=("m3",))), "the node lists m3 and does not have it, or gives no time for it")
        late = [x for x in self.TXS if x["blockTime"] >= T0]                                    # the node keeps nothing before FROM but the stranger's: no opening balance
        self.assertEqual(self.solana(SolanaNode(late + many)), "the node's history of ATA does not go back to FROM")
        self.assertEqual(self.solana(SolanaNode(self.TXS + many, hide=lambda a, x: x["sig"][0] != "m")), "the node has the account ATA and lists no transaction of it")
        for i, x in enumerate(self.TXS):                                                        # a real movement dressed as one of those
            if x["sig"] not in ("fund0", "failed"):
                got = self.solana(SolanaNode(self.TXS + many, page=7), swap={x["sig"]: stripped(x)})
                self.assertIn(got, ("a movement is missing before p1", "a movement is missing before p2", "a movement is missing before p3", "the balance is not the one of the last movement: ATA"), x["sig"])
                keeps = dict(stripped(x), meta=x["meta"])                                       # no token program, and balances: it is read, not left out
                self.assertEqual(self.solana(SolanaNode(self.TXS), swap={x["sig"]: keeps}), whole, x["sig"])

        made = [tx("made", T0 + 10, {ATA: (None, 5)}, [(FAR, ATA, 5)], [ELSE]), tx("shut", T0 + 20, {ATA: (5, None)}, [(ATA, FAR, 5)], [OWNER])]
        self.assertEqual(self.solana(SolanaNode(made), swap={x["sig"]: dict(stripped(x), meta=x["meta"]) for x in made}), [(0, 0, [("made", 5), ("shut", -5)])])      # balances on one side only
        there = self.TXS[:3] + [tx("out", T0 + 10, {ATA: (100, 90)}, self.OUT, [OWNER]), tx("back", T0 + 20, {ATA: (90, 100)}, [(FAR, ATA, 10)], [ELSE])]
        mute = {x["sig"]: dict(x, meta=dict(x["meta"], preTokenBalances=[], postTokenBalances=[])) for x in there[3:]}
        self.assertEqual(self.solana(SolanaNode(there), swap=mute), "a movement is missing before out")         # the token program is named and the node gives no balances: not left out
        fee = tx("fee", T0 + 300, {ATA: (80, 85)}, [(FAR, ATA, 5)], [ELSE])
        fee["transaction"]["message"]["instructions"].append({"programId": "1" * 32, "parsed": {"type": "transfer", "info": {"source": ELSE, "destination": ATA, "lamports": 5}}})
        self.assertEqual(self.solana(SolanaNode(self.TXS[:5] + [fee])), [(100, 85, [("p1", -10), ("p2", -10), ("fee", 5)])])          # a transfer of SOL is not one of the token

    def test_a_stranger_among_random_histories(self):
        """An account that is funded, spends, is closed and made again, with a stranger's transactions anywhere: the same statement as without them"""
        r = random.Random(65)
        for case in range(150):
            has, txs = None, []
            for i, t in enumerate(sorted(r.sample(range(T0 - 5000, T0 + 9000), r.randrange(1, 9)))):
                if not has:
                    now = r.randrange(1, 50)
                    txs.append(tx("t%d" % i, t, {ATA: (has, now)}, [(FAR, ATA, now)], [ELSE]))
                else:
                    now = r.choice((None, 0, r.randrange(has)))
                    txs.append(tx("t%d" % i, t, {ATA: (has, now)}, [(ATA, FAR, has - (now or 0))], [OWNER]))
                has = now
            alone = self.solana(SolanaNode(txs))
            self.assertIsInstance(alone, list, case)
            extra = [junk("j%d" % i, r.randrange(T0 - 6000, T0 + 9900), r.sample([ATA, OWNER], r.choice((1, 2)))) for i in range(r.randrange(1, 9))]
            self.assertEqual(self.solana(SolanaNode(txs + extra, page=r.choice((1, 2, 3, 1000)))), alone, case)
            gone = r.choice(txs)                                                                # one movement hidden, by leaving it out or behind such a transaction
            if alone and gone["meta"]["preTokenBalances"] != gone["meta"]["postTokenBalances"] and gone["blockTime"] >= T0:
                self.assertIsInstance(self.solana(SolanaNode(txs + extra), swap={gone["sig"]: stripped(gone)}), str, case)
                self.assertIsInstance(self.solana(SolanaNode(txs + extra, hide=lambda a, x: x["sig"] == gone["sig"])), str, case)

    def test_a_stranger_sends_in_another_way(self):
        """SPEC 32.65 (b): a batch, and an account given to the owner"""
        def batch(x):
            x["transaction"]["message"]["instructions"] = [{"programId": TOKEN, "parsed": {"type": "batch", "info": {"instructions": [i["parsed"] for i in x["transaction"]["message"]["instructions"]]
                                                                                                                      + [i["parsed"] for i in x["meta"]["innerInstructions"][0]["instructions"]]}}}]
            x["meta"]["innerInstructions"] = []
            return x
        dust = batch(tx("dust", T0 + 300, {ATA: (80, 83)}, [(FAR, ATA, 1), (FAR, ATA, 2)], [ELSE]))
        self.assertEqual(self.solana(SolanaNode(self.TXS[:5] + [dust])), [(100, 83, [("p1", -10), ("p2", -10), ("dust", 3)])])
        both = batch(tx("both", T0 + 300, {ATA: (80, 83)}, [(ATA, FAR, 1), (FAR, ATA, 4)], [OWNER]))
        self.assertEqual(self.solana(SolanaNode(self.TXS[:5] + [both])), "both moves the token into the account and out of it: not a statement")
        dust["transaction"]["message"]["instructions"][0].pop("parsed")                         # a node that does not say what the batch holds
        self.assertEqual(self.solana(SolanaNode(self.TXS[:5] + [dust])), "dust moves the token in a way this tool does not read")

        def gift(before, after, moves, signer=ELSE, owner=OWNER, t=T0 + 300):
            x = tx("gift", t, {AUX: (before, after)}, moves, list(dict.fromkeys([signer, owner])))
            for b in x["meta"]["preTokenBalances"]:
                b["owner"] = ELSE
            for b in x["meta"]["postTokenBalances"]:
                b["owner"] = owner
            return x
        for named in ("multisigAuthority", "multisigOwner", None):                             # the owner is a multisig account of the token program: its members sign for it, and what it pays is not hidden
            for inside in (False, True):
                x = tx("made", T0 + 300, {AUX: (None, 6)}, [(FAR, AUX, 10), (AUX, FAR, 4)], [ELSE, OWNER])
                if inside:
                    batch(x)
                rows = x["transaction"]["message"]["instructions"][0]["parsed"]["info"]["instructions"] if inside else x["meta"]["innerInstructions"][0]["instructions"]
                if named:
                    (rows[1] if inside else rows[0]["parsed"])["info"][named] = OWNER
                else:                                                                           # one that the node does not parse shows its accounts
                    x["transaction"]["message"]["instructions"].append({"programId": TOKEN, "accounts": [AUX, OWNER, ELSE], "data": "3"})
                self.assertEqual(self.solana(SolanaNode(self.TXS[:5] + [x])), "made moves the token into the account and out of it: not a statement", (named, inside))
        paid = [(100, 80, [("p1", -10), ("p2", -10)])]
        for before, after, moves in ((7, 7, []), (7, 4, [(AUX, FAR, 3)]), (None, 7, [(FAR, AUX, 10), (AUX, FAR, 3)]), (None, 7, [])):
            self.assertEqual(sorted(self.solana(SolanaNode(self.TXS[:5] + [gift(before, after, moves)]))), [(0, after, [("gift", after)])] + paid)
            self.assertEqual(sorted(self.solana(SolanaNode(self.TXS[:5] + [gift(before, after, moves), tx("used", T0 + 400, {AUX: (after, 1)}, [(AUX, FAR, after - 1)], [OWNER])]))),
                             [(0, 1, [("gift", after), ("used", 1 - after)])] + paid)           # what the owner then pays from it is seen
        for before, after, moves, why in ((7, 7, [], "in a way this tool does not read"), (None, 7, [(FAR, AUX, 10), (AUX, FAR, 3)], "into the account and out of it: not a statement")):
            self.assertIn(why, self.solana(SolanaNode(self.TXS[:5] + [gift(before, after, moves, signer=OWNER)])))       # the owner signed: it could have paid
            x = gift(before, after, moves)
            x["transaction"]["message"]["accountKeys"] = [{"pubkey": k["pubkey"]} for k in x["transaction"]["message"]["accountKeys"]]      # the node does not say who signed
            self.assertIn(why, self.solana(SolanaNode(self.TXS[:5] + [x])))
            self.assertIn(why, self.solana(SolanaNode([gift(before, after, moves, owner=PDA)]), owner=PDA))              # a program's address needs no signature

    def test_evm(self):
        o, m, x = ("0x" + c * 40 for c in "123")
        logs = [(100, "0xp1", o, m, 10), (200, "0xp2", o, m, 10), (300, "0xin", x, o, 7)]
        whole = (1000, 987, [("0xp1", -10), ("0xp2", -10), ("0xin", 7)])
        self.assertEqual(self.evm(EvmNode(logs)), whole)
        self.assertEqual(self.evm(EvmNode(logs, drop=lambda x: x[1] == "0xp2")), "the movements do not give the balance")
        self.assertEqual(self.evm(EvmNode(logs, final=3500)), "TO is not yet in a block this node holds final")
        self.assertEqual(self.evm(EvmNode(logs, final=3501)), whole)
        for back in (15, 10):                                           # a payment out, covered by one in, in one transaction
            self.assertEqual(self.evm(EvmNode(logs + [(400, "0xmix", o, m, 10), (400, "0xmix", x, o, back)])),
                             (1000, 977 + back, [*whole[2], ("0xmix", -10), ("0xmix", back)]))             # each its own movement since format 2 (SPEC 32.55)
        self.assertEqual(self.evm(EvmNode(logs + [(400, "0xself", o, o, 10)])), whole)

    def test_evm_nonces(self):
        """SPEC 32.68 (a): the nonce of the AuthorizationUsed just before the Transfer, in the same transaction and of this account; anything else is null."""
        o, m, x = ("0x" + c * 40 for c in "123")
        n = ["0x" + c * 64 for c in "abcdef"]
        logs = [(100, "0xp1", o, None, n[0]), (100, "0xp1", o, m, 10), (100, "0xp1", o, None, n[1]), (100, "0xp1", o, m, 10),       # two equal payments in one transaction
                (100, "0xp1", o, m, 10),                                                                                      # a transfer without one
                (200, "0xq", o, None, n[2]), (200, "0xr", o, m, 5),                                                           # another transaction
                (300, "0xs", o, None, n[3]), (300, "0xs", x, m, 1), (300, "0xs", o, m, 4),                                    # not the log just before
                (400, "0xt", x, None, n[4]), (400, "0xt", o, m, 3), (500, "0xu", o, None, n[5]), (500, "0xu", x, o, 2),       # another account's; and a movement in
                (600, "0xv", o, None, "0x" + "AB" * 32), (600, "0xv", o, m, 1), (700, "0xw", o, None, n[4]), (700, "0xw", o, m, 0)]     # written in capitals; a payment of nothing
        want = [("0xp1", 1, -10, n[0]), ("0xp1", 3, -10, n[1]), ("0xp1", 4, -10, None), ("0xr", 6, -5, None), ("0xs", 9, -4, None), ("0xt", 11, -3, None), ("0xu", 13, 2, None), ("0xv", 15, -1, "0x" + "ab" * 32)]
        ss.rpc = EvmNode(logs)
        a, = ss.evm("", "eip155:84532", "0x" + "aa" * 20, o, T0 + 100, T0 + 7000)
        self.assertEqual([(y["transaction"], y["index"], y["change"], y["nonce"]) for y in a["movements"]], want)
        self.assertEqual([y["counterparty"] for y in a["movements"]], [x if y[0] == "0xu" else m for y in want])          # who is paid, and of a movement in who pays
        ss.rpc = EvmNode(logs, drop=lambda y: y[3] is None)                         # a node that does not give the event
        a, = ss.evm("", "eip155:84532", "0x" + "aa" * 20, o, T0 + 100, T0 + 7000)
        self.assertEqual([y["nonce"] for y in a["movements"]], [None] * 8)

    def test_evm_range_as_wide_as_the_node_takes(self):
        """Every block is asked, at any cap a node may have; under 200 blocks no statement is made (SPEC 32.32)."""
        o, m = ("0x" + c * 40 for c in "12")
        logs = [(n, "0xp%d" % n, o, m, 1) for n in range(1, 3000, 199)]
        whole = self.evm(EvmNode(logs))
        self.assertEqual(whole[1], whole[0] - len(whole[2]))
        self.assertGreater(len(whole[2]), 9)
        for cap in (200, 399, 400, 1999, 2000, 9999):
            node = EvmNode(logs, cap=cap)
            self.assertEqual(self.evm(node), whole, cap)
        self.assertEqual(self.evm(EvmNode(logs, cap=199)), "block range too large")

    def test_evm_no_block_is_left_out(self):
        """A movement in every block, the first and the last of the range too, and a range that ends where a request starts: none is lost
        at any cap; and the first request is as wide as the range, not the 200 blocks of 0.24.0 (SPEC 32.32 (e))."""
        o, m = ("0x" + c * 40 for c in "12")
        logs = [(n, "0xq%d" % n, o, m, 1) for n in range(50, 3501)]
        for end, count in ((T0 + 7000, 3451), (T0 + 6900, 3401)):          # blocks 50 to 3500, and 50 to 3450: 3401 is 17 times 200 and one
            for cap in (10 ** 9, 2000, 400, 200):
                node = EvmNode(logs, cap=cap)
                got = self.evm(node, end)
                self.assertEqual((got[0] - got[1], len(got[2])), (count, count), (end, cap, str(got)[:60]))
                self.assertEqual(node.asked[0], count, (end, cap))

    def test_without_to_an_evm_statement_ends_before_the_node_s_final_block(self):
        """the command of the README carries no TO: two minutes ago is past what an EVM node holds final (minutes behind)"""
        me, far = "0x" + "11" * 20, "0x" + "22" * 20
        ss.rpc = EvmNode([(100, "0xa", me, far, 10), (3999, "0xb", me, far, 5), (4000, "0xc", me, far, 7)], head=5000, final=4000)
        argv = ["apc_statement.py", "u", "n", "eip155:84532", "0x" + "33" * 20, me, str(T0)]
        clock, ss.time.time = ss.time.time, lambda: T0 + 2 * 5000
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(ss.main(argv), 0)
            d = json.loads(out.getvalue())
            self.assertEqual(d["to_time"], T0 + 2 * 4000 - 1)
            self.assertEqual((d["format"], d["accounts"][0]["movements"]), (sp.FORMAT3, [{"transaction": t, "index": i, "counterparty": far, "time": T0 + 2 * b, "change": -v, "nonce": None}
                                                                                         for i, (b, t, v) in enumerate(((100, "0xa", 10), (3999, "0xb", 5)))]))   # the final block itself is not in
            with self.assertRaises(SystemExit) as e:        # a TO the caller gives is held as before
                ss.main(argv + [str(T0 + 2 * 4000)])
            self.assertEqual(str(e.exception), "TO is not yet in a block this node holds final")
            ss.rpc = EvmNode([], head=5000, final=4990)     # a node final within two minutes: two minutes ago stays the end
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(ss.main(argv), 0)
            self.assertEqual(json.loads(out.getvalue())["to_time"], T0 + 2 * 5000 - 120)
            asked = []                                      # on Solana nothing is asked of an EVM method

            def node(url, method, params):
                asked.append(method)
                raise SystemExit("stop")
            ss.rpc = node
            with self.assertRaises(SystemExit):
                ss.main(argv[:3] + ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "mint", "owner", str(T0)])
            self.assertEqual(asked, ["getGenesisHash"])
        finally:
            ss.time.time = clock


if __name__ == "__main__":
    unittest.main()
