"""SPEC 32.43 (d): an AP2 mandate paid on Hedera, in the verifier, in the guard and in the spend. Built and signed by the tests: no payment was made on the network."""
import contextlib
import copy
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from tests import test_guard as G          # skips with its reason when the pack or openssl is absent
from tests import test_spend as S
from tests import test_mandate as T
from tests import hedera_built as H
import apc_guard as g
import apc_mandate as am
import apc_verify as av

INST = dict(T.INSTRUMENT, id="%s:%s" % (H.NET, H.PAYER), payee_address=H.PAYEE)
ONLY = {"type": "payment.allowed_payment_instruments", "allowed": [INST]}


def pay(o, n, cents=1000, chain=True, inst=INST, memo=None, signed_at=0, lasts=120, moves=None, exp_moves=None):
    hop, text = T.present(o, T.closed_content(cents, payment_instrument=inst), nonce="h%d" % n)
    d = H.built(cents * 10000, chain=chain, memo=H.memo_of(text) if memo is None else memo, start=(T.NOW + 60 * n + signed_at, 5), lasts=lasts, moves=moves)
    return dict(d, mandate={"profile": am.PROFILE, "pack": T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, None), "chain": text})


def said(docs, start=T.NOW, end=T.NOW + 7200):
    mv = [{"transaction": d["settlement"]["transaction"], "time": int(d["chain_tx"]["consensus_timestamp"].split(".")[0]), "change": -int(d["payment_payload"]["accepted"]["amount"])} for d in docs]
    a = {"address": H.PAYER, "opening": 10 ** 12, "closing": 10 ** 12 + sum(m["change"] for m in mv), "movements": mv}
    return [{"format": S.sp.FORMAT, "source": s, "network": H.NET, "asset": H.USDC, "account": H.PAYER, "from_time": start, "to_time": end, "accounts": [a]} for s in "ab"]


class Mandate(unittest.TestCase):
    def setUp(self):
        by = H.reader(H.built())
        by.start()
        self.addCleanup(by.stop)

    def test_the_checks(self):
        o = G.opened([G.RANGE, ONLY])
        r = av.verify_bundle(pay(o, 0))
        self.assertEqual((r["verdict"], [r["checks"]["MP%d" % i] for i in (1, 2, 3, 4, 6)]), ("chain_verified", ["verified"] * 5))
        self.assertEqual(r["mandate"]["time"]["clock_asserted"], [T.NOW, T.NOW + 120])
        other = dict(INST, id=H.NET + ":0.0.5")
        P, Q = (H.PAYER, -10 ** 7), (H.PAYEE, 10 ** 7)
        for d, k, want in ((pay(o, 0, memo=""), "MP4", "failed:memo_count_0"), (pay(o, 0, memo="0" * 64), "MP4", "failed:memo_not_the_chain_hash"), (pay(o, 0, cents=5001), "MP3", "failed:amount_out_of_range"),
                           (pay(G.opened([G.RANGE]), 0, inst=other), "MP4", "failed:instrument_names_another_account"), (pay(G.opened([G.RANGE]), 0, inst=dict(INST, payee_address="0.0.5")), "MP4", "failed:payee_address_not_the_authorization_to"),
                           (pay(G.opened([G.RANGE]), 0, inst=dict(INST, payee_address="0x5")), "MP4", "failed:malformed"), (pay(o, 0, lasts=3601), "MP6", "not_evaluated:no_block_time"), (pay(o, 0, signed_at=3601), "MP6", "failed:paid_after_mandate_expiry"),
                           (pay(o, 0, chain=False), "MP6", "not_evaluated:no_block_time"), (pay(o, 0, moves={H.USDC: [P, Q, ("0.0.5", -1), ("0.0.6", 1)]}), "MP4", "not_evaluated:transaction_has_other_instructions")):
            self.assertEqual(av.verify_bundle(d)["checks"][k], want)
        self.assertEqual(av.verify_bundle(pay(o, 0, lasts=3600))["checks"]["MP6"], "verified")
        d = pay(o, 0)
        d["payment_payload"]["accepted"]["asset"] = H.HBAR      # HBAR has no currency
        self.assertEqual(av.verify_bundle(d)["checks"]["MP4"], "not_evaluated:asset_currency_unknown")

    def test_the_name_of_an_account(self):
        for i, want in ((INST["id"], True), ("HEDERA:mainnet:" + H.PAYER, None), ("hedera:testnet:" + H.PAYER, False), ("hedera:mainnet:0.0.5", False), ("hedera:mainnet:0.0.8001-abcde", None), ("hedera:mainnet:0.0.08001", None), ("hedera:mainnet:8001", None), ("hedera:local:0.0.5", None)):
            got = am.names_account({"id": i}, H.NET, H.PAYER)
            self.assertEqual(got, False if i.startswith("HEDERA") else want, i)

    def test_the_guard(self):
        ask = lambda d, db=None, now=T.NOW: (lambda r: r.get("reason", r["decision"]))(g.decide(copy.deepcopy(d), T.USER.jwk, db or G.state(), now, "major"))
        o, db = G.opened([G.RANGE, ONLY]), G.state()
        d = pay(o, 0, chain=False)
        self.assertEqual([ask(d, db), ask(d, db), ask(pay(o, 1, chain=False), db)], ["pay", "already_approved", "mandate_already_used"])
        for x, want in ((pay(o, 0), "not_an_unsent_payment_with_a_mandate"), (dict(d, payer_keys=[]), None), ({k: v for k, v in d.items() if k != "payer_keys"}, "pay"), (pay(o, 0, chain=False, lasts=3600), "pay"),
                        (pay(o, 0, chain=False, lasts=3601), "payment_can_execute_after_the_mandate_expires"), (pay(o, 0, chain=False, signed_at=-200), "payment_can_no_longer_execute"), (pay(o, 0, chain=False, memo=""), "check_failed:MP4=failed:memo_count_0")):
            if want is None:
                with self.assertRaises(av.Refusal):
                    ask(x)
            else:
                self.assertEqual(ask(x), want)

    def test_without_the_keys_of_the_reader(self):
        o = G.opened([G.RANGE, ONLY])
        d = pay(o, 0, chain=False)
        with H.reader({}):
            for x, want in ((d, "declared"), ({k: v for k, v in d.items() if k != "payer_keys"}, "not_given")):
                self.assertEqual(G.ask(x, unit="major"), "check_open:H1=not_evaluated:payer_key_" + want)
            r = S.spend([pay(o, 0)], T.USER.jwk, said([pay(o, 0)]), "major")
            self.assertEqual((r["verdict"], r["reason"]), ("not_established", "check_open:H1"))

    def test_the_keys_of_the_reader_on_the_command_line(self):
        o = G.opened([G.RANGE, ONLY])
        paid = pay(o, 0)
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                with open(os.path.join(t, name), "w", encoding="utf-8") as fh:
                    json.dump(v, fh)
                return os.path.join(t, name)
            unsent, sent, user, mine, wrong = f("u", pay(o, 0, chain=False)), f("s", paid), f("k", T.USER.jwk), f("m", paid["payer_keys"]), f("w", {"account": H.PAYER})
            sts = [x for i, s in enumerate(said([paid])) for x in ("--statement", f("n%d" % i, s), "--asked", s["source"])]

            def run(main, *a):
                out, err = io.StringIO(), io.StringIO()
                with H.reader({}) as own, mock.patch.object(g.time, "time", return_value=T.NOW), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["x", *a, "--user-key", user, "--budget-unit", "major"])
                    self.assertIsNone(own[0], a)            # the keys of one run are not kept for the next
                return rc, json.loads(out.getvalue()).get("reason") if out.getvalue() else None
            for more, guard, spend in (((), (1, "check_open:H1=not_evaluated:payer_key_declared"), (2, "check_open:H1")), (("--payer-keys", mine), (0, None), (0, None)),
                                       (("--payer-keys", wrong), (64, None), (64, None)), (("--payer-keys", os.path.join(t, "none")), (64, None), (64, None)), (("--payer-keys", mine) * 2, (64, None), (64, None))):
                self.assertEqual(run(g.main, unsent, "--state", os.path.join(t, "%d.db" % len(os.listdir(t))), "--new-state", *more), guard, more)
                self.assertEqual(run(S.sp.main, sent, *sts, *more), spend, more)

    def test_all_the_payments_of_a_mandate(self):
        o = G.opened([G.RANGE, G.budget(30), G.again(), ONLY])
        d = [pay(o, i) for i in range(4)]
        ask = lambda docs, sts: S.spend(copy.deepcopy(docs), T.USER.jwk, sts, "major")
        r = ask(d[:3], said(d[:3]))
        self.assertEqual((r["verdict"], r["total"], r["network"], r["accounts"]), ("mandate_respected", 3000, H.NET, [INST["id"]]), r)
        self.assertEqual([(x["transaction"], x["state"], x["settled_at"]) for x in r["by_payment"]], [(x["settlement"]["transaction"], "counted", T.NOW + 60 * i + 3) for i, x in enumerate(d[:3])])
        self.assertEqual([(x["verdict"], x["reason"]) for x in (ask(d, said(d)), ask(d[:2], said(d[:3])), ask(d[:3], said(d[:2])), ask([d[0], d[0]], said(d[:1])), ask(d[:2], said(d[:2])[:1]))],
                         [("mandate_exceeded", "budget"), ("not_established", "payments_not_shown:" + d[2]["settlement"]["transaction"]), ("not_established", "no_node_reports_a_payment_shown:" + d[2]["settlement"]["transaction"]),
                          ("not_established", "a_payment_is_given_twice"), ("not_established", "needs_the_statements_of_two_nodes:" + H.USDC)])
        lost = copy.deepcopy(d[0])
        lost["chain_tx"]["result"] = "INSUFFICIENT_TOKEN_BALANCE"
        r = ask([lost, d[1]], said(d[1:2]))
        self.assertEqual((r["verdict"], r["reason"][:12]), ("not_established", "check_failed"))


if __name__ == "__main__":
    unittest.main()
