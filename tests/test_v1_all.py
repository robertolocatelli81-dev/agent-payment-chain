"""SPEC 32.42: x402 version 1 in the guard, in the spend of a mandate, in the policy, and on Solana. Payments of the tests, and the author's round on Base Sepolia,
written in the version 1 form: each must be answered as the version 2 bundle it maps to."""
import copy
import random
import tempfile
import unittest
from unittest import mock

from tests import test_guard as G          # skips with its reason when the pack or openssl is absent
from tests import test_spend as S
from tests import test_mandate as T
from tests.svm_built import Key, built
import apc_batch
import apc_guard as g
import apc_mandate as am
import apc_report as rep
import apc_v1
import apc_verify as av

NAME = dict({"eip155:%d" % v: k for k, v in apc_v1.V1_EVM.items()}, **{"solana:" + v: k for k, v in apc_v1.V1_SVM.items()})
SOL = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"


def requirement(a, **kw):
    return dict({"scheme": "exact", "network": NAME[a["network"]], "maxAmountRequired": a["amount"], "asset": a["asset"], "payTo": a["payTo"], "resource": "https://shop.example/a", "description": "",
                 "maxTimeoutSeconds": a["maxTimeoutSeconds"], "extra": a["extra"]}, **kw)


def as_v1(d, **kw):
    pp = d["payment_payload"]
    req = requirement(pp["accepted"], **kw)
    out = {"bundle_version": "apc-0.13", "payment_payload": {"x402Version": 1, "scheme": "exact", "network": req["network"], "payload": pp["payload"]},
           "payment_required": {"x402Version": 1, "error": "X-PAYMENT header is required", "accepts": [req]}}
    if "settlement" in d:
        st = d["settlement"]
        payer = st.get("payer") or (pp["payload"]["authorization"]["from"] if "authorization" in pp["payload"] else Key(1).addr)
        out["settlement"] = {"success": st["success"], "transaction": st["transaction"], "network": req["network"], "payer": payer}
    return dict(out, **{k: copy.deepcopy(d[k]) for k in ("chain_tx", "inclusion", "mandate") if k in d})


def verdict(d, **kw):
    try:
        return av.verify_bundle(copy.deepcopy(d), **kw)
    except av.Unsupported as e:
        return {"verdict": "unsupported", "checks": {}, "reason": str(e)}
    except av.Refusal as e:
        return {"verdict": "refused", "checks": {}, "reason": str(e)}


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(am.SVM_ASSETS, {(SOL, Key(4).addr): ("USDC", 6)})
        p.start()
        self.addCleanup(p.stop)


class Solana(Base):
    def test_the_same_answer_as_version_2(self):
        """Payments right and wrong in every way tests/svm_built.py builds, two at a time."""
        ways = [{}, {"chain": True}, {"nsigners": 3}, {"tc_mint": Key(30)}, {"memos": 0}, {"fee_payer_program": True}, {"inner": True}, {"version": 0}, {"ata_create": True}, {"amount": 7}, {"guards": (b"\x00",)}]
        seen = set()
        for a in ways:
            for b in ways:
                d = built(**dict(a, **b))
                one, two = verdict(as_v1(d), level="signature"), verdict(d, level="signature")
                drop = lambda r: {k: v for k, v in r["checks"].items() if k != "K4"}
                self.assertEqual((one["verdict"], drop(one), one["evidence_level"], one["payer"], one["transfer_amount"], one["x402_version"]),
                                 (two["verdict"], drop(two), two["evidence_level"], two["payer"], two["transfer_amount"], 1), (a, b))
                self.assertEqual(one["checks"]["K4"], apc_v1.K4)
                seen.add((one["verdict"], one["evidence_level"]))
        self.assertGreater(len(seen), 3, seen)

    def test_exactly_the_amount(self):
        """V1 6.2: also through a wallet program, where version 2 tolerates more."""
        for inner in (False, True):
            d = built(chain=True, inner=inner)
            ok = "not_evaluated:transfer_inside_a_program_call_declared" if inner else "verified"
            for asked, two, one in (("1000", ok, ok), ("1001", "failed:no_matching_transfer", "failed:no_matching_transfer"),
                                    ("999", ok if inner else "failed:the_transfer_is_more_than_the_amount", "failed:the_transfer_is_more_than_the_amount")):
                d["payment_payload"]["accepted"]["amount"] = asked
                self.assertEqual((verdict(d)["checks"]["S2"], verdict(as_v1(d))["checks"]["S2"]), (two, one), (inner, asked))
        self.assertTrue(any("x402 v1 6.2" in n for n in verdict(as_v1(d))["notes"]))

    def test_which_requirement_was_paid(self):
        d = built(chain=True)
        one = as_v1(d)
        right = one["payment_required"]["accepts"][0]
        elsewhere, token = dict(right, payTo=Key(8).addr), dict(right, asset=Key(9).addr)
        evm = requirement(T.payload("x", 1000)["accepted"])
        broken = {k: v for k, v in evm.items() if k != "description"}                                          # of the other family: skipped, not read
        for accepts, want in (([elsewhere, right], "chain_verified"), ([token, right, elsewhere], "chain_verified"), ([evm, right], "chain_verified"), ([broken, right], "chain_verified"), ([elsewhere, token], "refused"),
                              ([right, right], "refused"), ([right, dict(right, maxAmountRequired="5")], "refused"), ([evm], "refused"), ([elsewhere] * 15 + [right], "chain_verified"), ([elsewhere] * 16 + [right], "unsupported"),
                              ([dict(right, network="solana-devnet"), right], "chain_verified"), ([dict(right, payTo="0OIl"), right], "refused"), ([dict(right, network=["solana"]), right], "chain_verified")):
            r = verdict(dict(one, payment_required=dict(one["payment_required"], accepts=accepts)))
            self.assertEqual(r["verdict"], want, r.get("reason"))
        paid = verdict(dict(as_v1(T_payment()), payment_required={"x402Version": 1, "error": "", "accepts": [{k: v for k, v in right.items() if k != "description"}, evm]}), level="signature")
        self.assertEqual(paid["verdict"], "chain_verified")

    def test_closed(self):
        one = as_v1(built(chain=True))
        for k in ("inclusion", "canonical", "facilitator", "acceptance", "payer_wallet", "exchange", "more"):
            self.assertEqual(verdict(dict(one, **{k: {}}))["verdict"], "refused", k)
        for path, v, want in ((("payment_payload", "network"), "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "unsupported"), (("payment_payload", "network"), "Solana", "unsupported"), (("payment_payload", "network"), "base", "refused"),
                              (("settlement", "network"), "solana-devnet", "chain_failed"), (("payment_payload", "payload"), {}, "refused"), (("payment_payload", "payload"), {"transaction": "AA=="}, "refused"),
                              (("payment_payload", "x402Version"), 2, "unsupported"), (("payment_payload", "scheme"), "upto", "unsupported")):
            bad = copy.deepcopy(one)
            bad[path[0]][path[1]] = v
            self.assertEqual(verdict(bad)["verdict"], want, (path, v))
        bad = copy.deepcopy(one)
        del bad["payment_required"]["accepts"][0]["extra"]
        self.assertEqual(verdict(bad)["verdict"], "refused")

    def test_the_networks(self):
        self.assertEqual((len(apc_v1.V1_EVM), len(set(apc_v1.V1_EVM.values())), len(NAME)), (26, 26, 29))
        self.assertEqual([apc_v1._net(n, "x") for n in ("ethereum", "hemi-testnet", "solana", "solana-testnet")], ["eip155:1", "eip155:743111", SOL, "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z"])

    def test_a_set(self):
        d = built(chain=True)
        one = as_v1(d)
        other = copy.deepcopy(one)
        other["payment_required"]["accepts"][0]["resource"] = "https://shop.example/b"
        self.assertEqual([apc_batch.check_set(x)["verdict"] for x in ([("a", one)], [("a", one), ("b", other)], [("a", one), ("b", dict(d, payment_payload=dict(d["payment_payload"], resource={"url": "https://shop.example/b"})))])],
                         ["set_consistent", "set_failed", "set_failed"])
        self.assertEqual(apc_batch.check_set([("a", one), ("b", one)])["D3"], "verified")


def T_payment():
    return {"bundle_version": "apc-0.1", "payment_payload": T.payload("x", 1000)}


class Mandates(Base):
    def test_the_guard(self):
        """The same decision, reason and sum for a payment in either version, two uses of each mandate, on both families."""
        solana = G.SolanaClock("test_guard")
        made = 0
        for cents, need, cons in ((1250, None, [G.RANGE]), (1250, "10000", [G.RANGE]), (5001, "10000", [G.RANGE]), (1250, "10000", [G.RANGE, G.budget(20), G.again()]), (1250, None, [G.RANGE, G.budget(25), G.again()])):
            o = G.opened(cons)
            two = [G.pay(o, cents, nonce=n) for n in "ab"]
            dbs = G.state(), G.state()
            for d in two:
                a = g.decide(copy.deepcopy(d), T.USER.jwk, dbs[0], T.NOW, "major")
                b = g.decide(as_v1(d, **({} if need is None else {"maxAmountRequired": need})), T.USER.jwk, dbs[1], T.NOW, "major")
                drop = lambda r: {k: v for k, v in r.items() if k != "bundle_sha256"}
                self.assertEqual(drop(a), drop(b))
                self.assertNotEqual(a["bundle_sha256"], b["bundle_sha256"])
                made += a["decision"] == "pay"
        self.assertEqual(made, 5)
        for guards in ((G.clock(T.NOW + 3600, 5),), (), (G.clock(T.NOW + 3601, 5),)):
            d = solana.bundle(guards, chain=False)
            self.assertEqual(G.ask(as_v1(d)), G.ask(d))
        self.assertEqual(G.ask(as_v1(solana.bundle((G.clock(T.NOW + 3600, 5),), chain=False))), "pay")
        self.assertEqual(G.ask(as_v1(solana.bundle((G.clock(T.NOW + 3600, 5),), chain=True))), "not_an_unsent_payment_with_a_mandate")
        self.assertEqual(G.ask(as_v1(G.pay(G.opened([G.RANGE])), maxAmountRequired="12500001"))[:16], "check_failed:K2=")

    def test_all_the_payments_of_a_mandate(self):
        """The author's round on Base Sepolia and the built one on Solana: every subset, each payment in version 1 or 2, the whole answer the same."""
        with tempfile.TemporaryDirectory() as d:
            S.solana_round(d)
            r = random.Random(1)
            answers = set()
            for name, where in (("solana", d), ("base_sepolia", S.D)):
                docs = [S.load("%s_%d" % (name, i), where) for i in (0, 2, 4)]
                key, sts = S.load(name + "_user", where), [S.load("%s_node%d" % (name, i), where) for i in (1, 2)]
                for mask in range(1, 8):
                    some = [x for i, x in enumerate(docs) if mask >> i & 1]
                    want = S.spend(copy.deepcopy(some), key, sts, "minor")
                    for form in ([1] * len(some), [r.randint(0, 1) for _ in some]):
                        self.assertEqual(S.spend([as_v1(x) if f else x for x, f in zip(some, form)], key, sts, "minor"), want)
                    answers.add(want["verdict"])
                twice = S.spend([docs[0], as_v1(docs[0])], key, sts, "minor")
                self.assertEqual((twice["verdict"], twice["reason"]), ("not_established", "a_payment_is_given_twice"))
                # a payment that cannot be used keeps the spelling of its transaction, and the statement knows it
                bad = as_v1(docs[0])
                bad["settlement"]["success"] = False
                a, b = (S.spend([x, docs[1]], key, sts, "minor") for x in (bad, dict(docs[0], settlement=dict(docs[0]["settlement"], success=False))))
                self.assertEqual(a["by_payment"], b["by_payment"])
                self.assertTrue(any(x["state"] == "cannot_be_used" and x["units"] for x in a["by_payment"]))
            self.assertEqual(answers, {"mandate_respected", "not_established"})


class Policy(Base):
    def test_the_cap_is_on_what_is_paid(self):
        """The defect of 32.42 (d): 0.02 paid for something priced 0.01, under a cap of 0.01."""
        d = {"bundle_version": "apc-0.1", "payment_payload": T.payload("x", 20000)}
        wallet = built(chain=True, inner=True, amount=1001)
        wallet["payment_payload"]["accepted"]["amount"] = "1000"
        asset = d["payment_payload"]["accepted"]["asset"]
        for doc, a, cap, want in ((as_v1(d, maxAmountRequired="10000"), asset, "10000", "failed:amount_above_cap"), (as_v1(d, maxAmountRequired="10000"), asset, "20000", "verified"), (as_v1(d), asset, "19999", "failed:amount_above_cap"),
                                  (d, asset, "20000", "verified"), (d, asset, "19999", "failed:amount_above_cap"), (wallet, Key(4).addr, "1000", "failed:amount_above_cap"), (wallet, Key(4).addr, "1001", "verified"),
                                  (built(), Key(4).addr, "1000", "verified"), (built(tc_mint=Key(30)), Key(4).addr, "999", "failed:amount_above_cap")):
            policy = rep.parse_policy({"apc_policy": 1, "max_amount": {a: cap}})
            self.assertEqual(rep.apply_policy(policy, doc, verdict(doc))["policy"]["P3"], want, cap)


if __name__ == "__main__":
    unittest.main()
