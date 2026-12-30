"""SPEC 32.49 (0.26.1, a security fix): a signature is `verified` by a key that the account names, never by a key or an account that the bundle
names. Each forged bundle here was `verified`, most of them `chain_verified`, up to 0.26.0; the same test fails there for that reason. Needs no
real corpus."""
import contextlib
import copy
import glob
import io
import json
import os
import tempfile
import unittest

from tests import declared_built as D        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
from tests import test_klobos as K
from tests import test_spend as S
from tests import test_mandate as T
import apc_klobos
import apc_registry
import apc_report
import apc_spend
import apc_verify as av

WALLET = "not_evaluated:payer_wallet_declared"
CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bundles")


def said(d, **kw):
    r = av.verify_bundle(copy.deepcopy(d), **kw)
    return r["verdict"], r["evidence_level"], r["checks"].get("L2.sig") or r["checks"].get("H1") or r["checks"]["S2"]


class Wallet(unittest.TestCase):
    def test_every_form_of_the_signature_and_of_the_wallet(self):
        for form in D.FORMS:
            for code in (D.PROXY, D.DELEGATED):
                for chain in ("block", "tx", None):
                    with self.subTest(form=form, code=code[:8], chain=chain):
                        r = av.verify_bundle(D.forged(form, code, chain=chain))
                        # the rest of the bundle is consistent: nothing but the declared owner stands between it and `chain_verified`
                        self.assertEqual((r["failed"], sorted(r["not_evaluated"])), ([], ["K3", "L2.sig"]))
                        self.assertEqual((r["verdict"], r["evidence_level"], r["checks"]["L2.sig"], r["checks"]["K3"]), ("chain_incomplete", "none", WALLET, "not_evaluated:by_L2.sig"))
                        name = "CoinbaseSmartWallet, passkey" if form == "passkey" else "CoinbaseSmartWallet"
                        self.assertEqual(sum("ends in verified (ERC-1271 %s)," % name in n for n in r["notes"]), 1)

    def test_another_amount_and_an_indirect_call(self):
        for d in (D.forged(value=1), D.forged(value=10 ** 15), D.forged(batch=True), D.forged(batch=True, chain="tx")):
            self.assertEqual(said(d), ("chain_incomplete", "none", WALLET))

    def test_a_failure_stays_a_failure(self):
        d = D.forged()
        d["payer_wallet"]["owner"]["result"] = "0x" + (D.w(32) + D.w(32) + D.w(7)).hex()
        self.assertEqual(said(d)[2][:32], "failed:owner_signature_recovers_")
        d = D.forged()
        d["payer_wallet"]["code"]["params"][0] = "0x" + "11" * 20
        self.assertEqual(said(d)[2], "failed:code_params_0")
        d = D.forged("passkey")
        d["payer_wallet"]["owner"]["result"] = "0x" + D.signer("passkey")[0].hex()
        self.assertEqual(said(d)[2], "failed:webauthn_p256_signature_invalid")

    def test_no_level_is_met_and_the_same_in_the_drafts(self):
        r = av.verify_bundle(D.forged(), level="signature")
        self.assertEqual((r["verdict"], r["evidence_required"]), ("chain_incomplete", {"level": "signature", "met": False}))
        got = [v["checks"]["DV2"] for v in av.verify_bundle(D.forged(), drafts=True)["drafts"].values() if "DV2" in v["checks"]]
        self.assertEqual(got, ["not_evaluated:by_L2.sig"])

    def test_who_reads_the_report(self):
        d = D.with_mandate(chain=None)
        self.assertEqual(G.ask(d), "check_open:K3=not_evaluated:by_L2.sig,L2.sig=" + WALLET)
        d = D.with_mandate()
        tx, units = d["settlement"]["transaction"], 12500000
        a = {"address": D.VICTIM, "opening": 10 ** 9, "closing": 10 ** 9 - units, "movements": [{"transaction": tx, "time": T.NOW, "change": -units}]}
        says = [{"format": apc_spend.FORMAT, "source": s, "network": "eip155:8453", "asset": T.USDC, "account": D.VICTIM, "from_time": T.NOW - 9, "to_time": T.NOW + 7200, "accounts": [a]} for s in "ab"]
        r = S.spend([d], T.USER.jwk, says)
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "check_open:K3,L2.sig"))
        f = D.forged()
        self.assertEqual(apc_report.apply_policy(apc_report.parse_policy({"apc_policy": 1}), f, av.verify_bundle(f))["verdict"], "chain_incomplete")
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "b.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(f, fh)
            self.assertEqual(apc_registry.rerun_verify(p, None, None)["verdict"], "chain_incomplete")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(av.main(["apc_verify.py", p]), 2)

    def test_a_mandate_of_phi_klobos(self):
        m = K.mandate(payer=D.VICTIM)
        e = K.evidence(m)
        d = D.forged(payload=K.paid(e)["payment_payload"], when=K.WHEN)
        self.assertEqual({k: (v["answer"], v["reasons"]) for k, v in apc_klobos.answer(e, d, [], [], ()).items()},
                         {k: ("unverified", ["the_payment_is_not_shown"]) for k in ("mandate", "limits", "not_revoked")})

    @unittest.skipUnless(os.path.isdir(os.path.join(CORPUS, "real_v03")), "the real corpus is not distributed (SPEC 33)")
    def test_the_real_payments_of_a_wallet(self):
        n = 0
        for p in sorted(glob.glob(os.path.join(CORPUS, "*", "*.json"))):
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
            if isinstance(d, dict) and "payer_wallet" in d:
                n += 1
                self.assertEqual(said(d), ("chain_incomplete", "none", WALLET), p)
        self.assertEqual(n, 11)


if __name__ == "__main__":
    unittest.main()
