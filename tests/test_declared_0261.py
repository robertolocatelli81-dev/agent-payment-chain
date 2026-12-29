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
from tests import hedera_built as H
from tests import test_guard as G
from tests import test_klobos as K
from tests import test_spend as S
from tests import test_mandate as T
from tests.svm_built import Key, built
import apc_hedera
import apc_klobos
import apc_registry
import apc_report
import apc_spend
import apc_verify as av

WALLET, SOLANA, HEDERA = "not_evaluated:payer_wallet_declared", "not_evaluated:transfer_authority_did_not_sign", "not_evaluated:payer_key_declared"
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


class Solana(unittest.TestCase):
    def test_the_account_that_pays_did_not_sign(self):
        for top in (True, False):
            r = av.verify_bundle(D.solana(top))
            self.assertEqual((r["failed"], r["not_evaluated"], r["payer"]), ([], ["S2"], D.SOL_VICTIM))
            self.assertEqual((r["verdict"], r["evidence_level"], r["checks"]["S2"]), ("chain_incomplete", "none", SOLANA))
        self.assertEqual(said(D.solana(True, chain=False)), ("chain_incomplete", "none", SOLANA))
        self.assertEqual(said(D.solana(False, chain=False))[2], "not_evaluated:transfer_may_be_inside_a_program_call")

    def test_one_signed_message_and_any_payment_the_bundle_likes(self):
        for docs, want in (([D.told(n) for n in (1000, 1, 10 ** 12)], "transfer_inside_a_program_call_declared"),
                           ([D.tabled(Key(a), Key(b)) for a, b in ((3, 4), (33, 4), (3, 44))], "transfer_accounts_in_a_declared_table")):
            self.assertEqual(len({d["payment_payload"]["payload"]["transaction"] for d in docs}), 1)
            self.assertEqual(len({json.dumps(d["payment_payload"]["accepted"]) for d in docs}), 3)
            for d in docs:
                r = av.verify_bundle(d)
                self.assertEqual((r["failed"], r["not_evaluated"], r["verdict"], r["evidence_level"], r["checks"]["S2"], r["payer"]), ([], ["S2"], "chain_incomplete", "none", "not_evaluated:" + want, Key(2).addr))
        for one in ("payee", "mint"):
            self.assertEqual(said(D.tabled(Key(3), Key(4), (one,))), ("chain_incomplete", "none", "not_evaluated:transfer_accounts_in_a_declared_table"))
        # the place of the authority is in the table, and the bundle says that a signer is there: the signed message does not
        r = av.verify_bundle(D.tabled(Key(3), Key(4), ("authority",)))
        self.assertEqual((r["failed"], r["not_evaluated"], r["verdict"], r["checks"]["S2"], r["payer"]), ([], ["S2"], "chain_incomplete", SOLANA, Key(2).addr))
        d["chain_tx"]["meta"]["postTokenBalances"][0]["uiTokenAmount"]["amount"] = "7"          # a failure stays a failure
        self.assertEqual(av.verify_bundle(d)["verdict"], "chain_failed")

    def test_the_control(self):
        table = [(bytes([7]) * 32, [0], [1])]         # a table that the transfer does not use, or where only the account it leaves is, changes nothing
        for d in (built(chain=True), D.tabled(Key(3), Key(4), ("source",)), built(chain=True, version=0, lookups=table, loaded={"writable": [Key(30).addr], "readonly": [Key(31).addr]})):
            r = av.verify_bundle(d)
            self.assertEqual((r["verdict"], r["checks"]["S2"], r["payer"]), ("chain_verified", "verified", Key(2).addr))


class Hedera(unittest.TestCase):
    def setUp(self):
        own = getattr(apc_hedera, "READER_KEYS", [None])        # 0.26.0 has none: the tests below fail there by what it answers
        self.addCleanup(own.__setitem__, 0, own[0])
        own[0] = None

    def test_by_the_key_of_the_bundle(self):
        self.assertEqual(said(H.built()), ("chain_incomplete", "none", HEDERA))
        self.assertEqual(said(H.built(chain=False)), ("chain_incomplete", "none", HEDERA))

    def test_by_the_key_of_the_reader(self):
        mine, other = H.built()["payer_keys"], [{"account": H.PAYER, "key": {"_type": "ED25519", "key": Key(9).pub.hex()}}]
        alone = {k: v for k, v in H.built().items() if k != "payer_keys"}
        elsewhere = [dict(mine[0], account="0.0.5")]
        with tempfile.TemporaryDirectory() as t:
            def ask(d, keys, *more):
                for n, v in (("b", d), ("k", keys)):
                    with open(os.path.join(t, n), "w", encoding="utf-8") as fh:
                        json.dump(v, fh)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = av.main(["apc_verify.py", os.path.join(t, "b"), *(["--payer-keys", os.path.join(t, "k")] if keys is not None else []), *more])
                return rc, None if rc in (3, 64) else json.loads(out.getvalue())["checks"]["H1"]
            self.assertEqual(ask(H.built(), mine), (0, "verified"))
            self.assertEqual((apc_hedera.READER_KEYS[0], said(H.built())[2]), (None, HEDERA))          # nor those of who calls verify_bundle after
            self.assertEqual(ask(alone, mine), (0, "verified"))
            self.assertEqual(ask(H.built(), None), (2, HEDERA))             # the keys of one run are not those of the next
            self.assertEqual(ask(H.built(), other), (1, "failed:payer_signature_invalid"))          # the reader's key wins over the bundle's
            self.assertEqual(ask(dict(alone, payer_keys=other), mine), (0, "verified"))
            self.assertEqual(ask(H.built(), elsewhere), (2, HEDERA))
            self.assertEqual(ask(alone, elsewhere), (2, "not_evaluated:payer_key_not_given"))
            self.assertEqual(ask(H.built(), {"payer_keys": mine})[0], 3)
            self.assertEqual(ask(H.built(), mine, "--payer-keys", os.path.join(t, "k"))[0], 64)
            self.assertEqual(ask(H.built(), None, "--payer-keys")[0], 64)
            self.assertEqual(ask(H.built(), None, "--payer-keys", os.path.join(t, "none"))[0], 3)


if __name__ == "__main__":
    unittest.main()
