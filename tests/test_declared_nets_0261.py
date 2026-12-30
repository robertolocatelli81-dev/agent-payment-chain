"""SPEC 32.49 (0.26.1), Solana and Hedera: what the signed message does not say, and the key that only the bundle names, are not `verified`. The
bundles here are invented; those built as the cases (b) to (e) of that section, with `chain_tx`, were `chain_verified` in 0.26.0. Needs neither the real
corpus nor `cryptography`, so it runs on every job of the CI."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from tests import declared_svm_built as D
from tests import hedera_built as H
from tests.svm_built import Key, built
import apc_hedera
import apc_verify as av

SOLANA, HEDERA = "not_evaluated:transfer_authority_did_not_sign", "not_evaluated:payer_key_declared"


def said(d):
    r = av.verify_bundle(d)
    return r["verdict"], r["evidence_level"], r["checks"].get("H1") or r["checks"]["S2"]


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
