"""SPEC 32.19 (f), (g), (h): three closures of the verifier, each failing on 0.21.9.

(f) tx_sender_eip1559 maps to None (failed:tx_signature_does_not_recover) only a signature from which no
public key is recovered; an error while computing the transaction's digest is the verifier's own and propagates. Until
0.21.9 the digest was computed inside the same `try`, so such an error read as a signature that does not recover.
The other readers that recover a key (apc_authcap, apc_permit2, apc_drafts2) did the same with the address.
(g) _log_eq reads the bundle's log with the bundle's hex rules and refuses one outside them with its path; until 0.21.9
any error there read as "not equal" (no outcome changed: check_inclusion refuses such a log before B3).
(h) the verify402 profile's VM5 reads the block time only when B1 verified the header, as X7 and MP6 do; it read the
header's timestamp whatever B1 said.
Run from the root: python3 -m unittest tests.test_amend02110"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_authcap  # noqa: E402
import apc_drafts2 as d2  # noqa: E402
import apc_offer  # noqa: E402
import apc_permit2  # noqa: E402
import apc_verify as av  # noqa: E402

TX = {"type": "0x2", "chainId": "0x2105", "nonce": "0x0", "maxPriorityFeePerGas": "0x1", "maxFeePerGas": "0x3b9aca00",
      "gas": "0x186a0", "to": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "value": "0x0", "input": "0x",
      "accessList": [], "yParity": "0x0", "r": "0x5", "s": "0x7"}


class TxSenderClosed(unittest.TestCase):

    def test_a_signature_that_gives_no_point_is_none(self):
        # r = 5: x = 5 gives 5^3 + 7 = 132, not a square mod p, so no point R; the recovery refuses (ValueError)
        with self.assertRaises(ValueError):
            av.recover_public_key(av.keccak256(b"x"), 5, 7, 0)
        self.assertIsNone(av.tx_sender_eip1559(TX))

    def test_an_error_in_the_digest_propagates(self):
        with mock.patch.object(av, "_rlp", side_effect=ValueError("the verifier's own error")):
            with self.assertRaises(ValueError):
                av.tx_sender_eip1559(TX)

    def test_an_error_after_the_recovery_propagates(self):
        tx = dict(TX, r=hex(av.SECP_N - 3))         # a signature that recovers a key
        self.assertRegex(av.tx_sender_eip1559(tx), r"\A0x[0-9a-f]{40}\Z")
        with mock.patch.object(av, "public_key_to_address", side_effect=ValueError("the verifier's own error")):
            with self.assertRaises(ValueError):
                av.tx_sender_eip1559(tx)


class OtherReadersClosed(unittest.TestCase):
    """32.19 (f) in apc_authcap._recover, apc_permit2._rec and apc_drafts2._eip191: None only for a signature that gives
    no key; an error while turning the key into an address propagates."""
    D = av.keccak256(b"x")
    R, S = av.SECP_N - 3, 7         # a signature that recovers a key (not the key of any message: only the recovery runs)
    SIG = R.to_bytes(32, "big") + S.to_bytes(32, "big") + b"\x1b"
    NO = (5).to_bytes(32, "big") + S.to_bytes(32, "big") + b"\x1b"         # r = 5: no point, as above

    def readers(self):
        return ((apc_authcap, "public_key_to_address", lambda sig: apc_authcap._recover(self.D, sig)),
                (apc_permit2, "public_key_to_address",
                 lambda sig: apc_permit2._rec(self.D, int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64])),
                (apc_offer, "evm_address", lambda sig: d2._eip191("x", "0x" + sig.hex())))

    def test_no_key_is_none_and_a_key_is_an_address(self):
        for mod, _, call in self.readers():
            with self.subTest(reader=mod.__name__):
                self.assertIsNone(call(self.NO))
                self.assertRegex(call(self.SIG), r"\A0x[0-9a-f]{40}\Z")

    def test_an_error_after_the_recovery_propagates(self):
        for mod, name, call in self.readers():
            with self.subTest(reader=mod.__name__):
                with mock.patch.object(mod, name, side_effect=ValueError("the verifier's own error")):
                    with self.assertRaises(ValueError):
                        call(self.SIG)


LOG = [bytes.fromhex("833589fcd6edb6e08f4c7c32d4f71b54bda02913"), [b"\x11" * 32, b"\x22" * 32, b"\x33" * 32], b""]
JS = {"address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "topics": ["0x" + "11" * 32, "0x" + "22" * 32, "0x" + "33" * 32],
      "data": "0x"}


class LogGrammar(unittest.TestCase):

    def test_equal_and_different(self):
        self.assertTrue(av._log_eq(LOG, JS, "chain_tx.log_transfer"))
        self.assertFalse(av._log_eq(LOG, dict(JS, data="0x01"), "chain_tx.log_transfer"))

    def test_outside_the_grammar_is_refused_with_its_path(self):
        for bad, where in ((dict(JS, address="0xzz"), "address"), (dict(JS, address=5), "address"),
                           (dict(JS, topics=["0x11", JS["topics"][1], JS["topics"][2]]), "topics[]"),
                           (dict(JS, data="0x0"), "data"), ({k: v for k, v in JS.items() if k != "data"}, "data"),
                           (dict(JS, address="833589fcd6edb6e08f4c7c32d4f71b54bda02913ab"), "address"),
                           (dict(JS, address=JS["address"] + "ab"), "address: not 20 bytes"),
                           (dict(JS, topics=[JS["topics"][0] + "ab"] + JS["topics"][1:]), "topics[]: not 32 bytes"),
                           (dict(JS, address="0X" + JS["address"][2:]), "address"), (dict(JS, data=" 0x"), "data"),
                           (dict(JS, data="0x\n"), "data"), (dict(JS, data=None), "data")):
            with self.subTest(where=where, bad=str(bad)[:60]):
                with self.assertRaises(av.Refusal) as e:
                    av._log_eq(LOG, bad, "chain_tx.log_transfer")
                self.assertIn("chain_tx.log_transfer." + where, str(e.exception))


class Vm5ProvenTime(unittest.TestCase):
    DOC = {"inclusion": {"block_header": {"timestamp": hex(1800000000)}}}

    def test_only_with_b1_verified(self):
        self.assertEqual(d2._block_time_iso(self.DOC, {"checks": {"B1": "verified"}}), "2027-01-15T08:00:00Z")
        for b1 in ("failed:header_hash_mismatch", "not_evaluated:absent:no_inclusion", None):
            self.assertIsNone(d2._block_time_iso(self.DOC, {"checks": {"B1": b1}}), b1)
        self.assertIsNone(d2._block_time_iso(self.DOC, {}))

    def test_a_time_past_year_9999_is_no_time(self):
        ok = {"checks": {"B1": "verified"}}
        doc = lambda ts: {"inclusion": {"block_header": {"timestamp": hex(ts)}}}      # noqa: E731
        self.assertEqual(d2._block_time_iso(doc(253402300799), ok), "9999-12-31T23:59:59Z")
        self.assertEqual(d2._block_time_iso(doc(0), ok), "1970-01-01T00:00:00Z")
        for ts in (253402300800, 2 ** 62, 2 ** 255, 2 ** 256 - 1):      # 0.21.9: "10000-…" (VM5 verified), OSError, None
            self.assertIsNone(d2._block_time_iso(doc(ts), ok), ts)

    def test_vm5_through_the_profile(self):
        """The rule, not its helper: the same manifest and header, VM5 by what B1 says (VM2 fails: the signature is not
        the signer's, and VM5 does not wait for it)."""
        acc = {"network": "eip155:8453", "payTo": "0x" + "22" * 20}
        doc = dict(self.DOC, bundle_version="apc-0.3", payment_payload={"accepted": acc})
        m = {"spec": "verify402/seller-payout@1", "chainId": 8453, "payTo": acc["payTo"], "signer": "0x" + "11" * 20,
             "signature": "0x" + "00" * 31 + "05" + "00" * 31 + "07" + "1b"}

        def vm5(expires, b1):
            taken = {"draft_artifacts": [{"profile": d2.PV402, "artifact": dict(m, expiresAt=expires)}]}
            return d2.p_v402(doc, {"checks": {"B1": b1}}, taken)["VM5[0]"]
        self.assertEqual(vm5("2027-01-15T08:00:01Z", "verified"), "verified")
        self.assertEqual(vm5("2027-01-15T08:00:00Z", "verified"), "failed:manifest_expired_at_settlement")
        for b1 in ("failed:header_hash_mismatch", "not_evaluated:absent:no_inclusion"):
            for expires in ("2027-01-15T08:00:01Z", "2020-01-01T00:00:00Z"):
                self.assertEqual(vm5(expires, b1), "not_evaluated:absent:no_block_time", (b1, expires))


if __name__ == "__main__":
    unittest.main()
