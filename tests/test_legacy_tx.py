"""SPEC 32.29 (i): a legacy transaction (type 0x0) in C2: hash, chain and sender, on the example of EIP-155 and on
transactions signed here."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_verify as av  # noqa: E402
from lib.secp256k1 import public_key_to_address, sign  # noqa: E402

# EIP-155, "Example": private key 0x46 * 32, chain 1; the hash is keccak256 of the signed transaction the EIP prints
SIGNED = bytes.fromhex("f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc"
                       "2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83")
EIP155 = {"type": "0x0", "nonce": "0x9", "gasPrice": "0x4a817c800", "gas": "0x5208", "to": "0x" + "35" * 20,
          "value": "0xde0b6b3a7640000", "input": "0x", "v": "0x25",
          "r": "0x28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276",
          "s": "0x67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
          "hash": "0x" + av.keccak256(SIGNED).hex(), "from": "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"}


def first(tx, chain=1):
    return next((x for x in av._tx_alone(tx, chain) if x != "verified"), "verified")


def signed(chain, nonce="0x1"):
    """A legacy transaction signed here; chain None = the form before EIP-155 (v 27 or 28)."""
    tx = dict(EIP155, nonce=nonce, input="0xe3ee160e")
    fields = [av._q(tx[k], k) for k in ("nonce", "gasPrice", "gas")] + [bytes.fromhex(tx["to"][2:]), av._q(tx["value"], "value"),
                                                                       bytes.fromhex(tx["input"][2:])]
    digest = av.keccak256(av._rlp(fields + ([] if chain is None else [av.apc_block._int_bytes(chain), b"", b""])))
    r, s, *_ = sign(digest, 7, 11)
    if s > av.SECP_N // 2:
        s = av.SECP_N - s
    who = {public_key_to_address(av.recover_public_key(digest, r, s, y), av.keccak256): y for y in (0, 1)}
    me = public_key_to_address(PUB, av.keccak256)
    v = who[me] + (27 if chain is None else 35 + 2 * chain)
    tx.update(v=hex(v), r=hex(r), s=hex(s))
    tx["from"] = me
    tx["hash"] = av.tx_hash_of(tx)
    return tx


_d = av.keccak256(b"any")
_r, _s, *_ = sign(_d, 7, 11)
_c = [{av.recover_public_key(d, r, s, y) for y in (0, 1)} for d in (_d, av.keccak256(b"other")) for r, s, *_ in (sign(d, 7, 11),)]
(PUB,) = _c[0] & _c[1]          # the key that recovers from two signatures of the private key 7


class LegacyTransaction(unittest.TestCase):
    def test_the_example_of_eip_155(self):
        self.assertEqual(first(EIP155), "verified")
        self.assertEqual(av.tx_sender(EIP155), EIP155["from"])

    def test_each_field_is_bound(self):
        for k, bad in (("nonce", "0x8"), ("gasPrice", "0x1"), ("gas", "0x5209"), ("to", "0x" + "36" * 20), ("value", "0x1"),
                       ("input", "0x00"), ("v", "0x26"), ("r", "0x1"), ("s", "0x1"), ("hash", "0x" + "11" * 32)):
            self.assertEqual(first(dict(EIP155, **{k: bad})), "failed:tx_hash_not_its_rlp", k)
        self.assertEqual(first(dict(EIP155, **{"from": "0x" + "11" * 20})), "failed:tx_from_not_its_signer")

    def test_the_chain_is_the_signed_one(self):
        self.assertEqual(first(EIP155, 8453), "failed:tx_chainId_not_network")
        self.assertEqual(first(dict(EIP155, chainId="0x2105"), 8453), "failed:tx_chainId_not_network")   # the reply's word is not read
        zero = dict(EIP155, v="0x23")               # 35: EIP-155 with chain 0, not the form before it
        zero["hash"] = av.tx_hash_of(zero)
        self.assertEqual(first(zero), "failed:tx_chainId_not_network")
        for chain in (1, 8453, 59144, 5042002):
            self.assertEqual(first(signed(chain), chain), "verified", chain)

    def test_signed_for_no_chain(self):
        tx = signed(None)
        self.assertIn(tx["v"], ("0x1b", "0x1c"))
        self.assertEqual(av.tx_sender(tx), tx["from"])
        self.assertEqual(first(tx), "not_evaluated:tx_signed_for_no_chain")
        self.assertEqual(first(dict(tx, **{"from": "0x" + "11" * 20})), "failed:tx_from_not_its_signer")

    def test_v_of_no_form_and_high_s(self):
        for v in ("0x0", "0x1", "0x1d", "0x22"):
            tx = dict(EIP155, v=v)
            tx["hash"] = av.tx_hash_of(tx)
            self.assertEqual(first(tx), "failed:tx_signature_does_not_recover", v)
        tx = dict(EIP155, v="0x26", s=hex(av.SECP_N - int(EIP155["s"], 16)))
        tx["hash"] = av.tx_hash_of(tx)
        self.assertEqual(first(tx), "failed:tx_signature_does_not_recover")

    def test_a_signature_that_gives_no_address_fails_also_without_from(self):
        """Review of 2026-12-26: until here r = 1, s = 1, r = 0 or a high s passed C2 when the reply carried no `from`."""
        bare = {k: v for k, v in EIP155.items() if k != "from"}
        self.assertEqual(first(bare), "verified")
        x1559 = {"type": "0x2", "chainId": "0x1", "nonce": "0x1", "maxPriorityFeePerGas": "0x1", "maxFeePerGas": "0x2",
                 "gas": "0x5208", "to": "0x" + "35" * 20, "value": "0x0", "input": "0x", "accessList": [], "yParity": "0x0",
                 "r": EIP155["r"], "s": EIP155["s"]}
        x1559["hash"] = av.tx_hash_of(x1559)
        self.assertEqual(first(x1559), "verified")
        for tx in (bare, x1559):
            for over in ({"r": "0x0"}, {"s": "0x0"}, {"s": hex(av.SECP_N - int(EIP155["s"], 16))}, {"r": hex(av.SECP_N)}):
                bad = dict(tx, **over)
                bad["hash"] = av.tx_hash_of(bad)
                self.assertEqual(first(bad), "failed:tx_signature_does_not_recover", (tx["type"], over))

    def test_a_creation_is_refused_and_the_replys_other_members_are_not_read(self):
        for to in (None, "0x"):
            with self.assertRaises(av.Refusal):
                first(dict(EIP155, to=to))
        extra = dict(EIP155, maxFeePerGas="0x1", maxPriorityFeePerGas="0x1", accessList=[{"x": 1}], yParity="0x1", chainId="0x2105")
        self.assertEqual(first(extra), "verified")
        self.assertEqual(av.tx_sender(extra), EIP155["from"])

    def test_missing_or_malformed_is_refused_and_other_types_are_not_read(self):
        for k in ("nonce", "gasPrice", "gas", "to", "value", "input", "v", "r", "s"):
            tx = dict(EIP155)
            del tx[k]
            with self.assertRaises(av.Refusal, msg=k):
                first(tx)
            with self.assertRaises(av.Refusal, msg=k):
                first(dict(EIP155, **{k: "0x0g"}))
        for t in ("0x1", "0x3", "0x4", "0x6a", None):
            self.assertEqual(first(dict(EIP155, type=t)), "not_evaluated:tx_type_%s_hash_not_recomputed" % t)


if __name__ == "__main__":
    unittest.main()
