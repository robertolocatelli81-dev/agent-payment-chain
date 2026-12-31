"""SPEC 32.69: a payer's signature whose last byte is 0 or 1. Every key, payment and transaction here is invented for the test."""
import copy
import unittest

from tests import test_breach_first as F        # skips with its reason when the pack or openssl is absent
import apc_block as ab
import apc_unpaid
import apc_verify as av

S, NOW = F.S, F.NOW
OPEN = "not_evaluated:v_0_or_1_must_be_sent_as_27_or_28"


def signed(doc, change):
    """The payment with the bytes of its signature changed, its transaction as it was."""
    d = copy.deepcopy(doc)
    p = d["payment_payload"]["payload"]
    p["signature"] = "0x" + bytes(change(bytearray.fromhex(p["signature"][2:]))).hex()
    return d


def v(n):
    return lambda b: b[:64] + bytes([n(b[64]) if callable(n) else n])


def low(b):
    return b[:64] + bytes([b[64] - 27])


def high_s(b):
    return b[:32] + F.word(S.N - int.from_bytes(b[32:64], "big")) + bytes([55 - b[64]])


def resent(m, doc, word):
    """The same payment in a transaction whose v is `word`, signed again by the settler: what a facilitator that converts nothing sends."""
    d = copy.deepcopy(doc)
    tx = d["chain_tx"]["tx"]
    data = bytearray.fromhex(tx["input"][2:])
    data[4 + 6 * 32:4 + 7 * 32] = F.word(word)
    body = [ab._int_bytes(int(tx[k], 16)) for k in ("chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas")] + [bytes.fromhex(tx["to"][2:]), b"", bytes(data), []]
    r, s, y = F.low_s(av.keccak256(b"\x02" + ab.rlp(body)), m.settler)
    h = "0x" + av.keccak256(b"\x02" + ab.rlp(body + [ab._int_bytes(x) for x in (y, r, s)])).hex()
    tx.update(input="0x" + data.hex(), r=hex(r), s=hex(s), v=hex(y), yParity=hex(y), hash=h)
    d["settlement"]["transaction"] = d["chain_tx"]["log_authorization_used"]["transactionHash"] = d["chain_tx"]["log_transfer"]["transactionHash"] = h
    return d


def said(d):
    c = av.verify_bundle(d)["checks"]
    return c["L2.sig"], c.get("C1")


class LastByte(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = F.Mandate()
        cls.paid = []
        while len({d["payment_payload"]["payload"]["signature"][-2:] for d in cls.paid}) < 2 or len(cls.paid) < 3:       # both values of v
            cls.paid.append(cls.m.pay(100 + len(cls.paid), NOW + 60 + len(cls.paid)))
        cls.sent = [{k: x for k, x in d.items() if k not in ("settlement", "chain_tx")} for d in cls.paid]

    def test_alone_it_is_open_and_never_failed(self):
        for d in self.sent:
            self.assertEqual(said(d)[0], "verified")
            self.assertEqual(said(signed(d, low))[0], OPEN)
            self.assertNotEqual(av.verify_bundle(signed(d, low))["verdict"], "chain_failed")

    def test_the_transaction_carries_it_with_27_or_28(self):
        for d in self.paid:
            self.assertEqual(said(d), ("verified", "verified"))
            self.assertEqual(said(signed(d, low)), ("verified", "verified"))
            self.assertEqual(av.verify_bundle(signed(d, low))["verdict"], av.verify_bundle(d)["verdict"])
            x = signed(d, low)
            x["chain_tx"]["log_authorization_used"]["topics"][2] = "0x" + "ee" * 32         # C2 failed: nothing shows that the token took it
            self.assertEqual(said(x)[0], OPEN)

    def test_a_transaction_that_carries_0_or_1(self):
        for d in self.paid:
            x = signed(resent(self.m, d, d["payment_payload"]["payload"]["signature"][-2:] == "1c"), low)
            self.assertEqual(said(x), (OPEN, "verified"))
            self.assertEqual(said(signed(x, v(lambda n: n + 27))), ("verified", "failed:tx_signature_differs_from_payload"))      # one way only

    def test_the_transaction_carries_another_signature(self):
        """The other point, in the payment as 0 or 1 and in the transaction as 27 or 28: C1 holds, and the signature is still not the payer's."""
        for d in self.paid:
            v1 = int(d["payment_payload"]["payload"]["signature"][-2:], 16)
            x = signed(resent(self.m, d, 55 - v1), v(55 - v1))
            low_x = signed(x, low)
            self.assertEqual(said(x)[1], "verified")
            self.assertEqual(said(low_x), said(x))
            self.assertNotEqual(said(low_x)[0], "verified")
            for n in (2, 26):                       # only 0 and 1 are another way to write it
                self.assertEqual(said(signed(resent(self.m, d, n + 27), v(n))), ("failed:v_not_27_or_28", "failed:tx_signature_differs_from_payload"))

    def test_what_is_wrong_stays_wrong(self):
        for d in self.paid:
            for docs in (d, {k: x for k, x in d.items() if k not in ("settlement", "chain_tx")}):
                self.assertRegex(said(signed(docs, v(lambda n: 28 - n)))[0], "^failed:(recovers_|no_recovery)")                 # the other point
                self.assertEqual(said(signed(docs, lambda b: low(high_s(b))))[0], said(signed(docs, high_s))[0])
                self.assertTrue(said(signed(docs, high_s))[0].startswith("failed:high_s"))
                for n in [*range(2, 27), *range(29, 256)] if docs is self.paid[0] else (2, 26, 29, 255):
                    self.assertEqual(said(signed(docs, v(n)))[0], "failed:v_not_27_or_28", n)
            self.assertEqual(said(signed(d, v(lambda n: 28 - n)))[1], "failed:tx_signature_differs_from_payload")

    def test_a_payment_never_paid(self):
        p = signed(self.sent[0], low)["payment_payload"]
        r = apc_unpaid.unpaid(p, {"format": apc_unpaid.FORMAT, "block_header": {}, "account": ["0x00"], "nonce": ["0x00"], "implementation": ["0x00"]}, "0x" + "00" * 32)
        self.assertEqual({k: r[k] for k in ("outcome", "reason")}, {"outcome": "could_not_be_checked", "reason": "signature_" + OPEN})

    def test_it_is_counted_in_the_spend(self):
        docs = [signed(d, low) for d in self.paid[:3]]
        r = F.sp.spend(docs, self.m.user_jwk, F.two(self.m, docs), "major", asked=(F.A, F.B))
        self.assertEqual((r["verdict"], r["total"]), ("mandate_respected", 303))

    def test_the_guard_does_not_say_pay(self):
        from tests import test_guard as G
        doc = G.pay(G.opened([G.RANGE]), 10)
        self.assertEqual(G.ask(copy.deepcopy(doc), G.state()), "pay")
        self.assertEqual(G.ask(signed(doc, low), G.state()), "check_open:K3=not_evaluated:by_L2.sig,L2.sig=" + OPEN)


if __name__ == "__main__":
    unittest.main()
