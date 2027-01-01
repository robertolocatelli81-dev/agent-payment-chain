"""SPEC 32.43: x402 `exact` on Hedera. Two sets: the attempts to pay on the test network of 2027-01-01 (32.71), and the rest, for which nothing was paid: the transactions of tests/fixtures_hedera/vectors.json are built and signed by the Hedera SDK
with test keys (tools/hedera_vectors.mjs) and carry the answer of the x402 reference facilitator, the others are written by tests/hedera_built.py."""
import base64
import copy
import json
import os
import random
import unittest
from unittest import mock

from tests import hedera_built as H
from tests.svm_built import Key
import apc_batch
import apc_hedera as h
import apc_report as rep
import apc_statement as stm
import apc_verify as av
from tools import fetch_hedera

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = int(os.environ.get("APC_HEDERA_CASES", "400"))


def verdict(d):
    try:
        with H.reader(d):
            return av.verify_bundle(copy.deepcopy(d))
    except av.Unsupported as e:
        return {"verdict": "unsupported", "checks": {}, "reason": str(e)}
    except av.Refusal as e:
        return {"verdict": "refused", "checks": {}, "reason": str(e)}


def but(d, path, v):
    """d with the member at `path` set to v (None: taken away)."""
    d = copy.deepcopy(d)
    x = d
    for k in path[:-1]:
        x = x[k]
    if v is None:
        del x[path[-1]]
    else:
        x[path[-1]] = v
    return d


def paid(moves=None, signers=(Key(2),), asset=H.USDC, amount=1000, keys=None, bodies=None, **kw):
    d = H.built(amount, asset, chain=False, moves=moves)
    d["payment_payload"]["payload"]["transaction"] = H.transaction(bodies or [H.body(moves or {asset: [(H.PAYER, -amount), (H.PAYEE, amount)]}, **kw)], signers)
    if keys is not None:
        d["payer_keys"] = keys
    return d


def shown(d):
    c = verdict(d)
    return c["checks"].get("H1", c["verdict"]), c["checks"].get("H2"), c["checks"].get("H3")


OK = ("verified",) * 3


class Reference(unittest.TestCase):
    def test_the_answers_of_the_reference_facilitator(self):
        with open(os.path.join(HERE, "fixtures_hedera", "vectors.json"), encoding="utf-8") as f:
            cases = json.load(f)
        why = {"invalid_exact_hedera_payload_signature_invalid": "H1", "invalid_exact_hedera_payload_amount_mismatch": "H3", "invalid_exact_hedera_payload_extra_positive_transfers": "H3"}
        self.assertEqual((len(cases), sum(c["valid"] for c in cases)), (120, 19))
        for i, c in enumerate(cases):
            with self.subTest(i):
                r = verdict({"bundle_version": "apc-0.26", "payer_keys": [{"account": a, "key": {"_type": t, "key": k}} for a, t, k in c["public"]], "payment_payload": {"x402Version": 2, "accepted": c["accepted"], "payload": {"transaction": c["transaction"]}}})
                self.assertEqual((not r["failed"], r["evidence_level"]), (True, "signature") if c["valid"] else (False, "none"), (r["checks"], c["reason"]))
                self.assertEqual((r["transaction_id"], h.parse(c["transaction"], "t")["memo"]), (c["id"], c["memo"]))
                if not c["valid"]:
                    self.assertIn(why.get(c["reason"], "H2"), r["failed"])


class Payload(unittest.TestCase):
    def test_a_payment_in_order(self):
        for asset in (H.USDC, H.HBAR):
            r = verdict(H.built(asset=asset, memo="caffè"))
            self.assertEqual((r["verdict"], r["evidence_level"], r["facilitator_reply"], r["payer"], r["fee_payer"], r["block_bound"]), ("chain_verified", "settlement_record", "verified", H.PAYER, H.FEE, False))
            self.assertEqual({k: v for k, v in r["checks"].items() if not v.startswith("not_evaluated:absent")}, dict.fromkeys(("H1", "H2", "H3", "T1", "C1", "C2", "C3"), "verified"))
        one = copy.deepcopy(H.built(chain=False))
        one["payment_payload"]["payload"]["transaction"] = H.transaction([H.body({H.USDC: [(H.PAYER, -1000), (H.PAYEE, 1000)]})], alone=True)
        self.assertEqual((verdict(one)["verdict"], verdict(one)["evidence_level"]), ("chain_incomplete", "signature"))     # signed, not shown executed

    def test_who_signed(self):
        right = {"_type": "ED25519", "key": Key(2).pub.hex()}
        self.assertEqual(shown(but(paid(), ("payer_keys",), None))[0], "not_evaluated:payer_key_not_given")
        self.assertEqual(verdict(but(paid(), ("payer_keys",), None))["verdict"], "chain_incomplete")
        for signers, want in (((), "failed:payer_signature_invalid"), ((Key(3),), "failed:payer_signature_invalid"), ((Key(3), Key(2)), "verified")):
            self.assertEqual(shown(paid(signers=signers))[0], want)
        self.assertEqual(shown(paid(keys=[{"account": "0.0.5", "key": right}]))[0], "not_evaluated:payer_key_not_given")
        # signed for one node and not for the other
        both = [H.body({H.USDC: [(H.PAYER, -1000), (H.PAYEE, 1000)]}, n) for n in ("0.0.3", "0.0.4")]
        a, b = (h.parse(H.transaction(both, k), "t")["signed"] for k in ((Key(2),), ()))
        raw = b"".join(H.sub(1, H.sub(5, H.sub(1, x) + H.sub(2, b"".join(H.sub(1, H.sub(1, p) + H.sub(3, s)) for p, s in pairs)))) for x, pairs in (a[0], b[1]))
        self.assertEqual(shown(but(paid(), ("payment_payload", "payload", "transaction"), base64.b64encode(raw).decode()))[0], "failed:payer_signature_invalid")
        # two accounts pay: each must have signed, and a key missing does not hide the other's failure
        moves, two = {H.USDC: [(H.PAYER, -400), ("0.0.8002", -600), (H.PAYEE, 1000)]}, [{"account": H.PAYER, "key": right}, {"account": "0.0.8002", "key": {"_type": "ED25519", "key": Key(3).pub.hex()}}]
        for signers, keys, want in (((Key(2), Key(3)), two, "verified"), ((Key(2),), two, "failed:payer_signature_invalid"), ((Key(2), Key(3)), two[:1], "not_evaluated:payer_key_not_given"), ((Key(3),), two[:1], "failed:payer_signature_invalid")):
            r = verdict(paid(moves, signers, keys=keys))
            self.assertEqual((r["checks"]["H1"], r["payer"]), (want, None))

    def test_keys(self):
        """Lists and thresholds against a count made here; every shape of three keys, every set of signers."""
        def leaf(i):
            return H.sub(2, Key(i).pub)

        def lst(ks):
            return b"".join(H.sub(1, k) for k in ks)
        ks = [leaf(2), leaf(3), leaf(5)]
        shapes = [(H.sub(6, lst(ks)), lambda s: len(s) == 3)] + [(H.sub(5, H.num(1, n) + H.sub(2, lst(ks))), lambda s, n=n: len(s) >= n) for n in (1, 2, 3)] \
            + [(H.sub(6, lst([ks[0], H.sub(5, H.num(1, 1) + H.sub(2, lst(ks[1:])))])), lambda s: 2 in s and len(s) > 1)]
        for blob, enough in shapes:
            for mask in range(8):
                s = [k for i, k in enumerate((2, 3, 5)) if mask >> i & 1]
                self.assertEqual(shown(paid(signers=[Key(i) for i in s], keys=[{"account": H.PAYER, "key": {"_type": "ProtobufEncoded", "key": blob.hex()}}]))[0] == "verified", enough(s))
        deep = leaf(2)
        for _ in range(9):
            deep = H.sub(6, H.sub(1, deep))
        for blob, want in ((H.sub(6, b""), "refused"), (H.sub(5, H.sub(2, lst(ks))), "refused"), (H.sub(5, H.num(1, 4) + H.sub(2, lst(ks))), "refused"), (leaf(2) + leaf(2), "refused"), (leaf(2) + H.sub(7, b"\2" + bytes(32)), "refused"),
                           (H.sub(2, bytes(31)), "refused"), (H.sub(7, b"\4" + bytes(32)), "refused"), (H.sub(3, b"rsa"), "unsupported"), (H.sub(1, H.num(3, 5)), "unsupported"), (deep, "unsupported"), (H.sub(9, b""), "refused")):
            self.assertEqual(shown(paid(keys=[{"account": H.PAYER, "key": {"_type": "ProtobufEncoded", "key": blob.hex()}}]))[0], want, blob.hex()[:40])
        right = {"account": H.PAYER, "key": {"_type": "ED25519", "key": Key(2).pub.hex()}}
        for keys, want in (([], "refused"), ({}, "refused"), ([right, right], "refused"), ([dict(right, more=1)], "refused"), ([but(right, ("key", "_type"), "RSA")], "unsupported"), ([but(right, ("key", "key"), Key(2).pub.hex().upper())], "refused"),
                           ([but(right, ("account",), "0.0.08001")], "refused"), ([but(right, ("account",), "8001")], "refused"), ([but(right, ("key",), None)], "refused")):
            self.assertEqual(shown(paid(keys=keys))[0], want, keys)

    def test_ecdsa(self):
        """Every ECDSA signature of the SDK in the vectors, and its twin with the other s, which the network's library refuses."""
        with open(os.path.join(HERE, "fixtures_hedera", "vectors.json"), encoding="utf-8") as f:
            cases = [c for c in json.load(f) if c["valid"]]
        n = 0
        for c in cases:
            for body, pairs in h.parse(c["transaction"], "t")["signed"]:
                for prefix, sig in pairs:
                    if len(prefix) == 33:
                        n += 1
                        s = int.from_bytes(sig[32:], "big")
                        self.assertTrue(h._ecdsa(prefix, body, sig))
                        for bad in (sig[:32] + b"\0" + sig[32:], sig[:32] + (h.SECP_N - s).to_bytes(32, "big"), sig + b"\0", sig[:63], bytes(64), sig[:32] + bytes(32), bytes(32) + sig[32:], b"\xff" * 32 + sig[32:]):
                            self.assertFalse(h._ecdsa(prefix, body, bad))
                        self.assertFalse(h._ecdsa(bytes([prefix[0] ^ 1]) + prefix[1:], body, sig))
                        self.assertFalse(h._ecdsa(prefix, body + b"\0", sig))
        self.assertGreater(n, 10)

    def test_the_prefix_of_a_signature(self):
        body = H.body({H.USDC: [(H.PAYER, -1000), (H.PAYEE, 1000)]})
        for prefix, want in ((b"", "verified"), (Key(2).pub[:4], "verified"), (Key(3).pub[:4], "failed:payer_signature_invalid"), (Key(2).pub + b"\0", "failed:payer_signature_invalid")):
            pairs = H.sub(1, H.sub(1, prefix) + H.sub(3, Key(2).sign(body)))
            d = but(paid(), ("payment_payload", "payload", "transaction"), base64.b64encode(H.sub(1, H.sub(5, H.sub(1, body) + H.sub(2, pairs)))).decode())
            self.assertEqual(shown(d)[0], want)
        many = H.sub(1, H.sub(5, H.sub(1, body) + H.sub(2, H.sub(1, H.sub(3, bytes(64))) * 1001)))
        self.assertEqual(shown(but(paid(), ("payment_payload", "payload", "transaction"), base64.b64encode(many).decode()))[0], "unsupported")

    def test_the_transfers(self):
        P, Q, F, X, U = H.PAYER, H.PAYEE, H.FEE, "0.0.9", H.USDC
        for moves, want in (({U: [(P, -999), (Q, 999)]}, (None, "failed:amount_mismatch")), ({U: [(P, -1001), (Q, 1001)]}, (None, "failed:amount_mismatch")), ({U: [(P, -1001), (Q, 1000), (X, 1)]}, (None, "failed:another_receiver")),
                            ({U: [(P, -1001), (Q, 1000)]}, ("failed:transfers_do_not_sum_to_zero", None)), ({U: [(P, -999), (F, -1), (Q, 1000)]}, ("failed:fee_payer_debited", None)),
                            ({U: [(P, -1000), (Q, 1000)], "0.0.9": [(P, -1), (Q, 1)]}, ("failed:another_asset_moves", None)), ({U: [(P, -1000), (Q, 1000)], H.HBAR: [(P, -1), (Q, 1)]}, ("failed:another_asset_moves", None)),
                            ({"0.0.9": [(P, -1000), (Q, 1000)]}, ("failed:another_asset_moves", "failed:amount_mismatch")), ({U: [(P, -1000), (Q, 600), (Q, 400)]}, (None, None)), ({U: [(P, -600), (P, -400), (Q, 1000)]}, (None, None)),
                            ({U: [(P, -1000), (Q, 1000), (X, 5), (X, -5)]}, (None, None)), ({U: [(P, -1000), (Q, 1000)], H.HBAR: [(F, -1), (Q, 1)]}, ("failed:another_asset_moves", None))):
            self.assertEqual(shown(paid(moves))[1:], tuple(x or "verified" for x in want), moves)
        self.assertEqual(shown(paid({U: [(P, -1000), (Q, 1000), (X, 5), (X, -5)]})), OK)         # X pays nothing, so it need not sign
        self.assertEqual(shown(paid({U: [(Q, 1000)]}))[0], "failed:no_payer")
        self.assertEqual(shown(paid(fee_payer="0.0.7009"))[1], "failed:fee_payer_mismatch")
        self.assertEqual(shown(but(paid({U: [(P, -1000), (F, 1000)]}), ("payment_payload", "accepted", "payTo"), F)), OK)      # the sponsor may be the one paid

    def test_closed(self):
        """What is not read is never passed: every field of the messages outside the ones named, and forms protobuf allows and this format does not."""
        mv = {H.USDC: [(H.PAYER, -1000), (H.PAYEE, 1000)]}
        good = H.body(mv)
        sign = lambda b: but(paid(), ("payment_payload", "payload", "transaction"), H.transaction([b]))
        self.assertEqual(shown(sign(good)), OK)
        for k in list(range(1, 110)) + [1001, 1002, 1003]:
            for extra in (H.var(k << 3) + b"\1", H.sub(k, b"")):
                want = ("refused",) if k in (1, 2, 3, 4, 5, 6, 14, 30, 61, 62, 63, 64) or 94 < k < 1001 or k == 1003 else ("unsupported",)
                if (k, extra[0] & 7) != (5, 0) and extra != H.sub(6, b""):       # 5, the old wish for a record, and an empty memo change nothing
                    self.assertIn(shown(sign(good + extra))[0], want, k)
        tid, node = H.sub(1, H.num(1, H.START) + H.num(2, 5)) + H.sub(2, H.ent(H.FEE)), H.sub(2, H.ent("0.0.3"))
        acct = lambda a, n, more=b"": H.sub(2, H.sub(1, H.ent(a)) + H.num(2, n * 2 if n > 0 else -n * 2 - 1) + more)
        tokens = lambda *x: H.sub(14, H.sub(2, H.sub(1, H.ent(H.USDC)) + b"".join(x)))
        rest, both = node + H.num(3, 10 ** 8) + H.sub(4, H.num(1, 120)), acct(H.PAYER, -1000) + acct(H.PAYEE, 1000)
        for b, want in ((H.sub(1, tid) + rest + tokens(both), "verified"), (H.sub(1, tid + H.num(3, 1)) + rest + tokens(both), "unsupported"), (H.sub(1, tid + H.num(4, 1)) + rest + tokens(both), "unsupported"),
                        (H.sub(1, tid) + rest + tokens(acct(H.PAYER, -1000, H.num(3, 1)), acct(H.PAYEE, 1000)), "unsupported"), (H.sub(1, tid) + rest + tokens(acct(H.PAYER, -1000, H.sub(4, b"")), acct(H.PAYEE, 1000)), "unsupported"),
                        (H.sub(1, tid) + rest + tokens(acct(H.PAYER, -1000, H.var(24) + b"\0"), acct(H.PAYEE, 1000)), "verified"), (H.sub(1, tid) + rest + tokens(both, H.sub(3, b"")), "unsupported"),
                        (H.sub(1, tid) + rest + tokens(both, H.sub(4, H.num(1, 6))), "verified"), (H.sub(1, tid) + rest + tokens(both, H.sub(2, H.num(2, 4))), "refused"),
                        (H.sub(1, tid) + rest + tokens(both, H.sub(2, H.sub(1, H.sub(4, bytes(20))) + H.num(2, 4))), "unsupported"), (H.sub(1, tid) + rest + H.sub(14, H.sub(2, H.sub(1, H.ent(H.USDC)) + both) * 2), "refused"),
                        (H.sub(1, tid) + node + H.num(3, 1) + tokens(both), "refused"), (H.sub(1, tid) + node + H.sub(4, b"") + tokens(both), "refused"), (rest + tokens(both), "refused"), (H.sub(1, tid) + rest, "refused"),
                        (H.sub(1, H.sub(1, H.num(1, H.START) + H.num(2, 10 ** 9)) + H.sub(2, H.ent(H.FEE))) + rest + tokens(both), "refused"), (H.sub(1, H.sub(1, H.num(1, 5))) + rest + tokens(both), "refused"),
                        (H.sub(1, tid) + rest + tokens(both) + H.sub(6, b"\xff"), "refused"), (H.sub(1, tid) + rest + H.sub(14, H.sub(2, both)), "refused")):
            self.assertEqual(shown(sign(b))[0], want, b.hex())
        a, b = H.body(mv), H.body(mv, "0.0.4", memo="other")
        for x in (b, a + H.num(5, 1)):
            self.assertEqual(shown(but(paid(), ("payment_payload", "payload", "transaction"), H.transaction([a, x])))[0], "refused")
        self.assertEqual(shown(but(paid(), ("payment_payload", "payload", "transaction"), H.transaction([a] * 65)))[0], "unsupported")
        signed = H.sub(1, a) + H.sub(2, b"")
        for raw, want in ((H.sub(5, signed + H.num(3, 1)), "unsupported"), (H.sub(4, a), "unsupported"), (H.sub(5, signed) + H.sub(3, b""), "unsupported"), (H.sub(5, signed) + b"\0", "refused"), (H.sub(5, signed) * 2, "refused"),
                          (H.sub(5, signed + H.sub(2, H.sub(1, H.sub(4, b"rsa")))), "refused"), (H.sub(5, H.sub(1, a) + H.sub(2, H.sub(1, H.sub(4, b"rsa")))), "unsupported"), (H.sub(5, H.sub(1, a) + H.sub(2, H.sub(1, H.sub(1, b"x")))), "refused"),
                          (H.sub(5, H.sub(1, a) + H.sub(2, H.sub(1, H.sub(3, b"x") + H.sub(6, b"x")))), "refused"), (b"\x2a\x80\x00", "refused"), (H.sub(5, signed)[:1] + H.var(len(signed) + 1) + signed, "refused"), (b"\xaa\x00" + H.sub(5, signed)[1:], "refused"),
                          (H.sub(5, H.sub(1, a + b"\x28" + b"\xff" * 9 + b"\x7f")), "refused"), (H.sub(5, H.sub(1, a + b"\x28" + b"\xff" * 9 + b"\x01")), "failed:payer_signature_invalid"),
                          (H.sub(5, H.sub(1, H.body(mv, node="0.0.%d" % (1 << 63)))), "refused"), (H.sub(5, H.sub(1, H.body(mv, node="0.0.%d" % ((1 << 63) - 1)))), "failed:payer_signature_invalid"), (b"\x2a\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", "refused"), (b"\x2a\x05a", "refused"), (b"\x2a", "refused")):
            self.assertEqual(shown(but(paid(), ("payment_payload", "payload", "transaction"), base64.b64encode(raw).decode()))[0], want, raw[:9].hex())
        text = next(t for t in (H.transaction([H.body(mv, memo="x" * n)]) for n in range(1, 4)) if t.endswith("=") and not t.endswith("=="))
        self.assertEqual(verdict(but(paid(), ("payment_payload", "payload", "transaction"), text[:-2] + chr(ord(text[-2]) + 1) + "="))["verdict"], "refused")      # bits after the last byte
        for text in ("", "AA", "====", "AAAA\n", "Kg==x", 5, []):
            self.assertEqual(verdict(but(paid(), ("payment_payload", "payload", "transaction"), text))["verdict"], "refused")

    def test_any_byte_changed(self):
        """No byte of the transaction can change and leave the payment good, but for signatures nobody needs: here there are none."""
        r, raw = random.Random(7), base64.b64decode(paid()["payment_payload"]["payload"]["transaction"])
        for i in range(CASES):
            k = i % len(raw) if CASES >= len(raw) else r.randrange(len(raw))
            how = r.randrange(3)
            x = raw[:k] + bytes([raw[k] ^ 1 << r.randrange(8)]) + raw[k + 1:] if how == 0 else raw[:k] + raw[k + 1:] if how == 1 else raw[:k] + bytes([r.randrange(256)]) + raw[k:]
            if x != raw:
                got = shown(but(paid(), ("payment_payload", "payload", "transaction"), base64.b64encode(x).decode()))
                # a public key prefix shorter or absent still names the same signature, as the network reads it
                self.assertTrue(got != OK or h.parse(base64.b64encode(x).decode(), "t")["signed"][0][0] == h.parse(base64.b64encode(raw).decode(), "t")["signed"][0][0], (k, how))

    def test_the_requirement(self):
        d, a = paid(), ("payment_payload", "accepted")
        for k, v, want in (("scheme", "upto", "unsupported"), ("network", "hedera:previewnet", "unsupported"), ("network", "Hedera:mainnet", "unsupported"), ("amount", "0", "refused"), ("amount", "01000", "refused"), ("amount", 1000, "refused"),
                           ("amount", str(1 << 63), "refused"), ("asset", "HBAR", "refused"), ("asset", "0.0.0456858", "refused"), ("payTo", "0x" + "0" * 40, "refused"), ("payTo", "0.0.7002-abcde", "refused"), ("maxTimeoutSeconds", "180", "refused"),
                           ("extra", {}, "refused"), ("extra", [], "refused"), ("extra", {"feePayer": H.FEE, "splits": [1]}, "unsupported"), ("extra", {"feePayer": "x"}, "refused"), ("extra", {"feePayer": H.FEE, "assetTransferMethod": "transferExecutor"}, "unsupported"), ("more", 1, "refused"), ("asset", None, "refused"),
                           ("network", "hedera:testnet", "chain_incomplete"), ("extra", {"feePayer": H.FEE, "assetTransferMethod": "cryptoTransfer"}, "chain_incomplete"), ("extra", {"feePayer": H.FEE, "x": 1}, "chain_incomplete")):
            self.assertEqual(verdict(but(d, a + (k,), v))["verdict"], want, (k, v))
        for path, v, want in ((("payment_payload", "x402Version"), 1, "unsupported"), (("payment_payload", "extensions"), [], "refused"), (("payment_payload", "more"), 1, "refused"), (("inclusion",), {}, "refused"), (("payment_payload", "payload", "more"), 1, "refused"),
                              (("mandate",), {}, "refused")):
            self.assertEqual(verdict(but(d, path, v))["verdict"], want, path)
        req = {"x402Version": 2, "resource": {"url": "https://a.example/x"}, "accepts": [H.accepted()]}
        for pr, want in ((req, "verified"), (dict(req, accepts=[H.accepted(5)]), "failed:accepted_not_offered"), (dict(req, x402Version=1), None), (dict(req, accepts=[]), None), (dict(req, accepts=[1]), None), (dict(req, error=5), None), (dict(req, extensions=[]), None)):
            self.assertEqual(verdict(dict(d, payment_required=pr))["checks"].get("K4"), want)
        elsewhere = but(dict(d, payment_required=req), ("payment_payload", "resource"), {"url": "https://b.example/x"})
        self.assertEqual(verdict(elsewhere)["checks"]["K4"], "failed:resource_url_mismatch")


    def test_what_offers_and_receipts_are_compared_with(self):
        seen = []
        d = dict(H.built(), payment_required={"x402Version": 2, "resource": {"url": "https://a.example/x"}, "accepts": [H.accepted()]})
        with mock.patch.object(h, "offer_receipt_checks", lambda doc, ctx, trust: (seen.append(ctx), ({}, [], None))[1]):
            verdict(d)
            verdict(but(d, ("payment_payload", "resource"), {"url": "https://a.example/y"}))
            verdict(paid())
        tid = "%s@%d.%09d" % (H.FEE, H.START, 5)
        one = {"evm": False, "family": "hedera", "network": H.NET, "scheme": "exact", "asset": H.USDC, "pay_to": H.PAYEE, "amount": "1000", "resource_url": "https://a.example/x", "payer": H.PAYER, "transaction": tid, "success": True, "block_time": H.START + 3,
               "accepts": [H.accepted()]}
        self.assertEqual(seen, [one, dict(one, resource_url="https://a.example/y"), dict(one, resource_url=None, transaction=None, success=None, block_time=None, accepts=None)])


class Record(unittest.TestCase):
    def test_the_reply_of_the_facilitator(self):
        d, tid = H.built(), "%s@%d.%09d" % (H.FEE, H.START, 5)
        for k, v, want in (("transaction", tid.replace("@", "-").replace(str(H.START) + ".", str(H.START) + "-"), "verified"), ("transactionId", tid, "verified"), ("transactionId", tid.replace(".000000005", ".000000006"), "failed:settlement_names_another_transaction"),
                           ("payer", H.FEE, "verified"), ("payer", H.PAYEE, "failed:settlement_payer_mismatch"), ("payer", None, "verified"), ("amount", "1000", "verified"), ("amount", "1001", "failed:settlement_amount_mismatch"),
                           ("network", "hedera:testnet", "failed:settlement_network_not_accepted"), ("transaction", "", "failed:settlement_without_transaction"), ("success", False, "failed:settlement_not_successful"), ("success", 1, None), ("transaction", None, None),
                           ("transaction", "0x12", None), ("transaction", tid + "?scheduled", None), ("transaction", tid.replace("@", "-"), None), ("transaction", tid[:-1], None), ("payer", "x", None), ("extensions", [], None), ("errorReason", 5, None), ("more", 1, None),
                           ("transaction", "%s@%d.%09d" % (H.FEE, H.START, 6), "failed:settlement_names_another_transaction")):
            r = verdict(but(d, ("settlement", k), v))
            self.assertEqual(r["checks"].get("T1"), want, (k, v))
            self.assertEqual("C2" in r["failed"] if want else r["verdict"], (k == "transaction" and "another" in want) if want else "refused", (k, v))
        self.assertEqual(verdict(but(but(d, ("settlement", "success"), False), ("settlement", "errorReason"), "settlement_pending"))["checks"]["T1"], "not_evaluated:settlement_pending")
        only = but(but(d, ("settlement", "transactionId"), tid), ("settlement", "transaction"), None)
        self.assertEqual(verdict(only)["verdict"], "chain_verified")

    def test_what_the_network_recorded(self):
        d, at = H.built(memo="order 7"), lambda *x: ("chain_tx",) + x
        self.assertEqual(verdict(d)["verdict"], "chain_verified")
        for path, v, want in ((at("transaction_id"), "%s-%d-%09d" % (H.FEE, H.START, 6), "C1"), (at("name"), "CONTRACTCALL", "C1"), (at("scheduled"), True, "C1"), (at("nonce"), 1, "C1"), (at("memo_base64"), "", "C1"), (at("memo_base64"), base64.b64encode(b"order 8").decode(), "C1"),
                              (at("consensus_timestamp"), "%d.000000004" % H.START, "C1"), (at("consensus_timestamp"), "%d.000000000" % (H.START + 121), "C1"), (at("result"), "INSUFFICIENT_TOKEN_BALANCE", "C2 T1"),
                              (at("token_transfers", 1, "amount"), 999, "C3"), (at("token_transfers", 0, "amount"), -1001, "C3"), (at("token_transfers", 0, "account"), "0.0.8002", "C3"), (at("token_transfers", 0, "token_id"), "0.0.9", "C3"), (at("token_transfers"), [], "C3"),
                              (at("token_transfers", 1, "account"), "0.0.8", "C3")):
            self.assertEqual(" ".join(verdict(but(d, path, v))["failed"]).replace("C1 C2", "C1"), want, (path, v))
        for when in ("%d.000000005" % H.START, "%d.999999999" % (H.START + 120)):
            self.assertEqual(verdict(but(d, at("consensus_timestamp"), when))["verdict"], "chain_verified")
        for path, v in ((at("more"), 1), (at("nonce"), None), (at("nonce"), -1), (at("nonce"), True), (at("charged_tx_fee"), "7"), (at("scheduled"), 0), (at("memo_base64"), None), (at("memo_base64"), 5), (at("consensus_timestamp"), str(H.START)), (at("transfers"), {}),
                        (at("transfers", 0, "is_approval"), False), (at("transfers", 0, "account"), "x"), (at("token_transfers", 0, "amount"), "5"), (at("token_transfers", 0, "token_id"), None), (at("result"), ""), (at("staking_reward_transfers"), None)):
            self.assertEqual(verdict(but(d, path, v))["verdict"], "refused", (path, v))

    def test_a_token_that_takes_a_fee(self):
        moves = {H.USDC: [(H.PAYER, -1000), (H.PAYEE, 1000)]}
        d = H.built()
        for told, want in (([(H.PAYER, -1000), (H.PAYEE, 990), ("0.0.5", 10)], "failed:credited_amount_mismatch"), ([(H.PAYER, -1010), (H.PAYEE, 1000), ("0.0.5", 10)], "failed:the_record_moves_more_than_the_transaction"), (moves[H.USDC], "verified")):
            self.assertEqual(verdict(dict(d, chain_tx=H.record({H.USDC: told})))["checks"]["C3"], want)
        more = H.record(dict(moves, **{"0.0.9": [(H.PAYER, -1), (H.PAYEE, 1)]}))
        self.assertEqual(verdict(dict(d, chain_tx=more))["checks"]["C3"], "failed:the_record_moves_more_than_the_transaction")

    def test_hbar_beside_fees_and_rewards(self):
        """The record of a payment in HBAR holds the network's fee, and rewards of staking for the accounts it touches."""
        d = H.built(asset=H.HBAR)
        rec = d["chain_tx"]
        gift = [{"account": H.PAYEE, "amount": 77}, {"account": H.PAYER, "amount": 5}, {"account": "0.0.800", "amount": -82}]
        with_gift = dict(rec, transfers=rec["transfers"] + gift, staking_reward_transfers=gift[:2])
        for r, want in ((rec, "verified"), (with_gift, "verified"), (dict(with_gift, staking_reward_transfers=[]), "failed:credited_amount_mismatch"), (dict(with_gift, staking_reward_transfers=gift[:1]), "failed:the_record_moves_more_than_the_transaction"),
                        (dict(rec, transfers=rec["transfers"] + [{"account": H.PAYER, "amount": -1}]), "failed:the_record_moves_more_than_the_transaction")):
            self.assertEqual(verdict(dict(d, chain_tx=r))["checks"]["C3"], want)
        moves = {H.HBAR: [(H.PAYER, -1000), (H.FEE, 1000)]}             # paid to the sponsor itself, which pays the fee out of it
        s = H.built(asset=H.HBAR, moves=moves)
        s["payment_payload"]["accepted"]["payTo"] = H.FEE
        self.assertEqual(verdict(s)["verdict"], "chain_verified")

    def test_two_defects_at_once(self):
        """Every pair: each is named, neither hides the other."""
        d = H.built(memo="order 7")
        defects = {"K4": lambda x: x.update(payment_required={"x402Version": 2, "resource": {"url": "https://a.example/x"}, "accepts": [H.accepted(5)]}), "H1": lambda x: x["payer_keys"][0]["key"].update(key=Key(3).pub.hex()),
                   "H2": lambda x: x["payment_payload"]["accepted"]["extra"].update(feePayer="0.0.5"), "H3": lambda x: x["payment_payload"]["accepted"].update(amount="999"), "T1": lambda x: x["settlement"].update(payer=H.PAYEE),
                   "C1": lambda x: x["chain_tx"].update(memo_base64=""), "C2": lambda x: x["chain_tx"].update(result="FAIL"), "C3": lambda x: x["chain_tx"].update(token_transfers=[])}
        for a in defects:
            for b in defects:
                x = copy.deepcopy(d)
                defects[a](x)
                defects[b](x)
                r = verdict(x)
                self.assertLessEqual({a, b}, set(r["failed"]))
                self.assertLessEqual(set(r["failed"]), {a, b} | ({"T1"} if "C2" in (a, b) else set()) | ({"C3"} if "H3" in (a, b) else set()))
                self.assertEqual((r["verdict"], r["evidence_level"]), ("chain_failed", "none"))

    def test_a_set_and_a_policy(self):
        d = H.built()
        other = but(d, ("payment_payload", "resource"), {"url": "https://b.example/x"})
        later = H.built(start=(H.START, 6))
        self.assertEqual([apc_batch.check_set([("a", d), ("b", x)])["verdict"] for x in (d, later, other)], ["set_consistent", "set_consistent", "set_failed"])
        for asset, cap, want in ((H.USDC, "1000", "policy_met"), (H.USDC, "999", "policy_failed"), (H.HBAR, "1000", "policy_failed")):
            self.assertEqual(rep.apply_policy(rep.parse_policy({"apc_policy": 1, "networks": [H.NET], "max_amount": {asset: cap}}), d, verdict(d))["policy_verdict"], want)


class Node:
    """A mirror node of one account: its transactions, and a balance snapshot every 900 s."""
    def __init__(self, txs, first=10 ** 9, asset=H.USDC, now=2000, tokens=True, at=1, born=None):
        self.born = born             # when the account was made; None: the node does not say
        self.txs, self.first, self.asset, self.now, self.tokens, self.at, self.hide, self.page = sorted(txs), first, asset, now, tokens, at, None, 3

    def get(self, url, path):
        if path.startswith("/api/v1/accounts/%s?" % H.PAYER):
            return {"account": H.PAYER, "created_timestamp": self.born and "%d.%09d" % divmod(self.born, 10 ** 9)}
        if path.startswith("/api/v1/accounts/"):
            return {"tokens": [], "links": {"next": None}}
        q = dict(x.split("=") for x in path.split("?")[1].split("&") if not x.startswith("timestamp"))
        bounds = [x.split("=")[1] for x in path.split("&") if x.split("?")[-1].startswith("timestamp")]
        ns = lambda s: int(s.split(".")[0]) * 10 ** 9 + int((s.split(".") + ["0"])[1])
        ok = lambda t: all({"lt": t < n, "lte": t <= n, "gt": t > n, "gte": t >= n}[k] for k, n in ((b.split(":")[0], ns(b.split(":")[1])) for b in bounds))
        if "/balances" in path:
            snaps = [t for t in range(self.at, self.now * 10 ** 9, 900 * 10 ** 9) if ok(t) and t >= (self.born or 0)]
            if not snaps:
                return {"timestamp": None, "balances": []}
            n = self.first + sum(c for t, c in self.txs if t <= snaps[-1])
            at = {"timestamp": "%d.%09d" % divmod(snaps[-1], 10 ** 9)}
            if path.startswith("/api/v1/tokens/"):
                return dict(at, balances=[{"account": q["account.id"], "balance": n, "decimals": 6}]) if self.tokens else {"timestamp": None, "balances": []}
            return dict(at, balances=[{"account": q.get("account.id", "0.0.2"), "balance": n if self.asset == H.HBAR else 5, "tokens": []}])
        rows = [(t, c) for t, c in self.txs if ok(t) and t != self.hide]
        i = int(q.get("skip", 0))
        out = [{"consensus_timestamp": "%d.%09d" % divmod(t, 10 ** 9), "transaction_id": "0.0.5-%d-%09d" % divmod(t - 1, 10 ** 9), "scheduled": False, "nonce": 0, "transfers": [{"account": H.PAYER, "amount": c}] if self.asset == H.HBAR else [],
                "token_transfers": [] if self.asset == H.HBAR else [{"token_id": self.asset, "account": H.PAYER, "amount": c}, {"token_id": "0.0.9", "account": H.PAYER, "amount": 1}, {"token_id": self.asset, "account": "0.0.6", "amount": -c}]} for t, c in rows[i:i + self.page]]
        more = i + self.page < len(rows)
        return {"transactions": out, "links": {"next": path.split("&skip")[0] + "&skip=%d" % (i + self.page) if more else None}}


class Statement(unittest.TestCase):
    def ask(self, node, start=1000, end=1500):
        with mock.patch.object(stm, "get", node.get):
            return stm.hedera("https://node.example", node.asset, H.PAYER, start, end)

    def test_against_a_count_made_here(self):
        r = random.Random(3)
        for i in range(60):
            txs = {r.randrange(10 ** 9, 1999 * 10 ** 9): r.choice((-1, 1)) * r.randrange(1, 10 ** 6) for _ in range(r.randrange(12))}
            txs.update({t: 7 for t in r.sample((1000 * 10 ** 9, 1000 * 10 ** 9 - 1, 1501 * 10 ** 9, 1501 * 10 ** 9 - 1), 2)})
            node = Node(txs.items(), asset=r.choice((H.USDC, H.HBAR)))
            a, = self.ask(node)
            inside = {t: c for t, c in txs.items() if 1000 * 10 ** 9 <= t < 1501 * 10 ** 9}
            self.assertEqual((a["opening"], a["closing"]), tuple(10 ** 9 + sum(c for t, c in txs.items() if t < x * 10 ** 9) for x in (1000, 1501)))
            self.assertEqual([(m["time"], m["change"]) for m in a["movements"]], [(t // 10 ** 9, c) for t, c in sorted(inside.items())])
            for t in txs:                       # one movement kept back, wherever it is between the two snapshots
                node.hide = t
                if 900 * 10 ** 9 < t < 1801 * 10 ** 9:
                    with self.assertRaisesRegex(SystemExit, "do not give the balance"):
                        self.ask(node)
            node.hide = None

    def test_what_is_not_a_statement(self):
        node = Node([(1100 * 10 ** 9, -5)])
        with self.assertRaisesRegex(SystemExit, "no balance"):
            self.ask(node, end=1900)                    # after the last snapshot
        with self.assertRaisesRegex(SystemExit, "no balance"):
            self.ask(node, start=0)
        with self.assertRaisesRegex(SystemExit, "no balance"):
            self.ask(Node([], at=600 * 10 ** 9 + 5, now=2000))      # the last snapshot falls inside the last second of TO
        edge = Node([(1000 * 10 ** 9, -5)], at=100 * 10 ** 9)       # a snapshot and a movement at the first instant of FROM
        self.assertEqual([(m["time"], m["change"]) for m in self.ask(edge)[0]["movements"]], [(1000, -5)])
        empty = Node([], first=0, tokens=False)          # the account does not hold the token
        self.assertEqual(self.ask(empty), [{"address": H.PAYER, "opening": 0, "closing": 0, "movements": []}])
        whole = empty.get
        full, had = [{"token_id": "0.0.%d" % i} for i in range(1, 51)], lambda t, token=H.USDC: [{"token_id": token, "created_timestamp": t, "balance": 0}]
        # a list cut at 50, which a stranger can fill (SPEC 32.65 (c)): the account's relation with the token decides; then a list that has the token
        for others, relation, why in ((full, [], None), (full[:49], had("900.000000000"), "no balance"), (full, had("1950.000000001"), None), (full, had("900.000000000"), "no balance"), (full, had("1000.000000000"), "no balance"), (full, had("1800.000000001"), "no balance"),
                                      (full, had("1950.000000001", "0.0.7"), "no balance"), ([{"token_id": H.USDC}], [], "no balance"), (full + [{"token_id": H.USDC}], [], "no balance"), ([{"token_id": "0.0.1"}], [], None)):
            def listed(url, path):
                if path.startswith("/api/v1/accounts/"):
                    self.assertEqual(path, "/api/v1/accounts/%s/tokens?token.id=%s" % (H.PAYER, H.USDC))
                    return {"tokens": relation, "links": {"next": None}}
                d = whole(url, path)
                for b in d.get("balances", []):
                    b["tokens"] = others
                return d
            empty.get = listed
            if why is None:
                self.assertEqual(self.ask(empty)[0]["movements"], [])
            else:
                with self.assertRaisesRegex(SystemExit, why):
                    self.ask(empty)
        real = node.get

        def odd(edit):
            def get(url, path):
                d = real(url, path)
                edit(d, path)
                return d
            node.get = get
            with self.assertRaises(SystemExit) as e:
                self.ask(node)
            return str(e.exception)
        self.assertIn("another account", odd(lambda d, p: "balances" in d and d["balances"][0].update(account="0.0.1")))
        self.assertIn("not in order", odd(lambda d, p: "transactions" in d and d["transactions"].extend(d["transactions"])))
        self.assertIn("into the account and out of it", odd(lambda d, p: "transactions" in d and d["transactions"][0]["token_transfers"].append({"token_id": H.USDC, "account": H.PAYER, "amount": 5})))

    def test_an_account_made_after_the_last_snapshot(self):
        """SPEC 32.71: an account made for one agent is younger than every snapshot before FROM; up to the trial of 2027-01-01 it had no statement."""
        s = 10 ** 9
        for born, opening in ((950 * s, 30), (1000 * s, 0), (1200 * s, 0)):                 # before FROM, at FROM, after it; the coins come as it is made
            for asset in (H.HBAR, H.USDC):
                node = Node([(born, 30), (1300 * s, -5), (1600 * s, 9)], first=0, asset=asset, born=born)
                a, = self.ask(node)
                self.assertEqual((a["opening"], a["closing"], sum(m["change"] for m in a["movements"])), (opening, 25, 25 - opening), (born, asset))
                for hide in (born, 1300 * s, 1600 * s):
                    node.hide = hide
                    with self.assertRaisesRegex(SystemExit, "do not give the balance"):
                        self.ask(node)
        with self.assertRaisesRegex(SystemExit, "do not give the balance"):                 # an old account whose snapshots the node no longer has: it held 7
            self.ask(Node([(1300 * s, -5)], first=7, asset=H.HBAR, born=950 * s))
        with self.assertRaisesRegex(SystemExit, "no balance"):                              # made after the last snapshot there is
            self.ask(Node([], asset=H.HBAR, born=1990 * s))
        node = Node([(950 * s, 30)], first=0, asset=H.HBAR, born=950 * s)
        real = node.get
        node.get = lambda url, path: dict(real(url, path), account="0.0.1")
        with self.assertRaisesRegex(SystemExit, "another account"):
            self.ask(node)

    def test_the_command(self):
        import contextlib
        import io
        import apc_spend
        node, out = Node([(1100 * 10 ** 9 + 3, -5), (1700 * 10 ** 9, 9)], now=1000000), io.StringIO()
        for argv, end in ((["1000", "1500"], 1500), (["1000"], 998999)):
            out = io.StringIO()
            with mock.patch.object(stm, "get", node.get), mock.patch.object(stm.time, "time", lambda: 10 ** 6), contextlib.redirect_stdout(out):
                self.assertEqual(stm.main(["x", "https://node.example", "n", H.NET, H.USDC, H.PAYER] + argv), 0)
            d = json.loads(out.getvalue())
            self.assertEqual(d["to_time"], end)
            self.assertEqual(apc_spend.read_statement(d)["0.0.5@1100.000000002"], (1100, -5))

    def test_the_names_of_a_transaction(self):
        for more, want in (({}, "0.0.5@7.000000001"), ({"scheduled": True}, "0.0.5@7.000000001?scheduled"), ({"nonce": 2}, "0.0.5@7.000000001/2"), ({"scheduled": True, "nonce": 2}, "0.0.5@7.000000001?scheduled/2")):
            self.assertEqual(stm.hedera_id(dict({"transaction_id": "0.0.5-7-000000001", "scheduled": False, "nonce": 0}, **more)), want)

    def test_the_record_of_a_mirror_node(self):
        rec = H.record({H.USDC: [(H.PAYER, -1000), (H.PAYEE, 1000)]})
        full = dict(rec, memo_base64=None, node="0.0.3", transfers=[dict(x, is_approval=False) for x in rec["transfers"]], token_transfers=[dict(x, is_approval=False) for x in rec["token_transfers"]], max_fee="1")
        self.assertEqual(fetch_hedera.chain_tx(full), rec)


class OnTheNetwork(unittest.TestCase):
    def test_the_attempts_of_2027_01_01(self):
        """SPEC 32.71: a payment is verified when, and only when, the facilitator settled it and the ledger has it."""
        with open(os.path.join(HERE, "fixtures_hedera", "testnet_20270101.json"), encoding="utf-8") as f:
            d = json.load(f)
        paid = 0
        for x in d["attempts"]:
            b = dict(x["bundle"], payer_keys=d["payer_keys"])
            v = verdict(b)
            self.assertEqual(v["verdict"] == "chain_verified", x["answer"] == "settled" and x["in_the_ledger"], x["attempt"])
            if x["answer"] == "settled":
                paid += 1
                for edit in (lambda c: c["payment_payload"]["accepted"].update(amount="5"), lambda c: c["payment_payload"]["accepted"].update(payTo="0.0.5"), lambda c: c["chain_tx"].update(result="INVALID_SIGNATURE"),
                             lambda c: c["chain_tx"].update(memo_base64=base64.b64encode(b"another").decode())):
                    c = copy.deepcopy(b)
                    edit(c)
                    self.assertEqual(verdict(c)["verdict"], "chain_failed", x["attempt"])
        self.assertEqual((len(d["attempts"]), paid), (43, 8))


if __name__ == "__main__":
    unittest.main()
