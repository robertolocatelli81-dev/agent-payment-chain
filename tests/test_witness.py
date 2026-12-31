"""SPEC 32.56: the payments of a mandate that names its purchases (WITNESS, `rwe-1`), found by their numbers in the blocks. The first test reads the public example of
0xelligator/witness; every other mandate, key and block here is invented for the test."""
import base64
import contextlib
import copy
import gzip
import hashlib
import io
import itertools
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import apc_siglib  # noqa: E402,F401
import apc_block as ab  # noqa: E402
import apc_solana  # noqa: E402
import apc_witness as w  # noqa: E402

FIX = os.path.join(HERE, "fixtures_witness")
SEED = hashlib.sha256(b"an invented user").digest()
PAYER, TOKEN, SHOP, OTHER = ("0x" + c * 40 for c in "1234")
FROM = 1798000000       # 2026-12-23T04:26:40Z


def read(name):
    with open(os.path.join(FIX, name), "rb") as fh:
        return fh.read()


def signed(budget=None, key=SEED, **rules):
    core = {"version": "rwe-1", "agent_id": "a", "created_by": "u", "purpose": "invented \u00e9", "parent_authority_ref": None, "delegation_depth": 0, "valid_from": "2026-12-23T04:26:40+00:00",
            "valid_until": "2026-12-24T04:26:40.000001+00:00", "revocation_endpoint": None, "budget": dict({"currency": "USDC", "max_per_action": 0.05, "max_total": 0.1}, **(budget or {})),
            "scopes": [{"tool": "x402:pay", "constraints": {k: v for k, v in dict({"networks": ["eip155:8453"], "assets": [TOKEN], "payer": PAYER, "purchases": {"map tile": 2, "report": 1}}, **rules).items() if v is not None}}]}
    return resign(core, key)


def resign(doc, key=SEED):
    core = {k: v for k, v in doc.items() if k not in ("authority_ref", "signature")}
    # a second writer of the canonical form: json.dumps writes these values as RFC 8785 does, but for the one below 0.0001
    jcs = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).replace("1e-06", "0.000001").encode()
    core["authority_ref"] = "sha256:" + hashlib.sha256(jcs(core)).hexdigest()
    return dict(core, signature="ed25519:" + base64.b64encode(apc_solana.ed25519_sign(key, jcs(core))).decode())


def number(doc, purchase, copy=1):
    s = '{"asset":"%s","copy":%d,"mandate":"%s","network":"eip155:8453","payer":"%s","purchase":"%s","schema":"runtime-witness.order.v1"}' % (TOKEN, copy, doc["authority_ref"], PAYER, purchase)
    return hashlib.sha256(s.encode()).digest()


def word(a):
    return bytes(12) + bytes.fromhex(a[2:])


def pay(n, units, to=SHOP):
    t = bytes.fromhex(TOKEN[2:])
    return [[t, [w.USED, word(PAYER), n], b""]] * (n is not None) + [[t, [w.TRANSFER, word(PAYER), word(to)], units.to_bytes(32, "big")]]


def chain(blocks, start=FROM - 10, step=20, first=5):
    """An invented chain: one list of logs for each block, one receipt that holds them. Its file and the hash of its last block."""
    parent, headers, receipts = bytes(32), [], {}
    for i, logs in enumerate(blocks):
        bloom = 0
        for x in (y for a, topics, _ in logs for y in (a, *topics)):
            h = ab.keccak256(x)
            for k in (0, 2, 4):
                bloom |= 1 << (int.from_bytes(h[k:k + 2], "big") & 2047)
        bloom = bloom.to_bytes(256, "big")
        r = b"\x02" + ab.rlp([b"\x01", b"\x01", bloom, logs])
        h = ab.rlp([parent, bytes(32), bytes(20), bytes(32), bytes(32), ab.trie_root([(ab.rlp(b""), r)]), bloom, b"", ab._int_bytes(first + i), b"\x01", b"\x01", ab._int_bytes(start + step * i), b"", bytes(32), bytes(8)])
        parent = ab.keccak256(h)
        headers.insert(0, "0x" + h.hex())
        if logs:
            receipts[str(first + i)] = ["0x" + r.hex()]
    return {"format": w.FORMAT, "headers": headers, "receipts": receipts, "agent_receipts": []}, parent


class Witness(unittest.TestCase):
    def ask(self, doc, blocks, **kw):
        f, last = chain(blocks, **kw)
        return w.answer(w.read_mandate(doc, apc_solana.ed25519_public(SEED)), f, 5, 4 + len(blocks), last)

    def test_the_public_example(self):
        trust = json.loads(read("trust.json"))
        args = ["--user-key", trust["user_key"], "--first-block", "11", "--last-block", "17", "--last-hash", trust["last_hash"], os.path.join(FIX, "mandate.json")]

        def run(blocks):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = w.main(["apc_witness.py", *args, blocks])
            return rc, json.loads(out.getvalue() or "null"), err.getvalue()
        rc, r, _ = run(os.path.join(FIX, "payments.witness"))
        self.assertEqual([(x["block"], x["purchase"], x["copy"], x["units"]) for x in r["mandate"]["payments"]], [(11, "map tile", 1, 30000), (13, "map tile", 2, 30000), (16, "weekly report", 1, 30000)])
        self.assertEqual(([(x["block"], x["units"]) for x in r["others"]["payments"]], r["mandate"]["units"], r["others"]["units"]), ([(12, 50000), (15, 20000)], 90000, 70000))
        self.assertEqual((rc, r["verdict"], r["also"], "reason" in r), (0, "payments_within_the_mandate", [], False))       # its mandate starts a minute before the first block, and its three copies are paid (SPEC 32.66 (a))
        with tempfile.TemporaryDirectory() as t:
            f = w.read_blocks(read("payments.witness"))
            path = os.path.join(t, "b")
            for n, want in (("12", (2, "a_block_is_missing:12")), ("14", (0, None))):     # block 14 holds a refused payment: its bloom says so
                g = copy.deepcopy(f)
                g["receipts"].pop(n)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(g, fh)
                rc, r, _ = run(path)
                self.assertEqual((rc, r.get("reason")), want)
            g = copy.deepcopy(f)
            g["receipts"]["12"] = g["receipts"]["13"]
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(g, fh)
            self.assertEqual(run(path), (64, None, "apc_witness: nothing decided: blocks: the receipts of block 12 are not those of its header\n"))
            raw = read("payments.witness")
            for bad in (raw[:-9], raw + b"x", b"\x1f\x8b", gzip.compress(b"[]"), b"null", b"[]", b'""', b"0", b""):
                with open(path, "wb") as fh:
                    fh.write(bad)
                self.assertEqual(run(path)[0], 64, bad[:8])
        args[1] = apc_solana.ed25519_public(SEED).hex()
        self.assertEqual(run(os.path.join(FIX, "payments.witness"))[::2], (64, "apc_witness: nothing decided: mandate: not signed by the user's key\n"))

    def test_inside_and_outside(self):
        d = signed()
        a, b, c = number(d, "map tile"), number(d, "map tile", 2), number(d, "report")
        r = self.ask(d, [[], pay(a, 50000) + pay(b, 20000), pay(c, 30000)])
        self.assertEqual((r["verdict"], "reason" in r, r["mandate"]["units"], [x["index"] for x in r["mandate"]["payments"]]), ("payments_within_the_mandate", False, 100000, [1, 3, 1]))
        self.assertEqual(r["mandate"]["payments"][0]["against_the_mandate"], {"purchase": "matches", "payee": "not_stated", "amount": "within"})
        far = 24 * 3600 + 100
        for doc, blocks, kw, want in (
                (d, [[], pay(a, 50001)], {}, ["amount_over_the_mandate"]), (d, [[], pay(a, 40000), pay(b, 40000), pay(c, 20001)], {}, ["budget"]),
                (d, [[], pay(a, 1)], {"step": far}, ["paid_after_the_mandate"]), (d, [[], pay(a, 1), []], {"start": FROM - 100, "step": 30}, ["paid_before_the_mandate"]),
                (d, [[], pay(a, 1)], {"start": FROM - 75, "step": 30}, None),                                            # inside the 60 seconds of tolerance
                (signed(allowed_destinations=[SHOP.upper().replace("X", "x")]), None, {}, None), (signed(allowed_destinations=[OTHER]), None, {}, ["another_payee"]),
                (signed(max_amount=0.000001), None, {}, ["amount_over_the_mandate"]), (signed(allowed_destinations=[OTHER], max_amount=0.000001), None, {}, ["another_payee", "amount_over_the_mandate"]),
                (d, [[], pay(a, 100001)], {"step": far}, ["paid_after_the_mandate", "amount_over_the_mandate", "budget"]),
                (d, [pay(a, 100001)], {"start": FROM + 1}, ["amount_over_the_mandate", "budget", "the_blocks_start_after_the_mandate"]),        # a breach first, then what is missing
                (d, [pay(a, 1)], {"start": FROM + 1}, ["the_blocks_start_after_the_mandate"])):
            r = self.ask(doc, blocks or [[], pay(number(doc, "map tile"), 2)], **kw)
            want = want or []
            self.assertEqual(([r["reason"]] + r["also"] if "reason" in r else [], r["verdict"]),
                             (want, "payments_within_the_mandate" if not want else "not_established" if want[0].startswith("the_") else "mandate_exceeded"))

    def test_blocks_that_start_late(self):
        """SPEC 32.66 (a): every set of copies paid, in blocks that start after the mandate: only all of them close what was before; and never beside a hole or a term not read"""
        d = signed()
        every = [number(d, "map tile"), number(d, "map tile", 2), number(d, "report")]
        for n in range(4):
            for some in itertools.combinations(every, n):
                r = self.ask(d, [pay(x, 5) for x in some] + [pay(None, 9)], start=FROM + 1)
                self.assertEqual((r["verdict"], r.get("reason"), r["mandate"]["copies_paid"], r["others"]["units"]), ("payments_within_the_mandate", None, 3, 9) if n == 3 else ("not_established", "the_blocks_start_after_the_mandate", n, 9))
                self.assertEqual(w.LATE_START in r["does_not_show"], True)
        self.assertNotIn(w.LATE_START, self.ask(d, [pay(x, 5) for x in every], start=FROM)["does_not_show"])        # the first block is of the second the mandate starts: nothing is left before
        self.assertEqual(self.ask(d, [pay(every[0], 5)], start=FROM)["verdict"], "payments_within_the_mandate")
        twice = self.ask(d, [pay(x, 5) for x in [*every, every[0]]], start=FROM + 1)
        self.assertEqual((twice["verdict"], twice["reason"]), ("not_established", "a_payment_number_is_used_twice"))
        over = self.ask(d, [pay(x, 50000) for x in every], start=FROM + 1)
        self.assertEqual((over["verdict"], over["reason"], over["also"]), ("mandate_exceeded", "budget", []))
        hosts = signed(allowed_hosts=["a.example"])
        r = self.ask(hosts, [pay(number(hosts, *x), 5) for x in (("map tile",), ("map tile", 2), ("report",))], start=FROM + 1)
        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("not_established", "a_term_of_the_mandate_is_not_read:allowed_hosts", []))

    def test_others_are_left_open(self):
        """A payment with no number, or the number of another mandate, of a third copy, of another purchase, is never the mandate's; and it changes no limit of it."""
        d, e = signed(), signed(purchases={"map tile": 3})
        blocks = [[], pay(None, 90000)] + [pay(n, 90000) for n in (number(e, "map tile"), number(d, "map tile", 3), number(d, "Report"), bytes(32))] + [pay(number(d, "report"), 5)]
        r = self.ask(d, blocks)
        self.assertEqual((r["verdict"], r["mandate"]["units"], len(r["others"]["payments"]), r["others"]["units"], r["others"]["payments"][0]["number"]), ("payments_within_the_mandate", 5, 5, 450000, None))
        t = bytes.fromhex(TOKEN[2:])
        back = [[t, [w.TRANSFER, word(OTHER), word(PAYER)], (7).to_bytes(32, "big")], [t, [w.TRANSFER, word(PAYER), word(PAYER)], (7).to_bytes(32, "big")], [bytes(20), [w.TRANSFER, word(PAYER), word(OTHER)], (7).to_bytes(32, "big")]]
        r = self.ask(d, [[], back])                         # in, to itself, in another token: nothing left
        self.assertEqual((r["verdict"], r["mandate"]["units"], r["others"]["units"]), ("payments_within_the_mandate", 0, 0))
        for logs in (pay(number(d, "report"), 5)[:1], pay(number(d, "report"), 0), pay(number(d, "report"), 5)[:1] + pay(None, 5, PAYER)):
            r = self.ask(d, [[], logs])
            self.assertEqual((r["verdict"], r["reason"], "mandate" in r), ("not_established", "a_payment_number_is_used_and_no_payment_follows:6", False))

    def test_a_block_that_is_left_out(self):
        d = signed()
        f, last = chain([[], pay(number(d, "report"), 5), pay(None, 9)])
        m = w.read_mandate(d, apc_solana.ed25519_public(SEED))
        for n in ("6", "7"):
            g = copy.deepcopy(f)
            del g["receipts"][n]
            r = w.answer(m, g, 5, 7, last)
            self.assertEqual((r["verdict"], r["reason"], "others" in r), ("not_established", "a_block_is_missing:" + n, False))
        for change in (lambda g: g["headers"].pop(), lambda g: g["headers"].reverse(), lambda g: g["headers"].insert(0, g["headers"][0]), lambda g: g["receipts"].update({"8": []}), lambda g: g["receipts"].update({"06": g["receipts"].pop("6")}),
                       lambda g: g["receipts"].update({"6": g["receipts"]["7"]}), lambda g: g["receipts"].update({"6": []}), lambda g: g["receipts"]["6"].append("0x00"),
                       lambda g: g["headers"].__setitem__(1, 5), lambda g: g["headers"].__setitem__(1, g["headers"][1].upper())):
            g = copy.deepcopy(f)
            change(g)
            with self.assertRaises((ValueError, ab.BlockRefusal)) as c:
                w.payments(g, m, 5, 7, last)
            self.assertNotIsInstance(c.exception, (KeyError, UnicodeError))
        with self.assertRaisesRegex(ValueError, "do not lead from the hash given to block 7"):
            w.payments(f, m, 5, 7, bytes(32))
        with self.assertRaisesRegex(ValueError, "do not lead from the hash given to block 8"):
            w.payments(f, m, 6, 8, last)

    def test_a_breach_beside_a_hole(self):
        """SPEC 32.64 (e): what a block shows is a breach also when another one is missing, or holds a number used in a way that no payment explains; a hole makes no breach."""
        d = signed(allowed_destinations=[SHOP])
        a, b, c = number(d, "map tile"), number(d, "map tile", 2), number(d, "report")
        m = w.read_mandate(d, apc_solana.ed25519_public(SEED))
        shown = {None: pay(c, 5), "another_payee": pay(c, 5, OTHER), "amount_over_the_mandate": pay(c, 50001), "budget": pay(c, 50000) + pay(b, 50001 - 1) + pay(None, 7)}
        hole = {"a_block_is_missing:7": pay(a, 90000, OTHER), "a_payment_number_is_used_and_no_payment_follows:7": pay(a, 90000)[:1], "a_payment_number_is_used_twice": pay(a, 90000, OTHER) * 2}
        for why, logs in shown.items():
            for k in range(1, len(hole) + 1):
                for names in itertools.combinations(hole, k):
                    f, last = chain([[], logs, *[hole[n] for n in names]])
                    tight = dict(m, total=99999) if why == "budget" else m
                    if names[0].startswith("a_block"):
                        del f["receipts"]["7"]
                    want = [n.replace(":7", ":%d" % (7 + i)) if "follows" in n else n for i, n in enumerate(names)]
                    r = w.answer(tight, f, 5, 6 + len(names), last)
                    said = [r["reason"], *r["also"]]
                    if why is None:
                        self.assertEqual((r["verdict"], sorted(said), "mandate" in r, "others" in r), ("not_established", sorted(want), False, False))
                        continue
                    self.assertEqual((r["verdict"], said[0], sorted(said[1:])), ("mandate_exceeded", why, sorted(want)))
                    self.assertEqual({x["block"] for x in r["mandate"]["payments"]}, {6})
                    self.assertEqual([x["number"] for x in r["others"]["payments"]], [None] * (why == "budget"))

    def test_a_mandate_outside_its_form(self):
        pub, d = apc_solana.ed25519_public(SEED), signed()
        w.read_mandate([d], pub)
        self.assertEqual(w.read_mandate(signed(allowed_hosts=["shop.example"]), pub)["gaps"], ["a_term_of_the_mandate_is_not_read:allowed_hosts"])
        self.assertEqual(w.read_mandate(resign(dict(d, revocation_endpoint="https://u.example")), pub)["gaps"], ["a_revocation_is_not_read"])
        for bad in (None, [], {}, 0, "", [d, d], dict(d, x=1), {k: v for k, v in d.items() if k != "purpose"}, dict(d, purpose="another"), dict(d, signature=signed(purchases={"x": 1})["signature"]), dict(d, signature="ed25519:!"), dict(d, signature=d["signature"][:-3] + chr(ord(d["signature"][-3]) + 1) + "=="),
                    dict(d, signature=d["signature"][8:]), dict(d, signature=None), signed(key=bytes(32)), dict(d, authority_ref=d["authority_ref"].upper()), resign(dict(d, version="rwe-2")), resign(dict(d, delegation_depth=1)),
                    resign(dict(d, delegation_depth=False)), resign(dict(d, parent_authority_ref="sha256:0")), resign(dict(d, valid_from="2026-12-23T04:26:40Z")), resign(dict(d, valid_from="2026-13-23T04:26:40+00:00")), resign(dict(d, valid_until=None)),
                    resign(dict(d, scopes=[])), resign(dict(d, scopes=d["scopes"] * 2)), resign(dict(d, scopes=[dict(d["scopes"][0], x=1)])), resign(dict(d, budget={})), resign(dict(d, created_by=1)),
                    signed({"currency": "EUR"}), signed({"currency": ["USDC"]}), signed({"max_total": 0.0000001}), signed({"max_total": -1}), signed({"max_total": True}), signed({"max_total": "1"}), signed({"x": 1}), signed({"max_total": 1e300}),
                    signed(x=1), signed(purchases=None), signed(purchases={}), signed(purchases=["a"]), signed(purchases={"a": 0}), signed(purchases={"a": True}), signed(purchases={"a": 10001}), signed(purchases={" a": 1}), signed(purchases={"": 1}),
                    signed(purchases={"a" * 201: 1}), signed(purchases={str(i): 10000 for i in range(11)}), signed(networks=["eip155:1", "eip155:2"]), signed(networks=[]), signed(networks=["solana:x"]), signed(networks="eip155:1"),
                    signed(assets=[TOKEN, OTHER]), signed(assets=["0x1"]), signed(payer=None), signed(payer=1), signed(allowed_destinations=[]), signed(allowed_destinations=["shop"]), signed(allowed_destinations=[1]), signed(allowed_hosts=[1]), signed(max_amount="1")):
            with self.assertRaises(ValueError, msg=str(bad)[:300]) as c:
                w.read_mandate(bad, pub)
            self.assertRegex(str(c.exception), "^(mandate: |a number that|month must be)")

    def test_the_numbers_of_the_canonical_form(self):
        """RFC 8785, 3.2.2.3 and appendix B: the digits of ECMAScript."""
        for v, s in ((0.05, "0.05"), (0.1, "0.1"), (1.0, "1"), (-0.0, "0"), (0.000001, "0.000001"), (0.00001234, "0.00001234"), (333333333.3333333, "333333333.3333333"), (9007199254740991, "9007199254740991")):
            self.assertEqual(w._canon(v), s)
        for v in (1e-7, 1e21, 2 ** 53, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                w._canon(v)
        self.assertEqual(w._canon({"\ue000": 1, "\U0001f600": True, "a": None}), '{"a":null,"\U0001f600":true,"\ue000":1}')


if __name__ == "__main__":
    unittest.main()
