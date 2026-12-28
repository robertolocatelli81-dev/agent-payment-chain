"""SPEC 32.32: a signed payment never paid (apc_unpaid.py) and its proof (apc_nonce_proof.py). Two authorizations are real, on Base
Sepolia: one signed on 2026-12-28 and never sent, one paid. The other states are tries built here."""
import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import apc_block as ab
import apc_l1proof as lp
import apc_nonce_proof as np
import apc_nonce_slots as ns
import apc_unpaid as u

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = os.path.join(ROOT, "tests", "fixtures_unpaid")


def load(name):
    with open(os.path.join(D, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


NEVER, NEVER_PROOF, PAID, PAID_PROOF = (load(n) for n in ("never_paid", "never_paid_proof", "paid", "paid_proof"))
KEY = (NEVER["accepted"]["network"], NEVER["accepted"]["asset"].lower())
AU = NEVER["payload"]["authorization"]
UNTIL = int(AU["validBefore"])


def final(p):
    return ab.header_hash(p["block_header"])


def path(pairs, key):
    """The nodes from the root towards `key`; for an absent one, those of its nearest neighbour as far as they are needed."""
    common = lambda k: len(os.path.commonprefix([k.hex(), key.hex()]))  # noqa: E731
    nodes = ab.trie_proof(pairs, max((k for k, _ in pairs), key=common))
    for n in range(1, len(nodes) + 1):
        with contextlib.suppress(ab.BlockRefusal):
            lp.proof_get(ab.trie_root(pairs), key, nodes[:n])
            return ["0x" + x.hex() for x in nodes[:n]]
    raise AssertionError("no path")


def built(word=0, time=UNTIL, implementation=None, at=None, account=True):
    """A proof under a state made here: the token's account, its implementation pointer, `word` at the nonce's slot (or at `at`)."""
    nonce, pointer, measured = u.slots(*KEY, AU["from"].lower(), AU["nonce"].lower())
    k = lambda n: ab.keccak256(n.to_bytes(32, "big"))  # noqa: E731
    val = lambda n: ab.rlp(n.to_bytes((n.bit_length() + 7) // 8, "big"))  # noqa: E731
    st = {k(pointer): val(measured if implementation is None else implementation), k(7): val(1), k(8): val(2)}
    if word:
        st[k(nonce if at is None else at)] = val(word)
    st = sorted(st.items())
    acc = ab.rlp([b"\x01", b"", ab.trie_root(st), b"\x22" * 32])
    who = ab.keccak256(bytes.fromhex(KEY[1][2:]))
    world = sorted({who if account else b"\x01" * 32: acc, b"\x33" * 32: acc}.items())
    h = dict(NEVER_PROOF["block_header"], stateRoot="0x" + ab.trie_root(world).hex(), timestamp=hex(time))
    return {"format": u.FORMAT, "block_header": h, "account": path(world, who), "nonce": path(st, k(nonce)), "implementation": path(st, k(pointer))}


def outcome(pay, proof, block=None):
    r = u.unpaid(pay, proof, block or final(proof))
    return r.get("reason") or r["outcome"]


class Real(unittest.TestCase):
    def test_never_paid_and_paid(self):
        r = u.unpaid(NEVER, NEVER_PROOF, final(NEVER_PROOF))
        self.assertEqual((r["outcome"], r["valid_before"], r["block"]["hash"]), ("expired_unsettled", UNTIL, final(NEVER_PROOF)))
        self.assertGreaterEqual(r["block"]["timestamp"], UNTIL)
        self.assertEqual(outcome(PAID, PAID_PROOF), "used_or_cancelled")

    def test_the_proof_of_another_payment(self):
        """The absence of one nonce says nothing of another: the paid one is not `expired_unsettled` with it."""
        mixed = dict(PAID_PROOF, nonce=NEVER_PROOF["nonce"])
        self.assertNotEqual(outcome(PAID, mixed), "expired_unsettled")
        self.assertNotEqual(outcome(PAID, NEVER_PROOF), "expired_unsettled")

    def test_every_node_and_every_header_field(self):
        for part in ("account", "nonce", "implementation"):
            for i, n in enumerate(NEVER_PROOF[part]):
                p = copy.deepcopy(NEVER_PROOF)
                p[part][i] = n[:-1] + ("0" if n[-1] != "0" else "1")
                self.assertEqual(outcome(NEVER, p, final(NEVER_PROOF)), "proof_node_hash_mismatch", (part, i))
                p[part].pop(i)
                self.assertIn(outcome(NEVER, p, final(NEVER_PROOF)) if p[part] else "", ("", "proof_node_hash_mismatch", "proof_too_short"), (part, i))
            p = copy.deepcopy(NEVER_PROOF)
            p[part].append(p[part][-1])
            self.assertEqual(outcome(NEVER, p), "proof_extra_nodes")
        for k, v in NEVER_PROOF["block_header"].items():
            p = copy.deepcopy(NEVER_PROOF)
            p["block_header"][k] = v[:-1] + ("0" if v[-1] != "0" else "1")
            self.assertEqual(outcome(NEVER, p, final(NEVER_PROOF)), "the_header_is_not_the_final_block", k)


class Built(unittest.TestCase):
    def test_the_boundary(self):
        """FiatTokenV2: `block.timestamp < validBefore` executes; from validBefore on it cannot."""
        self.assertEqual([outcome(NEVER, built(time=UNTIL + d)) for d in (-1, 0, 1)], ["open", "expired_unsettled", "expired_unsettled"])

    def test_a_word_that_is_set_wins_at_any_time(self):
        for w in (1, 2, 1 << 255):
            self.assertEqual([outcome(NEVER, built(word=w, time=UNTIL + d)) for d in (-9, 0)], ["used_or_cancelled"] * 2)

    def test_a_word_at_another_slot_is_not_this_nonce(self):
        self.assertEqual(outcome(NEVER, built(word=1, at=99)), "expired_unsettled")

    def test_token_replaced_or_absent(self):
        self.assertEqual(outcome(NEVER, built(implementation=5)), "token_implementation_not_the_measured_one")
        self.assertNotEqual(outcome(NEVER, built(account=False)), "expired_unsettled")

    def test_token_not_measured(self):
        with mock.patch.object(ns, "SLOTS", {}):
            self.assertEqual(outcome(NEVER, NEVER_PROOF), "token_storage_not_measured")

    def test_signature(self):
        p = copy.deepcopy(NEVER)
        p["payload"]["authorization"]["value"] = "1"
        self.assertTrue(outcome(p, NEVER_PROOF).startswith("signature_failed:"))
        p = copy.deepcopy(NEVER)
        p["payload"]["signature"] += "00"
        self.assertTrue(outcome(p, NEVER_PROOF).startswith("signature_not_evaluated:"))

    def test_domain_of_the_token(self):
        with mock.patch.object(u.apc_verify, "check_signature", return_value=("verified", [])):
            p = copy.deepcopy(NEVER)
            p["accepted"]["extra"]["name"] = "Euro"
            self.assertEqual(outcome(p, NEVER_PROOF), "signed_under_a_domain_that_is_not_the_token_s")
            p = copy.deepcopy(NEVER)
            p["accepted"]["extra"]["version"] = "1"
            self.assertEqual(outcome(p, NEVER_PROOF), "signed_under_a_domain_that_is_not_the_token_s")

    def test_closed(self):
        bad = [None, [], 1, dict(NEVER_PROOF, x=1), dict(NEVER_PROOF, format="apc-nonce-proof/2")]
        bad += [{k: v for k, v in NEVER_PROOF.items() if k != m} for m in NEVER_PROOF]
        bad += [dict(NEVER_PROOF, **{k: v}) for k in ("account", "nonce", "implementation") for v in (None, {}, "0x", [], ["0x0"], [1], [None], ["0x"] * 65)]
        bad += [dict(NEVER_PROOF, block_header=h) for h in (None, [], dict(NEVER_PROOF["block_header"], timestampMs="0x1"), dict(NEVER_PROOF["block_header"], hash="0x1"))]
        for b in bad:
            with self.assertRaises((ValueError, ab.BlockRefusal), msg=repr(b)[:80]):
                u.unpaid(NEVER, b, final(NEVER_PROOF))
        for h in ({}, dict(NEVER_PROOF["block_header"], timestamp=1), dict(NEVER_PROOF["block_header"], timestamp="0x01")):
            self.assertEqual(u.unpaid(NEVER, dict(NEVER_PROOF, block_header=h), final(NEVER_PROOF))["outcome"], "could_not_be_checked")


class Table(unittest.TestCase):
    def test_rows(self):
        import apc_assets
        self.assertLessEqual(set(ns.SLOTS), set(apc_assets.ASSETS))
        for k, (base, pointer, implementation) in ns.SLOTS.items():
            self.assertTrue(0 <= base < 400 and pointer >> 128 and 0 < implementation < 1 << 160, k)

    def test_the_table_is_the_measure(self):
        """Every row is the row measured (tests/fixtures_unpaid/nonce_slots_measured.json), and the counts of the docstring are counted:
        a base one off reads zero, which is what an unpaid authorization reads."""
        rows = load("nonce_slots_measured")
        got = [r for r in rows if r["outcome"] == "measured"]
        self.assertEqual([len(r["implementation"]) for r in got], [1] * len(got))       # one pointer set, never two
        self.assertEqual(ns.SLOTS, {(r["network"], r["asset"]): (r["base"], int(r["implementation"][0][0], 16), int(r["implementation"][0][1], 16)) for r in got})
        both, logged, asked = (sum(bool(r["nonces"]) == a and r["asked"] == b for r in got) for a, b in ((True, True), (True, False), (False, True)))
        self.assertEqual((len(got), len(rows), both, logged, asked), (81, 85, 36, 4, 41))
        self.assertIn("%d\nof the %d tokens of apc_assets.py, %d by used nonces and by asking the token, %d by used nonces only, %d by asking only" % (len(got), len(rows), both, logged, asked), ns.__doc__)
        self.assertEqual((ns.ZOS, ns.EIP1967), (int.from_bytes(ab.keccak256(b"org.zeppelinos.proxy.implementation"), "big"), int.from_bytes(ab.keccak256(b"eip1967.proxy.implementation"), "big") - 1))


class Cli(unittest.TestCase):
    def run_it(self, *a):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = u.main(["apc_unpaid.py"] + list(a))
        return rc, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        f = lambda n: os.path.join(D, n + ".json")  # noqa: E731
        ok = [f("never_paid"), "--proof", f("never_paid_proof"), "--final-block", final(NEVER_PROOF)]
        self.assertEqual(self.run_it(*ok)[0], 0)
        self.assertEqual(self.run_it(*ok[:-1], final(NEVER_PROOF).upper().replace("0X", "0x"))[0], 0)
        self.assertEqual(self.run_it(f("paid"), "--proof", f("paid_proof"), "--final-block", final(PAID_PROOF))[0], 1)
        self.assertEqual(self.run_it(*ok[:-1], final(PAID_PROOF))[0], 2)
        with tempfile.TemporaryDirectory() as d:        # `open` is exit 2, never the 0 of a payment that can no longer be made
            early = built(time=UNTIL - 1)
            with open(os.path.join(d, "p.json"), "w", encoding="utf-8", newline="\n") as fh:
                json.dump(early, fh)
            rc, out, _ = self.run_it(ok[0], "--proof", fh.name, "--final-block", final(early))
            self.assertEqual((rc, json.loads(out)["outcome"]), (2, "open"))
        self.assertEqual(self.run_it(*ok, "--proof", ok[2])[0], 64)
        for bad in (ok[:-1] + ["0x11"], ok[:-1] + ["latest"], ok[:-1] + [""], ok[:3], ok + ["--final-block", ok[-1]], ok[:3] + ["--final", ok[-1]],
                    ok[:1] + ["--proof", f("absent"), "--final-block", ok[-1]], [f("never_paid_proof")] + ok[1:]):
            rc, out, _ = self.run_it(*bad)
            self.assertEqual((rc, out), (64, ""), bad)
        with mock.patch.object(u, "unpaid", side_effect=RuntimeError("x")):
            self.assertEqual(self.run_it(*ok)[:2], (70, ""))

    def test_as_a_program(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, os.path.join(ROOT, "apc_unpaid.py"), "--help"], cwd=d, capture_output=True)
        self.assertEqual((p.returncode, p.stdout.isascii()), (0, True))


class Ask(unittest.TestCase):
    """apc_nonce_proof.py against a node made here."""
    def node(self, proof, final_at=0, other=None, refuse_final=False):
        n = int(proof["block_header"]["number"], 16)

        def rpc(url, method, params):
            if method == "eth_chainId":
                return hex(int(KEY[0].split(":")[1]))
            if method == "eth_getProof":
                if refuse_final and params[2] == hex(n - 9):
                    raise SystemExit("distance to target block exceeds maximum proof window")
                return {"accountProof": proof["account"], "storageProof": [{"proof": proof["nonce"]}, {"proof": proof["implementation"]}]}
            if params[0] == "finalized" and refuse_final and not self.asked_latest:
                return dict(proof["block_header"], number=hex(n - 9), hash="0x")
            self.asked_latest = self.asked_latest or params[0] == "latest"
            return dict(proof["block_header"], hash=other if other and url == "b" and params[0] != "finalized" else final(proof), timestampMs="0x1", number=hex(n))
        self.asked_latest = False
        return rpc

    def go(self, proof, **kw):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(np.apc_statement, "rpc", self.node(proof, **kw)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = np.main(["apc_nonce_proof.py", "a", os.path.join(D, "never_paid.json"), "b"])
        return rc, out.getvalue(), err.getvalue()

    def test_final_and_latest(self):
        for kw in ({}, {"refuse_final": True}):
            rc, out, err = self.go(NEVER_PROOF, **kw)
            self.assertEqual((rc, json.loads(out)), (0, NEVER_PROOF))
            self.assertIn(final(NEVER_PROOF), err)

    def test_a_node_that_disagrees_or_a_false_proof(self):
        with self.assertRaisesRegex(SystemExit, "another block"):
            self.go(NEVER_PROOF, other="0x" + "11" * 32)
        with self.assertRaisesRegex(SystemExit, "does not hold"):
            self.go(dict(NEVER_PROOF, nonce=NEVER_PROOF["account"]))

    def test_a_node_that_answers_something_else(self):
        """null for the block, a block without its number, one storage proof of two, no proof: exit 64, nothing printed, no traceback."""
        h = dict(NEVER_PROOF["block_header"], hash=final(NEVER_PROOF))
        for block, got in ((None, {}), ({"hash": "0x"}, {}), (h, None), (h, {}), (h, {"accountProof": NEVER_PROOF["account"], "storageProof": [{"proof": NEVER_PROOF["nonce"]}]})):
            rpc = lambda url, method, params, block=block, got=got: hex(int(KEY[0].split(":")[1])) if method == "eth_chainId" else got if method == "eth_getProof" else block  # noqa: E731
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(np.apc_statement, "rpc", rpc), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = np.main(["apc_nonce_proof.py", "a", os.path.join(D, "never_paid.json"), "b"])
            self.assertEqual((rc, out.getvalue(), "did not answer" in err.getvalue()), (64, "", True), (block, got))

    def late(self, lag=(), chain=None):
        """A node made here: no proof at its final block, so the proof is taken at the latest; those in `lag` do not hold it final yet."""
        h, n = NEVER_PROOF["block_header"], int(NEVER_PROOF["block_header"]["number"], 16)

        def rpc(url, method, params):
            if method == "eth_chainId":
                return hex(chain or int(KEY[0].split(":")[1]))
            if method == "eth_getProof":
                if params[2] != hex(n):
                    raise SystemExit("no proof so far back")
                return {"accountProof": NEVER_PROOF["account"], "storageProof": [{"proof": NEVER_PROOF["nonce"]}, {"proof": NEVER_PROOF["implementation"]}]}
            behind = params[0] == "finalized" and (url in lag or not self.latest)
            self.latest = self.latest or params[0] == "latest"
            return dict(h, hash="0x" if behind else final(NEVER_PROOF), number=hex(n - 5 if behind else n))
        self.latest, clock = False, [0]
        out = io.StringIO()
        with mock.patch.object(np.apc_statement, "rpc", rpc), mock.patch.object(np.time, "time", lambda: clock[0]), \
                mock.patch.object(np.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            return np.main(["apc_nonce_proof.py", "a", os.path.join(D, "never_paid.json"), "b"]), out.getvalue()

    def test_every_node_named_must_hold_the_block_final(self):
        self.assertEqual(self.late()[0], 0)
        for lag in ("a", "b"):          # the node that gave the proof too
            with self.assertRaisesRegex(SystemExit, "not final yet"):
                self.late(lag=(lag,))
        with self.assertRaisesRegex(SystemExit, "another network"):
            self.late(chain=1)
        with mock.patch.object(ns, "SLOTS", {}), self.assertRaisesRegex(SystemExit, "not measured"):
            self.late()

    def test_usage(self):
        pay = os.path.join(D, "never_paid.json")
        for a in ([], ["a", "p"], ["a", "p", "a"], ["a", pay], ["a", pay, "a"], ["a", pay, "b", "b"]):
            with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(np.apc_statement, "rpc", side_effect=AssertionError("asked")):
                self.assertEqual(np.main(["x"] + a), 64, a)


class Denim(unittest.TestCase):
    def test_a_raw_reply_of_base(self):
        h = NEVER_PROOF["block_header"]
        self.assertEqual(ab.header_hash(dict(h, timestampMs="0x1")), ab.header_hash(h))
        with self.assertRaisesRegex(ab.BlockRefusal, "unknown_block_member:timestampMS"):
            ab.header_hash(dict(h, timestampMS="0x1"))
        with self.assertRaisesRegex(ab.BlockRefusal, "unknown_block_member:blockTimestampMs"):      # of a transaction or a log, not of a block
            ab.header_hash(dict(h, blockTimestampMs="0x1"))


if __name__ == "__main__":
    unittest.main()
