"""SPEC 32.29 (0.22.1): signatures under a key of small order, options dropped in silence, a set with a bundle left out, and
the latest time a time-stamp token allows. Each class fails on 0.22.0 (e45e952), except the two halves marked control."""
import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
import apc_ap2  # noqa: E402
import apc_batch  # noqa: E402
import apc_block  # noqa: E402
import apc_drafts2  # noqa: E402
import apc_registry as rg  # noqa: E402
import apc_report as rp  # noqa: E402
import apc_solana as sol  # noqa: E402
import apc_verify as av  # noqa: E402
import rebuild_corpus as rc  # noqa: E402

SMALL = (1).to_bytes(32, "little")                       # the neutral point: [S]B is R for every message


def forged(rule_free_s=5):
    """A signed report that nobody signed: made without a private key."""
    sig = sol._encode(sol._mul(rule_free_s, sol.G)) + rule_free_s.to_bytes(32, "little")
    return {"apc_signed_report": 1, "report": {"verdict": "chain_verified"}, "public_key": SMALL.hex(),
            "key_id": hashlib.sha256(SMALL).hexdigest()[:16], "signature": sig.hex()}


def run(main, *args):
    """main([...]) in this process -> (exit status, standard output)"""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = main(["prog"] + list(args))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


class Files(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = d.name

    def file(self, name, text):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return p


class SmallOrderKey(Files):
    def test_a_report_nobody_signed(self):
        doc = forged()
        self.assertEqual(rp.verify(doc), "failed:signature_invalid")
        self.assertEqual(rp.verify(doc, SMALL.hex()), "failed:signature_invalid")
        p = self.file("s.json", json.dumps(doc))
        self.assertEqual(run(rp.main, "verify", p, SMALL.hex())[0], 1)

    def test_control_a_real_signature_holds(self):
        doc = rp.sign({"verdict": "chain_verified"}, b"\x07" * 32)
        self.assertEqual(rp.verify(doc, doc["public_key"]), "verified")

    def test_the_chain_rules_do_not_move(self):
        s = forged()
        msg, sig = rp.DOMAIN + rp.canonical(s["report"]), bytes.fromhex(s["signature"])
        self.assertTrue(sol.ed25519_verify(SMALL, msg, sig, "donna"))              # rippled accepts it (SPEC 28.1)
        self.assertFalse(sol.ed25519_verify(SMALL, msg, sig, "dalek_strict"))
        self.assertFalse(sol.ed25519_verify(SMALL, msg, sig))


    def test_an_r_of_small_order(self):
        """The equation holds under a key of the subgroup too: only the holder of the key can write it, with nonce 0."""
        pub, r, msg = sol._encode(sol._mul(7, sol.G)), SMALL, b"m"
        k = int.from_bytes(hashlib.sha512(r + pub + msg).digest(), "little") % sol.L
        sig = r + (k * 7 % sol.L).to_bytes(32, "little")
        self.assertTrue(sol.ed25519_verify(pub, msg, sig, "donna"))                # control: the equation holds
        self.assertFalse(sol.ed25519_verify(pub, msg, sig))


class Report(Files):
    def test_no_option_is_dropped(self):
        seed, rep = self.file("seed", "07" * 32), self.file("r.json", '{"a":1}')
        text = run(rp.main, "sign", seed, rep)[1]
        signed, pub = self.file("s.json", text), json.loads(text)["public_key"]
        when = "2026-12-26T00:00:00Z"
        self.assertEqual(run(rp.main, "verify", signed)[0], 0)                     # control
        self.assertEqual(run(rp.main, "verify", signed, pub)[0], 0)
        self.assertEqual(run(rp.main, "sign", seed, rep, "--signed-at", when)[0], 0)
        self.assertEqual(run(rp.main, "sign", "--signed-at", when, seed, rep)[0], 0)
        self.assertEqual(run(rp.main, "merkle", rep)[0], 0)
        for args in (("verify", signed, "--signed-at", when), ("verify", signed, "--signed-at"),
                     ("verify", signed, "--signed-at", "anything"), ("verify", signed, "--keys"), ("verify", signed, "--keys", ""),
                     ("verify", signed, "--keys", rep, "--keys", rep), ("verify", signed, "--key", rep),
                     ("verify", signed, "--keys=" + rep), ("verify", signed, ""), ("verify", signed, pub.upper()),
                     ("verify", signed, "ab"), ("verify", signed, "--payment-required", rep), ("verify",),
                     ("sign", seed, rep, "--signed-at", when, "--signed-at", when), ("sign", seed, rep, "--signed-at", ""),
                     ("sign", seed, rep, "--signed-at"), ("sign", seed, rep, "--keys", rep), ("sign", seed), ("sign", seed, rep, rep),
                     ("merkle", rep, "--signed-at", when), ("merkle", "--signed-at", when), ("merkle",), ("merkle", ""),
                     ("sarif", "--signed-at", when), ("sarif",), ("sarif", rep, "--bogus"),
                     ("policy", rep, rep, "--signed-at", when), ("policy", rep, rep, "--payment-required", ""),
                     ("policy", rep, rep, "--payment-required", rep, "--payment-required", rep), ("polic", rep, rep), ()):
            self.assertEqual(run(rp.main, *args)[0], 64, args)

    def test_only_ascii_digits_are_a_time(self):
        for t in ("２０２６-12-26T00:00:00Z", "2026-12-٢٦T00:00:00Z"):
            with self.assertRaises(rp.Bad):
                rp.sign({"a": 1}, b"\x07" * 32, t)
            with self.assertRaises(ValueError):
                rg.parse_utc(t)
            self.assertIsNone(apc_drafts2.ISO.match(t))


class OtherPrograms(Files):
    def test_batch_with_a_file_not_read_is_not_a_success(self):
        code, out = run(apc_batch.main, os.path.join(self.dir, "absent.json"))
        self.assertEqual((code, json.loads(out)["verdict"]), (3, "set_incomplete"))
        for args in ((), ("--bogus",), ("",)):
            self.assertEqual(run(apc_batch.main, *args)[0], 64, args)

    def test_a_failure_stays_a_failure(self):
        self.assertEqual(apc_batch.check_set([])["verdict"], "set_consistent")     # control: nothing refused
        self.assertEqual(apc_batch.check_set([("x", {"bundle_version": "apc-0.3"})])["verdict"], "set_incomplete")

    def test_no_case_is_not_every_case(self):
        with self.assertRaisesRegex(ValueError, "no cases"):
            run(apc_ap2.main, self.file("c.json", '{"cases":[]}'))

    def test_block_reads_json_only(self):
        good, bad = self.file("g.json", '{"x":1}'), self.file("b.json", '{"x":NaN}')
        got = json.loads(run(apc_block.main, bad, good)[1])
        self.assertEqual((got["verdict"], got["reason"]), ("refused", "unreadable:ValueError"))
        self.assertNotIn("unreadable", run(apc_block.main, good, good)[1])         # control

    def test_mcp_has_no_options(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for args, want in (((), 0), (("--http",), 64)):
            r = subprocess.run([sys.executable, os.path.join(ROOT, "apc_mcp.py"), *args], input=b"", env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            self.assertEqual(r.returncode, want, r.stderr)


class EveryOption(Files):
    """The options of apc_verify and of the register were closed in 0.22.0 already (control); those of rebuild_corpus not."""
    def forms(self, name, value):
        yield from ((name,), (name, ""), (name, value, name, value), (name + "=" + value,), (name[:-1], value))

    def test_verify_and_registry(self):
        b, h = self.file("b.json", "{}"), "0x" + "ab" * 32
        self.addCleanup(av.AP2_TSA_CERT.__setitem__, 0, None)      # main() keeps the reader's choice
        for name, value in (("--l1-checkpoint", h), ("--http-keys", b), ("--signer-trust", b), ("--ap2-tsa-cert", b),
                            ("--http-clock-skew", "1"), ("--require-level", "signature"), ("--payment-required", b)):
            for form in self.forms(name, value):
                self.assertEqual(run(av.main, b, *form)[0], 64, form)
        for cmd, names in rg.FLAGS.items():
            for name in names:
                for form in self.forms(name, "ab" * 32):
                    if form != (name, ""):                      # a file whose name is empty is not read: exit 3 at the latest
                        self.assertEqual(run(rg.main, cmd, b, *form)[0], 64, (cmd, form))
                    else:
                        self.assertIn(run(rg.main, cmd, b, *form)[0], (3, 64), (cmd, form))

    def test_rebuild_corpus(self):
        self.assertEqual(run(rc.main, "--check-manifest")[0], 0)                   # control
        for name in ("--manifest", "--out", "--only", "--sample", "--rate", "--cache", "--report", "--oracle", "--out-oracle"):
            for form in ((name, ""), (name + "=--",), (name + "=1", name + "=1"), (name[:-1], "1")):
                self.assertEqual(run(rc.main, "--check-manifest", *form)[0], 2, form)
        for form in (("--check-m",), ("--rpc", ""), ("--rpc=--",)):
            self.assertEqual(run(rc.main, "--check-manifest", *form)[0], 2, form)
        with self.assertRaisesRegex(SystemExit, "two URLs"):
            rc.parse_rpcs(["eip155:1=http://a", "eip155:1=http://b"])


def tlv(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else b"\x81" + bytes([n])) + body    # up to 255 octets


def reply(accuracy):
    """The parts of an RFC 3161 reply that carry its time; no signature: what is read here is a claim of the token."""
    tst = tlv(0x30, tlv(2, b"\x01") + tlv(6, b"\x2a\x03") + tlv(0x30, tlv(0x30, tlv(6, rg.OID_SHA256)) + tlv(4, bytes(32)))
              + tlv(2, b"\x05") + tlv(0x18, b"20261226100000Z") + accuracy)
    eci = tlv(0x30, tlv(6, rg.OID_TSTINFO) + tlv(0xA0, tlv(4, tst)))
    sd = tlv(0x30, tlv(2, b"\x03") + tlv(0x31, b"") + eci + tlv(0x31, b""))
    return tlv(0x30, tlv(0x30, tlv(2, b"\0")) + tlv(0x30, tlv(6, rg.OID_SIGNED_DATA) + tlv(0xA0, sd)))


class NotAfter(unittest.TestCase):
    def show(self, accuracy):
        der = reply(accuracy)
        gen = rg.tsa_reply_fields(der)[2]
        self.assertEqual(gen, datetime.datetime(2026, 12, 26, 10, tzinfo=datetime.timezone.utc))
        return rg._not_after({"token_b64": base64.b64encode(der).decode(), "gen_time_utc": rg.utc_text(gen)})

    def test_the_accuracy_is_added(self):
        self.assertEqual(self.show(tlv(0x30, tlv(2, b"\x02") + tlv(0x80, b"\x05"))),
                         ("2026-12-26T10:00:02.005000Z", "2.005000"))
        self.assertEqual(self.show(b""), ("2026-12-26T10:00:00.000000Z", None))    # none stated: said, not taken for 0
        self.assertEqual(self.show(tlv(0x30, tlv(2, b"\xff"))), (None, "not_read"))


if __name__ == "__main__":
    unittest.main()
