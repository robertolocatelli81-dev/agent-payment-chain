"""SPEC 32.21 (e), 32.22 (c): the time-stamping authority of a mandate's pack (SPEC 31) is checked again by apc's own check
of the register. ap2-evidence-pack v1.7.1 ran `openssl ts -verify` at openssl's default security level, which accepts a
TSA certificate signed with MD5 or SHA-1 under the supplied root: on 0.21.12 before (e) the anchor was `verified` and MP7
was decided under such a chain. v1.12.0 refuses such a chain itself; the recheck stays, and
test_a_pack_that_accepts_md5_is_still_refused_by_apc shows it working on a pack that would accept one. Needs
ap2-evidence-pack v1.12.0, as tests/test_mandate.py."""
import datetime
import os
import shutil
import sys
import subprocess
import tempfile
import time
import unittest

from tests import test_mandate as T   # raises SkipTest, with the cause, when ap2-evidence-pack v1.12.0 is not there

import apc_mandate as am  # noqa: E402

EXT = ("[x_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
       "[x_tsa]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
       "extendedKeyUsage=critical,timeStamping\n")
TIGHT = [{"type": "payment.amount_range", "currency": "USD", "min": 0, "max": 1000}] + T.BASE[1:]


def run(*a):
    return subprocess.run(a, check=True, capture_output=True)


class ChainTSA(T.LocalTSA):
    """A TSA whose RSA certificate is signed by a root with `md` (ECDSA has no MD5 identifier); the root signs itself
    with SHA-256. `root` is the CA file a relying party gives."""

    def __init__(self, d, md):
        super().__init__(d)                                   # its tsa.cnf names tsa.crt and tsa.key, replaced below
        p = lambda n: os.path.join(d, n)                      # noqa: E731
        with open(p("ext.cnf"), "w") as fh:
            fh.write(EXT)
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", p("root.key"))
        run("openssl", "req", "-new", "-key", p("root.key"), "-subj", "/CN=apc-test-root", "-out", p("root.csr"))
        run("openssl", "x509", "-req", "-in", p("root.csr"), "-signkey", p("root.key"), "-sha256", "-days", "3",
            "-extfile", p("ext.cnf"), "-extensions", "x_ca", "-out", p("root.crt"))
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.key)
        run("openssl", "req", "-new", "-key", self.key, "-subj", "/CN=apc-test-tsa", "-out", p("tsa.csr"))
        run("openssl", "x509", "-req", "-in", p("tsa.csr"), "-CA", p("root.crt"), "-CAkey", p("root.key"),
            "-set_serial", "7", "-" + md, "-days", "2", "-extfile", p("ext.cnf"), "-extensions", "x_tsa", "-out", self.crt)
        self.root = p("root.crt")
        alg = run("openssl", "x509", "-in", self.crt, "-noout", "-text").stdout.decode()
        assert md + "WithRSAEncryption" in alg, "the certificate is not signed with %s" % md   # the case is the one meant


class TsaDigests(unittest.TestCase):
    def verdict(self, md, digits=0):
        d = tempfile.mkdtemp(prefix="apc-tsa-md-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        tsa = ChainTSA(d, md)
        if digits:   # a genTime with a fraction of a second ("...SS.123Z"), as many TSAs write it
            with open(tsa.cnf, "a") as fh:
                fh.write("clock_precision_digits = %d\naccuracy = secs:1\n" % digits)
        doc, _ = T.scenario(extra=[("r", lambda o: T.restriction(o, TIGHT))], tsa=tsa)
        res, notes, rep = T.direct(doc, btime=int(time.time()) + 7200, tsa_cert=tsa.root)
        return (rep.get("time_anchor") or {}).get("state"), res["MP7"]

    def test_sha256_under_the_root_is_a_verified_anchor(self):        # the positive control of the two below
        self.assertEqual(self.verdict("sha256"), ("verified", "failed:paid_outside_restriction_that_existed_before"))

    def test_a_gen_time_with_a_fraction_keeps_its_anchor(self):
        self.assertEqual(self.verdict("sha256", digits=3), ("verified", "failed:paid_outside_restriction_that_existed_before"))

    def test_md5_and_sha1_are_no_anchor(self):
        for md in ("md5", "sha1"):
            self.assertEqual(self.verdict(md), ("not_evaluated", "not_evaluated:no_time_anchor"), md)

    def test_a_recheck_not_made_is_a_check_not_run_never_an_anchor(self):
        """openssl that cannot make apc's check (OpenSSL 1.1.1, LibreSSL: 32.21 (c)): the MD5 chain is no anchor either"""
        import apc_registry

        def not_run(*a):
            raise apc_registry.NotRun("openssl: no -propquery")
        orig, apc_registry.openssl_verify = apc_registry.openssl_verify, not_run
        try:   # SHA-256: the chain the pack accepts, so apc's recheck is the step not made (32.22 (c): with v1.12.0
            state, mp7 = self.verdict("sha256")   # an MD5 chain is refused by the pack before any recheck)
        finally:
            apc_registry.openssl_verify = orig
        self.assertEqual((state, mp7), (None, "not_evaluated:ap2_evidence_pack_check_not_run"))   # the pack's exit 74

    def test_a_pack_that_accepts_md5_is_still_refused_by_apc(self):
        """32.22 (c), defence in depth: the pack's own check made lax (MD5 chain called `tsa_verified: true`, as v1.7.1
        did) is an anchor without apc's recheck (the control) and no anchor with it."""
        mod = am._load()[0]
        wrapped = mod._verify_rfc3161
        inner = dict(zip(wrapped.__code__.co_freevars, (c.cell_contents for c in wrapped.__closure__)))["check"]

        def lax(tsr_b64, digest_hex, timeout=15, tsa_cert=None):
            out = inner(tsr_b64, digest_hex, timeout, tsa_cert)
            return dict(out, tsa_verified=True) if out.get("verified") else out
        self.addCleanup(setattr, mod, "_verify_rfc3161", wrapped)
        mod._verify_rfc3161 = lax
        self.assertEqual(self.verdict("md5"), ("verified", "failed:paid_outside_restriction_that_existed_before"))
        mod._verify_rfc3161 = am._tsa_rechecked(lax)
        self.assertEqual(self.verdict("md5"), ("not_evaluated", "not_evaluated:no_time_anchor"))

    def test_the_recheck_is_only_in_apcs_copy_of_the_module(self):
        mod = am._load()[0]
        self.assertEqual(mod._verify_rfc3161.__name__, "rechecked")
        self.assertIsNot(sys.modules.get("ap2_evidence"), mod)        # sys.modules is left as apc found it


class Recheck(unittest.TestCase):
    """_tsa_rechecked alone: what it passes to apc's check, and what it leaves as it is (no openssl here)."""

    def wrapped(self, answer):
        import apc_registry
        calls = []

        def spy(der, digest_hex, ca_file, gen):
            calls.append((der, digest_hex, ca_file, gen))
        orig, apc_registry.openssl_verify = apc_registry.openssl_verify, spy
        self.addCleanup(setattr, apc_registry, "openssl_verify", orig)
        out = am._tsa_rechecked(lambda *a: dict(answer))("AAEC", "ab" * 32, 15, "ca.pem")
        return out, calls

    def test_the_gen_time_is_read_as_utc_and_its_fraction_dropped(self):
        out, calls = self.wrapped({"tsa_verified": True, "gen_time": "20261212112233.123Z"})
        self.assertIs(out["tsa_verified"], True)
        self.assertEqual(calls, [(b"\x00\x01\x02", "ab" * 32, "ca.pem",
                                  datetime.datetime(2026, 12, 12, 11, 22, 33, tzinfo=datetime.timezone.utc))])

    def test_a_token_verified_without_a_readable_gen_time_is_refused(self):
        out, calls = self.wrapped({"tsa_verified": True, "gen_time": None})
        self.assertEqual((out["tsa_verified"], calls), (False, []))

    def test_an_answer_not_true_is_left_as_it_is(self):
        for v in (None, False):
            answer = {"tsa_verified": v, "gen_time": "20261212112233Z"}
            self.assertEqual(self.wrapped(answer), (answer, []), v)


if __name__ == "__main__":
    unittest.main()
