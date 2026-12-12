"""SPEC 32.21 (e): the time-stamping authority of a mandate's pack (SPEC 31) is checked again by apc's own check of the
register. ap2-evidence-pack v1.7.1 runs `openssl ts -verify` at openssl's default security level, which accepts a TSA
certificate signed with MD5 or SHA-1 under the supplied root: on 0.21.12 before (e) the anchor was `verified` and MP7
was decided under such a chain (both tests below fail there). Needs ap2-evidence-pack v1.7.1, as tests/test_mandate.py."""
import os
import shutil
import sys
import subprocess
import tempfile
import time
import unittest

from tests import test_mandate as T   # raises SkipTest, with the cause, when ap2-evidence-pack v1.7.1 is not there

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
    def verdict(self, md):
        d = tempfile.mkdtemp(prefix="apc-tsa-md-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        tsa = ChainTSA(d, md)
        doc, _ = T.scenario(extra=[("r", lambda o: T.restriction(o, TIGHT))], tsa=tsa)
        res, notes, rep = T.direct(doc, btime=int(time.time()) + 7200, tsa_cert=tsa.root)
        return (rep.get("time_anchor") or {}).get("state"), res["MP7"]

    def test_sha256_under_the_root_is_a_verified_anchor(self):        # the positive control of the two below
        self.assertEqual(self.verdict("sha256"), ("verified", "failed:paid_outside_restriction_that_existed_before"))

    def test_md5_and_sha1_are_no_anchor(self):
        for md in ("md5", "sha1"):
            self.assertEqual(self.verdict(md), ("not_evaluated", "not_evaluated:no_time_anchor"), md)

    def test_a_recheck_not_made_is_a_check_not_run_never_an_anchor(self):
        """openssl that cannot make apc's check (OpenSSL 1.1.1, LibreSSL: 32.21 (c)): the MD5 chain is no anchor either"""
        import apc_registry

        def not_run(*a):
            raise apc_registry.NotRun("openssl: no -propquery")
        orig, apc_registry.openssl_verify = apc_registry.openssl_verify, not_run
        try:
            state, mp7 = self.verdict("md5")
        finally:
            apc_registry.openssl_verify = orig
        self.assertEqual((state, mp7), (None, "not_evaluated:ap2_evidence_pack_check_not_run"))   # v1.7.1's exit 74

    def test_the_recheck_is_only_in_apcs_copy_of_the_module(self):
        mod = am._load()[0]
        self.assertEqual(mod._verify_rfc3161.__name__, "rechecked")
        self.assertIsNot(sys.modules.get("ap2_evidence"), mod)        # sys.modules is left as apc found it


if __name__ == "__main__":
    unittest.main()
