"""SPEC 32.21 (0.21.12): the time-stamping authority of the register. No certificate of its chain is signed with MD5 or
SHA-1, and the order of the certificates of --tsa-ca decides nothing. Positive control, measured on 0.21.11: MD5 and SHA-1
verified, and a valid token was refused when another CA of the same name came first in the file."""
import base64
import datetime
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_registry as rg  # noqa: E402

OPENSSL = shutil.which("openssl")
DIGEST = "ab" * 32
EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\n"
       "authorityKeyIdentifier = none\n[ ca0 ]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n"
       "keyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n"
       "subjectKeyIdentifier = none\nauthorityKeyIdentifier = none\n")


@unittest.skipUnless(OPENSSL, "openssl not on PATH")
class ChainDigestsAndOrder(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = td.name
        with open(self.p("ext.cnf"), "w", encoding="utf-8") as fh:
            fh.write(EXT)
        with open(self.p("serial"), "w", encoding="utf-8") as fh:
            fh.write("01\n")

    def p(self, n):
        return os.path.join(self.d, n)

    def run_(self, *a):
        subprocess.run([OPENSSL] + list(a), check=True, capture_output=True, timeout=60)

    def cert(self, name, cn, ext, by=None, md="sha256"):
        """an RSA certificate (ECDSA has no MD5 identifier) with no key identifiers, signed by `by` or by itself"""
        self.run_("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.p(name + ".key"))
        self.run_("req", "-new", "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out", self.p(name + ".csr"))
        signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
        self.run_("x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", "-" + md, "-days", "2", "-extfile",
                  self.p("ext.cnf"), "-extensions", ext, "-out", self.p(name + ".crt"))

    def check(self, issuer, cas, want):
        """a reply of the TSA certificate tsa.crt that carries `issuer` too, under every order of `cas`"""
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key", issuer + ".crt")}   # openssl: \\ is an escape
        with open(self.p("tsa.cnf"), "w", encoding="utf-8") as fh:
            fh.write("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\ncerts = %s\nsigner_key = %s\n"
                     "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\nordering = yes\n"
                     "tsa_name = no\ness_cert_id_chain = no\ness_cert_id_alg = sha256\n"
                     % (c["serial"], c["tsa.crt"], c[issuer + ".crt"], c["tsa.key"]))
        self.run_("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", self.p("q.tsq"))
        self.run_("ts", "-reply", "-queryfile", self.p("q.tsq"), "-config", self.p("tsa.cnf"), "-section", "t1", "-out",
                  self.p("r.tsr"))
        with open(self.p("r.tsr"), "rb") as fh:
            der = fh.read()
        gen = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)
        for order in itertools.permutations(cas):
            with open(self.p("cas.pem"), "wb") as out:
                for n in order:
                    with open(self.p(n + ".crt"), "rb") as fh:
                        out.write(fh.read())
            why = rg.openssl_verify(der, DIGEST, self.p("cas.pem"), gen)
            self.assertIs(why is None, want, (order, why))

    def test_md5_and_sha1(self):
        self.cert("root", "r", "ca")
        for md, want in (("sha256", True), ("sha1", False), ("md5", False)):
            self.cert("sub", "s", "ca", "root", md)        # the intermediate
            self.cert("tsa", "t", "tsa", "sub")
            self.check("sub", ["root"], want)
            self.cert("sub", "s", "ca", md=md)             # a CA given: its signature on itself is no link
            self.cert("tsa", "t", "tsa", "sub")
            self.check("sub", ["sub"], True)
            self.cert("tsa", "t", "tsa", "sub", md)        # the TSA certificate
            self.check("sub", ["sub"], want)

    def test_every_order_of_cas_of_one_name(self):
        for n, cn, by in (("root", "r", None), ("root2", "r", None), ("sub", "s", "root"), ("sub2", "s", "root2")):
            self.cert(n, cn, "ca", by)
        self.cert("tsa", "t", "tsa", "sub")
        self.check("sub", ["root", "root2", "sub2"], True)
        self.check("sub", ["root2", "sub2"], False)
        self.check("sub", ["root2", "sub2", "sub"], False)   # no path to a root given
        self.check("tsa", ["sub", "root2", "root"], True)    # the token carries no CA: the intermediate is found in the file, then its root
        self.check("tsa", ["sub", "root2"], False)

    def test_two_certificates_of_one_ca(self):
        """one key, one name: the one that leads to no root of the file, or is signed with SHA-1, does not hide the other"""
        for n, cn, by in (("root", "r", None), ("gone", "g", None), ("sub", "s", "root")):
            self.cert(n, cn, "ca", by)
        self.cert("tsa", "t", "tsa", "sub")
        for twin, by, md in (("dead", "gone", "sha256"), ("weak", "root", "sha1")):
            self.run_("x509", "-req", "-in", self.p("sub.csr"), "-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key"),
                      "-set_serial", "8", "-" + md, "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "ca", "-out",
                      self.p(twin + ".crt"))
            self.check("tsa", ["sub", twin, "root"], True)
        self.check("tsa", ["weak", "root"], False)
        self.run_("x509", "-req", "-in", self.p("sub.csr"), "-CA", self.p("root.crt"), "-CAkey", self.p("root.key"), "-set_serial",
                  "8", "-sha256", "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "ca0", "-out", self.p("short.crt"))
        self.cert("low", "l", "ca", "sub")
        self.cert("tsa", "t", "tsa", "low")
        self.check("tsa", ["sub", "short", "low", "root"], True)     # pathlen:0 refuses the path through `short` alone
        self.check("tsa", ["short", "low", "root"], False)

    def test_a_certificate_the_file_rejects_stays_rejected(self):
        """a TRUSTED CERTIFICATE block with -addreject: no subset of the file is tried, in any order. Positive control,
        measured on f85e27a: the token verified"""
        for n, cn, by in (("root", "r", None), ("sub", "s", "root"), ("other", "o", None)):
            self.cert(n, cn, "ca", by)
        self.cert("tsa", "t", "tsa", "sub")
        self.run_("x509", "-in", self.p("sub.crt"), "-addreject", "anyExtendedKeyUsage", "-trustout", "-out", self.p("no.crt"))
        self.check("sub", ["root", "other"], True)           # control: the same chain without the block
        self.check("sub", ["no", "root"], False)
        self.check("sub", ["no", "root", "other"], False)
        with open(self.p("bad.crt"), "wb") as fh:           # a block openssl cannot load: the file is refused as before
            fh.write(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
        self.check("sub", ["root", "bad", "other"], False)
        with open(self.p("root.crt"), "rb") as fh, open(self.p("hid.crt"), "wb") as g:
            g.write(b"# " + fh.read())                    # a BEGIN line that does not start its line: no block for openssl
        self.check("sub", ["hid", "other"], False)

    def test_a_check_openssl_cannot_make_is_not_damage(self):
        # a TimeStampResp of a status alone (DER, no token): SPEC 32.23 leaves it to openssl, whose answers decide here.
        # Up to 0.21.13 this was b"0", which 32.23 refuses as damage before openssl runs
        der = bytes.fromhex("30053003020100")
        self.assertTrue(issubclass(rg.NotRun, rg.Bad))       # --tsa: a refusal with its reason (exit 3), as any Bad
        entry = {"kind": "timestamp", "seq": 1, "body": {"ca_sha256": "00" * 32, "trust": "system_store", "of_hash": DIGEST,
                                                         "token_b64": base64.b64encode(der).decode(),
                                                         "gen_time_utc": "2026-12-10T00:00:00Z"}}

        real = subprocess.run

        def only_openssl(answer):      # on Windows the private folder asks whoami.exe for its user: that one runs
            return lambda argv, **k: answer(argv) if argv[1:2] == ["ts"] else real(argv, **k)

        def reply(stderr):
            return only_openssl(lambda argv: subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=stderr))
        for run, want in ((reply(b"unknown option '-attime'\nusage: ts ...\n"), (0, 1)),            # LibreSSL
                          (reply(b"ts: Unknown option: -auth_level\n"), (0, 1)),
                          (only_openssl(lambda argv: subprocess.CompletedProcess(                  # OpenSSL 1.1.1w, which
                              argv, 1, stdout=b"", stderr=b"ts: Unrecognized flag propquery\n"      # accepts SHA-1 at level 1
                              if "-propquery" in argv else b"")), (0, 1)),
                          (only_openssl(mock.Mock(side_effect=subprocess.TimeoutExpired("openssl", 30))), (0, 1)),
                          (only_openssl(lambda argv: subprocess.CompletedProcess(argv, -11, b"", b"")), (0, 1)),      # killed
                          (reply(b"WARNING: can't open config file: /etc/ssl/libressl.cnf\nusage:\nts -query\n"), (0, 1)),
                          (reply(b'ts: Error on line 2 of config file "x"\n'), (0, 1)),            # no verdict
                          (reply(b"Verification: FAILED\nunknown option '-attime'\n"), None)):      # a TSA's text, later
            with mock.patch.object(rg.subprocess, "run", run), \
                    mock.patch.object(rg, "system_bundle", lambda: self.p("ext.cnf")):
                if want is None:
                    with self.assertRaises(rg.Damaged):
                        rg.recheck_timestamps([entry], None)
                else:
                    self.assertEqual(rg.recheck_timestamps([entry], None), want)
        with mock.patch.object(rg, "system_bundle", lambda: self.p("absent.pem")):     # a CA file that cannot be read
            self.assertEqual(rg.recheck_timestamps([entry], None), (0, 1))


if __name__ == "__main__":
    unittest.main()
