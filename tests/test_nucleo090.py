"""SPEC 32.25 (0.22.0): `nucleo/` was omega-nucleo-comune 0.9.0 there (0.5.0 before). Rules 5 and 6 of its "A check by
openssl" change what the register's time-stamping check (`openssl_verify`: `--tsa`, the recheck of `verify`, the
mandate's `time_anchor`) takes, on the day of the check:
- rule 5 (0.8.0): a token signed over SHA-224 is taken before 2029-01-01 only; over SHA-512/224 or SHA3-224 on no day.
- rule 6 (0.8.0, 0.9.0): every key of the path is judged. RSA under 1900 bits is `weak_key`; an Ed25519 key that is not
  a point of the subgroup of order L (under the key 01||0^31 the signature 01||0^63 verifies on every message) is
  `eddsa_point`. openssl gets only the certificates whose key is admitted.
Every certificate and token is made here by openssl. Run from the root: python3 -m unittest tests.test_nucleo090"""
import base64
import contextlib
import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_registry as rg  # noqa: E402
from nucleo import openssl as O  # noqa: E402

OPENSSL = shutil.which("openssl")
DIGEST = "ab" * 32
EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
       "[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n")
SMALL = bytes([1]) + bytes(31)        # the neutral point of Ed25519
ANYONE = bytes([1]) + bytes(63)       # R the neutral point, S = 0: verifies under SMALL on every message


def _three():
    try:
        return OPENSSL and subprocess.run([OPENSSL, "version"], capture_output=True, timeout=30).stdout.startswith(b"OpenSSL 3")
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(_three(), "OpenSSL 3 not on PATH")
class Rules5And6(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = td.name
        with open(self.p("ext.cnf"), "w", encoding="utf-8") as fh:
            fh.write(EXT)
        self.run_("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", self.p("q.tsq"))

    def p(self, n):
        return os.path.join(self.d, n)

    def run_(self, *a):
        return subprocess.run([OPENSSL] + list(a), check=True, capture_output=True, timeout=60).stdout

    def chain(self, root_alg, root_opt=(), tsa_bits=3072, prefix=""):
        """root.crt (self-signed, root_alg) and tsa.crt under it (RSA-3072 by default: admitted on every day)"""
        for name, cn, ext, by, alg, opt in (("root", prefix + "r", "ca", None, root_alg, root_opt),
                                            ("tsa", prefix + "t", "tsa", "root", "RSA",
                                             ("-pkeyopt", "rsa_keygen_bits:%d" % tsa_bits))):
            self.run_("genpkey", "-algorithm", alg, *opt, "-out", self.p(name + ".key"))
            self.run_("req", "-new", "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out", self.p(name + ".csr"))
            signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
            md = [] if (by and root_alg == "ED25519") or alg == "ED25519" else ["-sha256"]
            self.run_("x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", *md, "-days", "2",
                      "-extfile", self.p("ext.cnf"), "-extensions", ext, "-out", self.p(name + ".crt"))

    def reply(self, md="sha256", tsa="tsa.crt"):
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", tsa, "tsa.key")}   # openssl: \\ is an escape
        with open(self.p("serial"), "w", encoding="utf-8") as fh:
            fh.write("01\n")
        with open(self.p("tsa.cnf"), "w", encoding="utf-8") as fh:
            fh.write("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                     "signer_digest = %s\ndefault_policy = 1.2.3.4.1\ndigests = sha256\ness_cert_id_alg = sha256\n"
                     % (c["serial"], c[tsa], c["tsa.key"], md))
        out = self.p("r_%s_%s.tsr" % (md, tsa))
        self.run_("ts", "-reply", "-queryfile", self.p("q.tsq"), "-config", self.p("tsa.cnf"), "-section", "t1", "-out", out)
        with open(out, "rb") as fh:
            return fh.read()

    def verify(self, der, ca="root.crt", day=None):
        gen = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)
        with mock.patch.object(rg, "_check_day", lambda: day) if day else contextlib.nullcontext():
            return rg.openssl_verify(der, DIGEST, self.p(ca), gen)

    def signer_digest(self, der):
        sd = O._der_items(O._der_items(O._der_items(O._der_items(der)[0][1])[1][1])[1][1])[0][1]
        si = O._der_items(O._der_items(O._der_items(sd)[-1][1])[0][1])
        return O._oid(O._der_items(si[2][1])[0][1])

    def test_rule_5_the_digests_of_224_bits(self):
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3072"))
        self.assertIsNone(self.verify(self.reply("sha256")))   # positive control
        sha224 = self.reply("sha224")
        self.assertEqual(self.signer_digest(sha224), "2.16.840.1.101.3.4.2.4")
        self.assertIsNone(self.verify(sha224, day="2028-12-31"))
        self.assertIn("admitted before 2029-01-01", self.verify(sha224, day="2029-01-01"))
        self.assertIsNone(self.verify(self.reply("sha256"), day="2029-01-01"))   # the twin: SHA-256 has no day
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:2048"))   # a key of 2048 bits has a day: rule 6
        self.assertIsNone(self.verify(self.reply("sha256"), day="2028-12-31"))
        self.assertIn("(weak_key)", self.verify(self.reply("sha256"), day="2029-01-01"))
        for md, oid in (("sha512-224", "2.16.840.1.101.3.4.2.5"), ("sha3-224", "2.16.840.1.101.3.4.2.7")):
            der = self.reply(md)
            if self.signer_digest(der) != oid:
                self.skipTest("openssl here did not sign the token over " + md)
            for day in (None, "1970-01-01", "2026-12-23"):
                self.assertIn("admitted on no day", self.verify(der, day=day) or "", (md, day))

    def test_rule_6_rsa_of_1900_bits_and_the_level_openssl_runs_at(self):
        """rule 6 admits RSA from 1900 bits before 2029-01-01 (KEY_SIZES); openssl at -auth_level 2 (the core's CHAIN)
        refuses such a key ("CA certificate key too weak"), at level 1 (LOOSE) it takes it: the level is LOOSE"""
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:1900"))
        self.assertIsNone(self.verify(self.reply(), day="2028-12-31"))
        self.assertIn("(weak_key)", self.verify(self.reply(), day="2029-01-01"))
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:1899"))   # the twin: under the least size, on no day
        self.assertIn("(weak_key)", self.verify(self.reply(), day="2028-12-31"))
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3000"))   # from 2029-01-01 the least size is 3000
        self.assertIsNone(self.verify(self.reply(), day="2029-01-01"))

    def test_rule_6_rsa_of_1024_bits(self):
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:1024"))
        self.assertEqual(self.verify(self.reply()), "a certificate given holds a key not admitted on %s (weak_key); "
                                                    "rule 6 of omega-nucleo-comune 0.10.0" % rg._check_day())
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3072"))   # the twin
        self.assertIsNone(self.verify(self.reply()))

    def test_rule_6_what_is_left_out_of_the_token_and_of_the_file(self):
        """a weak certificate inside the token, and a weak root beside an admitted one in the CA file: what openssl gets
        is what rule 6 kept, and the refusal names what was left out"""
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3072"), tsa_bits=1024)   # the TSA's own key: in the token only
        why = self.verify(self.reply())
        self.assertEqual(why, "a certificate given holds a key not admitted on %s (weak_key); rule 6 of "
                              "omega-nucleo-comune 0.10.0" % rg._check_day())
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3072"), prefix="o")   # another root, admitted: kept
        shutil.copy(self.p("root.crt"), self.p("other.crt"))
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:1024"))
        with open(self.p("both.crt"), "wb") as g:
            for n in ("root.crt", "other.crt"):
                with open(self.p(n), "rb") as fh:
                    g.write(fh.read())
        self.assertEqual(self.verify(self.reply(), ca="both.crt"),
                         "a certificate given holds a key not admitted on %s (weak_key); rule 6 of "
                         "omega-nucleo-comune 0.10.0" % rg._check_day())
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3072"))   # the twin: the same file with an admitted root
        with open(self.p("both.crt"), "wb") as g:
            for n in ("root.crt", "other.crt"):
                with open(self.p(n), "rb") as fh:
                    g.write(fh.read())
        self.assertIsNone(self.verify(self.reply(), ca="both.crt"))

    def test_rule_6_a_file_the_core_does_not_read_whole(self):
        """a CA file with a block the core does not read (a TRUSTED CERTIFICATE, a block outside base64): openssl reads it
        as given, and its OK is no verdict, since a key of the file was not judged; its refusal keeps its own reason"""
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:1024"))
        self.run_("x509", "-in", self.p("root.crt"), "-trustout", "-out", self.p("trusted.crt"))
        with open(self.p("root.crt"), "rb") as fh, open(self.p("bad.crt"), "wb") as g:
            g.write(fh.read() + b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
        der = self.reply()
        for ca in ("trusted.crt", "bad.crt"):
            why = self.verify(der, ca=ca)
            self.assertIsNotNone(why, ca)
            self.assertNotIn("Verification: OK", why, ca)
        self.chain("RSA", ("-pkeyopt", "rsa_keygen_bits:3072"))   # the twin: an admitted key, a file of certificates
        self.run_("x509", "-in", self.p("root.crt"), "-trustout", "-out", self.p("trusted.crt"))
        self.assertIsNone(self.verify(self.reply()))
        self.assertIn("rule 6", self.verify(self.reply(), ca="trusted.crt") or "")   # stricter than ap2 1.14.0: SPEC 32.25
        with open(self.p("root.crt"), "rb") as fh, open(self.p("bad.crt"), "wb") as g:   # an admitted root, a bad block
            g.write(fh.read() + b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
        why = self.verify(self.reply(), ca="bad.crt")   # openssl cannot load the file: refused as before, with its reason
        self.assertIsNotNone(why)
        self.assertNotIn("rule 6", why)

    def test_rule_6_an_ed25519_root_anyone_signs_under(self):
        self.chain("ED25519")
        self.assertIsNone(self.verify(self.reply()))   # positive control: the real chain
        for name in ("root", "tsa"):
            with open(self.p(name + ".crt"), "rb") as fh:
                setattr(self, name, O._certificates(fh.read())[0])
        rder = self.der(self.root)
        key = rder[rder.index(bytes.fromhex("032100")) + 3:][:32]
        forged_root = rder.replace(key, SMALL)
        tder = self.der(self.tsa)
        forged_tsa = tder[:-64] + ANYONE   # its issuer's signature put to R = neutral, S = 0: no key made it
        self.put("froot.crt", forged_root)
        self.put("ftsa.crt", forged_tsa)
        self.assertEqual(O.path_key_problem([forged_root], at="2026-12-23")[0], "eddsa_point")   # the core's control
        der = self.reply(tsa="ftsa.crt")
        # openssl alone takes the forged path (the measure of 0.21.14), when it does here
        r = subprocess.run([OPENSSL, "ts", "-verify", *O.LOOSE, "-digest", DIGEST, "-in", self.p("r_sha256_ftsa.crt.tsr"),
                            "-CAfile", self.p("froot.crt")], capture_output=True, timeout=60)
        self.openssl_alone = r.returncode
        self.assertEqual(self.verify(der, ca="froot.crt"), "a certificate given holds an Ed25519 or Ed448 key under which "
                                                           "anyone signs (eddsa_point); rule 6 of omega-nucleo-comune 0.10.0")
        self.assertIsNotNone(self.verify(der))   # under the real root the forged TSA certificate does not verify

    def der(self, pem):
        return base64.b64decode(b"".join(pem.split(b"\n")[1:-1]))

    def put(self, name, der):
        b = base64.b64encode(der)
        with open(self.p(name), "wb") as fh:
            fh.write(b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(b[i:i + 64] for i in range(0, len(b), 64))
                     + b"\n-----END CERTIFICATE-----\n")


class CheckDay(unittest.TestCase):
    def test_the_day_of_the_check_is_utc_today(self):
        self.assertEqual(rg._check_day(), datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))


if __name__ == "__main__":
    unittest.main()
