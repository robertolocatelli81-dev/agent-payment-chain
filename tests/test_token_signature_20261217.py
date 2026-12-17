"""SPEC 32.23 (0.21.14): the token's own signature. `-auth_level 1` looks at the certificates of the chain, not at the
digest the TSA signed the token with: on 0.21.13 a token signed over SHA-1 or MD5 under a SHA-256 chain verified, and so
did one whose digestAlgorithm names SHA-1 as sha1WithRSAEncryption (OpenSSL 3.0.22, 2026-12-17). Every caller of the
check (the register's --tsa, its recheck of the ledger, the mandate's recheck of the AP2 pack) goes through
openssl_verify."""
import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_registry as rg  # noqa: E402
from nucleo import openssl as O  # noqa: E402

OPENSSL = shutil.which("openssl")
DIGEST = "cd" * 32
EXT = ("[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
       "[ tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n")


def _tlv(tag, v):
    n = len(v)
    if n < 0x80:
        return bytes([tag, n]) + v
    k = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | k]) + n.to_bytes(k, "big") + v


def _with_digest_oid(reply, oid_hex):
    """`reply` with `oid_hex` as the digest of its first SignerInfo and of digestAlgorithms; nothing else changes"""
    def cat(els):
        return b"".join(_tlv(t, v) for t, v in els)
    kids = O._der_items(O._der_items(reply)[0][1])
    ci = O._der_items(kids[1][1])
    sd = O._der_items(O._der_items(ci[1][1])[0][1])
    si = O._der_items(O._der_items(sd[-1][1])[0][1])
    alg = _tlv(0x06, bytes.fromhex(oid_hex)) + cat(O._der_items(si[2][1])[1:])
    si[2], sd[1] = (0x30, alg), (0x31, _tlv(0x30, alg))
    sd[-1] = (0x31, _tlv(0x30, cat(si)))
    return _tlv(0x30, cat(kids[:1]) + _tlv(0x30, cat(ci[:1]) + _tlv(0xA0, _tlv(0x30, cat(sd)))))


@unittest.skipUnless(OPENSSL, "openssl not on PATH")
class TokenSignature(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = td.name
        with open(self.p("ext.cnf"), "w", encoding="utf-8") as fh:
            fh.write(EXT)
        for name, cn, ext, by in (("root", "r", "ca", None), ("tsa", "t", "tsa", "root")):
            self.run_("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.p(name + ".key"))
            self.run_("req", "-new", "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out", self.p(name + ".csr"))
            signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
            self.run_("x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", "-sha256", "-days", "2",
                      "-extfile", self.p("ext.cnf"), "-extensions", ext, "-out", self.p(name + ".crt"))
        self.run_("ts", "-query", "-digest", DIGEST, "-sha256", "-cert", "-out", self.p("q.tsq"))

    def p(self, n):
        return os.path.join(self.d, n)

    def run_(self, *a):
        subprocess.run([OPENSSL] + list(a), check=True, capture_output=True, timeout=60)

    def reply(self, md):
        c = {n: self.p(n).replace(os.sep, "/") for n in ("serial", "tsa.crt", "tsa.key")}   # openssl: \\ is an escape
        with open(self.p("serial"), "w", encoding="utf-8") as fh:
            fh.write("01\n")
        with open(self.p("tsa.cnf"), "w", encoding="utf-8") as fh:
            fh.write("[ t1 ]\nserial = %s\ncrypto_device = builtin\nsigner_cert = %s\nsigner_key = %s\n"
                     "signer_digest = %s\ndefault_policy = 1.2.3.4.1\ndigests = sha256\ness_cert_id_alg = sha256\n"
                     % (c["serial"], c["tsa.crt"], c["tsa.key"], md))
        self.run_("ts", "-reply", "-queryfile", self.p("q.tsq"), "-config", self.p("tsa.cnf"), "-section", "t1", "-out",
                  self.p("r.tsr"))
        with open(self.p("r.tsr"), "rb") as fh:
            return fh.read()

    def verify(self, der):
        gen = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)
        return rg.openssl_verify(der, DIGEST, self.p("root.crt"), gen)

    def test_only_sha2_signs_a_token(self):
        self.assertIsNone(self.verify(self.reply("sha256")))   # positive control: the same chain and TSA verify
        for md, name in (("sha1", "SHA-1"), ("md5", "MD5")):
            self.assertEqual(self.verify(self.reply(md)),
                             "the token's signature is made over %s (SignerInfo digestAlgorithm)" % name)

    def test_sha1_under_another_name(self):
        alias = _with_digest_oid(self.reply("sha1"), "2a864886f70d010105")   # sha1WithRSAEncryption
        self.assertEqual(self.verify(alias), "the token's signature is made over the algorithm 1.2.840.113549.1.1.5 "
                                             "(SignerInfo digestAlgorithm)")

    def test_a_reply_not_read_is_refused(self):
        der = self.reply("sha256")
        self.assertEqual(self.verify(der[:-1]), "the token's SignerInfo is not read")


if __name__ == "__main__":
    unittest.main()
