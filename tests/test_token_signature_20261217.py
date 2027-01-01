"""SPEC 32.23 (0.21.14): the token's own signature. `-auth_level 1` looks at the certificates of the chain, not at the
digest the TSA signed the token with: on 0.21.13 a token signed over SHA-1 or MD5 under a SHA-256 chain verified, and so
did one whose digestAlgorithm names SHA-1 as sha1WithRSAEncryption (OpenSSL 3.0.22, 2026-12-17). Every caller of the
check (the register's --tsa, its recheck of the ledger, the mandate's recheck of the AP2 pack) goes through
openssl_verify."""
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_registry as rg  # noqa: E402
from nucleo import openssl as O, rfc3161  # noqa: E402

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
        out = self.p("r_%s.tsr" % md)   # a name of its own: a reply that openssl did not write is not the one before
        self.run_("ts", "-reply", "-queryfile", self.p("q.tsq"), "-config", self.p("tsa.cnf"), "-section", "t1", "-out", out)
        with open(out, "rb") as fh:
            return fh.read()

    def verify(self, der):
        gen = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)
        return rg.openssl_verify(der, DIGEST, self.p("root.crt"), gen)

    def test_only_sha2_signs_a_token(self):
        self.assertIsNone(self.verify(self.reply("sha256")))   # positive control: the same chain and TSA verify
        for md, name, oid in (("sha1", "SHA-1", "2b0e03021a"), ("md5", "MD5", "2a864886f70d0205")):
            der = self.reply(md)
            # on 2026-12-17 the Windows runners (OpenSSL 4.1.0) gave None below. Where the token openssl made does not
            # name the digest asked for there is nothing to refuse: the name alone is in the next test, on every openssl
            if O._der_items(self.signer_info(der)[2][1])[0] != (0x06, bytes.fromhex(oid)):
                self.skipTest("openssl here did not sign the token over %s" % name)
            self.assertEqual(self.verify(der), "the token's signature is made over %s (SignerInfo digestAlgorithm)" % name)

    def signer_info(self, reply):
        sd = O._der_items(O._der_items(O._der_items(O._der_items(reply)[0][1])[1][1])[1][1])[0][1]
        return O._der_items(O._der_items(O._der_items(sd)[-1][1])[0][1])

    def test_sha1_and_md5_named_in_a_token_openssl_did_not_sign(self):
        """the same answer where openssl does not sign over SHA-1 or MD5: the name alone, in a SHA-256 token"""
        der = self.reply("sha256")
        for oid, name in (("2b0e03021a", "SHA-1"), ("2a864886f70d0205", "MD5")):
            self.assertEqual(self.verify(_with_digest_oid(der, oid)),
                             "the token's signature is made over %s (SignerInfo digestAlgorithm)" % name)

    def test_sha1_under_another_name(self):
        alias = _with_digest_oid(self.reply("sha1"), "2a864886f70d010105")   # sha1WithRSAEncryption
        self.assertEqual(self.verify(alias), "the token's signature is made over the algorithm 1.2.840.113549.1.1.5 "
                                             "(SignerInfo digestAlgorithm)")

    def test_a_reply_not_read_is_refused(self):
        der = self.reply("sha256")
        self.assertEqual(self.verify(der[:-1]), "the token's SignerInfo is not read")

    def carrying(self, der, more):
        """`der` with these bytes after the certificates of its token, a list that no signature covers"""
        def cat(els):
            return b"".join(_tlv(t, v) for t, v in els)
        kids = O._der_items(O._der_items(der)[0][1])
        ci = O._der_items(kids[1][1])
        sd = [(t, v + (more if t == 0xA0 else b"")) for t, v in O._der_items(O._der_items(ci[1][1])[0][1])]
        return _tlv(0x30, cat(kids[:1]) + _tlv(0x30, cat(ci[:1]) + _tlv(0xA0, _tlv(0x30, cat(sd)))))

    def test_a_certificate_that_the_check_does_not_need(self):
        """SPEC 32.67: well formed it changes nothing, whatever its key; malformed it is refused, alone and beside another"""
        self.run_("req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", self.p("weak.key"), "-subj", "/CN=weak", "-days", "2", "-outform", "DER", "-out", self.p("weak.der"))
        self.run_("x509", "-in", self.p("root.crt"), "-outform", "DER", "-out", self.p("root.der"))
        good = {}
        for name in ("weak", "root"):
            with open(self.p(name + ".der"), "rb") as fh:
                good[name] = fh.read()
        der = self.reply("sha256")
        self.assertEqual(self.carrying(der, b""), der)
        for more in (*good.values(), good["weak"] * 2, good["weak"] + good["root"], b"\xa2\x02\x05\x00"):     # the last: an attribute certificate may be there (RFC 5652 10.2.2)
            self.assertIsNone(self.verify(self.carrying(der, more)))
        bad = {"NULL": b"\x05\x00", "empty": b"\x30\x00"}
        for name, cert in good.items():
            tbs, algorithm, signature = O._der_items(O._der_items(cert)[0][1])
            fields = O._der_items(tbs[1])

            def made(change, end=b"", members=fields, rest=(algorithm, signature)):
                return _tlv(0x30, _tlv(0x30, b"".join(_tlv(*change.get(i, f)) for i, f in enumerate(members))) + b"".join(_tlv(*x) for x in rest) + end)
            self.assertEqual(made({}), cert)
            bad.update({(name, "a member too many"): made({}, end=b"\x05\x00"), (name, "no dates"): made({4: (0x30, b"")}), (name, "no serial number"): made({1: (2, b"")}), (name, "a SET"): b"\x31" + cert[1:]})
        for name, cert in bad.items():
            for beside in (b"", good["weak"], good["root"], bad["weak", "no dates"]):
                for more in {cert + beside, beside + cert}:
                    self.assertIsNotNone(self.verify(self.carrying(der, more)), name)
        for name in ("NULL", ("weak", "no dates"), ("weak", "a SET")):         # openssl is not given these: nobody read them
            self.assertEqual(self.verify(self.carrying(der, bad[name])), rg.MALFORMED, name)
        for n in range(0, len(good["weak"]) * 8, 211):                          # one bit of it: refused exactly when openssl does not read the token
            gone = bytearray(good["weak"])
            gone[n >> 3] ^= 1 << (n & 7)
            x = self.carrying(der, bytes(gone))
            with open(self.p("x.der"), "wb") as fh:
                fh.write(rfc3161.token_of(x))
            read = subprocess.run([OPENSSL, "cms", "-cmsout", "-noout", "-inform", "DER", "-in", self.p("x.der")], capture_output=True, timeout=60).returncode == 0
            self.assertEqual(self.verify(x) is None, read, n)

    def test_a_token_openssl_could_not_open_is_not_refused(self):
        """SPEC 32.67: `openssl cms` is exit 2 also when it cannot open its file"""
        der, real, seen = self.reply("sha256"), rg._run_openssl, []

        def run(*args):
            if "-cmsout" in args:
                seen.append(args)
                args = (*args[:-1], self.p("no such file"))
            return real(*args)
        with mock.patch.object(rg, "_run_openssl", run), self.assertRaises(rg.NotRun):
            self.verify(der)
        self.assertEqual(len(seen), 1)
        self.assertIsNone(self.verify(der))


class CopyOfTheCore(unittest.TestCase):
    def test_nucleo_is_the_copy_its_manifest_names(self):
        """the check above is nucleo/openssl.py: a line changed in the copy changes the answer and no other test here
        reads, say, the second SignerInfo; the manifest written by nucleo_sync.py names every file by its SHA-256"""
        d = os.path.dirname(os.path.abspath(O.__file__))
        with open(os.path.join(d, "NUCLEO_MANIFEST.json"), encoding="utf-8") as fh:
            man = json.load(fh)
        self.assertEqual(man["nucleo_version"], "0.11.2")
        here = sorted(n for n in os.listdir(d) if n not in ("NUCLEO_MANIFEST.json", "__pycache__"))
        self.assertEqual(here, sorted(man["files"]))
        for name, want in man["files"].items():
            with open(os.path.join(d, name), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), want, name)


if __name__ == "__main__":
    unittest.main()
