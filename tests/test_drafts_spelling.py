"""SPEC 24 (g): in the draft profiles of the x402 pull requests 3682 and 3220 a signature or a key in base64url has one spelling.
Documents built here, no bundle of the corpus."""
import base64
import hashlib
import unittest

import apc_drafts3 as d3
import apc_solana as sol

SEED = b"\x07" * 32


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def other_spellings(text):
    """The same bytes, written so that a lenient reader takes them too: spare bits, padding, characters of no alphabet."""
    abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    pad = "=" * (-len(text) % 4)
    out = [text[:-1] + abc[abc.index(text[-1]) + 1], text + pad, text + pad + "==", text[:9] + " !\n*" + text[9:], text + "\n", " " + text]
    for t in out:
        assert base64.urlsafe_b64decode(t + "=" * 4) == base64.urlsafe_b64decode(text + pad)
    return out


class Spelling(unittest.TestCase):
    def test_execution_evidence(self):
        key = b64u(sol.ed25519_public(SEED))

        def ee(key, change=lambda s: s, without=None):
            info = {"scheme": "x402ev/1", "canonicalization": "RFC8785", "payment": {"payer": "a", "payee": "b"}, "request": {}, "delivery": {},
                    "signer": {"keyType": "Ed25519", "publicKey": key}}
            if without == "publicKey":
                del info["signer"][without]
            j = d3._jcs(d3.evidence_body(dict(info, evidenceRef=""))).encode()
            info["evidenceRef"] = "x402ev/1:sha256:" + hashlib.sha256(j).hexdigest()
            info["signer"]["signature"] = change("base64url:" + b64u(sol.ed25519_sign(SEED, j)))
            if without == "signature":
                del info["signer"][without]
            doc = {"bundle_version": "apc-0.1", "payment_payload": {}, "settlement": {"extensions": {"execution-evidence": {"info": info}}}}
            out = d3.p3682(doc, {"checks": {}}, None, {})
            self.assertEqual(out["EE1"], "verified")
            return out["EE2"]
        bad = "failed:evidence_signature_invalid"
        self.assertEqual(ee(key), "verified")
        for i in range(6):
            self.assertEqual(ee(key, lambda s: "base64url:" + other_spellings(s[10:])[i]), bad, i)
            self.assertEqual(ee(other_spellings(key)[i]), bad, i)
        self.assertEqual((ee(key, without="publicKey"), ee(key, without="signature")), (bad, bad))
        for other in (None, 7, [key], ""):
            self.assertEqual((ee(other), ee(key, lambda s: other)), (bad, bad), other)

    def test_authority_mandate(self):
        key = b64u(sol.ed25519_public(SEED))

        def au(issuer, change=lambda s: s):
            m = {"v": "x402-mandate/1", "issuer": issuer, "subject": "s", "asset": "a", "cap": "1000000", "recipients": ["*"], "accountant": b64u(bytes(32)),
                 "purpose": "p", "notAfter": "2027-01-01T00:00:00Z", "nonce": "n"}
            sig = change(b64u(sol.ed25519_sign(SEED, b"x402-mandate/1\n" + d3._jcs(m).encode())))
            out = d3.p3220({"bundle_version": "apc-0.1", "payment_payload": {}}, {"checks": {}}, None, {"draft_artifacts": [
                {"profile": d3.P3220, "artifact": {"envelope": {"mandate": m, "alg": "Ed25519", "sig": sig}, "paymentId": "pay-001"}}]})
            return out["AU1[0]"], out.get("AU2[0]")
        bad = ("verified", "failed:mandate_signature")
        self.assertEqual(au(key), ("verified", "verified"))
        for i in range(6):
            self.assertEqual(au(key, lambda s: other_spellings(s)[i]), bad, i)
        self.assertEqual(au(other_spellings(key)[0]), bad)          # signed as such; the others are outside the mandate's own grammar
        for other in other_spellings(key)[1:]:
            self.assertEqual(au(other), ("failed:mandate_invalid:version_or_issuer", None))

    def test_bonded_verdict(self):
        """The record of PR 3868 has its signature in base64 with padding: spare bits that are not zero were read as the canonical spelling."""
        pre = '{"tx":"0xab"}'
        digest = hashlib.sha256(pre.encode()).hexdigest()
        s = base64.b64encode(sol.ed25519_sign(SEED, digest.encode())).decode()
        abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        def bv(signature):
            art = {"preimage": pre, "receipt_hash": digest, "signature": signature, "notary_fp": "f" * 16}
            out = d3.p3868({"bundle_version": "apc-0.1", "payment_payload": {}}, {"checks": {}}, {"keys": {"f" * 16: ("EdDSA", sol.ed25519_public(SEED))}},
                           {"draft_artifacts": [{"profile": d3.P3868, "artifact": art}]})
            return out["BV1[0]"], out["BV2[0]"]
        self.assertEqual((len(s), s[-2:], bv(s)), (88, "==", ("verified", "verified")))
        for other in (s[:85] + abc[abc.index(s[85]) + 1] + "==", s + "=", s[:-1], s[:-2], s + "\n", " " + s):
            self.assertEqual(bv(other), ("verified", "failed:record_signature_invalid"), other[-6:])


if __name__ == "__main__":
    unittest.main()
