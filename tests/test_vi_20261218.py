"""apc_vi.py, the Verifiable Intent v0.1 chain (SPEC 32.50). Synthetic test data. Invented; no real person, account or card.

1. The chains of the reference SDK (agent-intent/verifiable-intent 356c296, Apache-2.0), built by tools/gen_vi_vectors.py
   with the SDK itself and frozen in tests/fixtures_vi/vectors_356c296.json with the SDK's own verify_chain verdict: the
   outcome SPEC 32.50 gives for each, and where it differs from the SDK, the VI or RFC rule that decides.
2. A chain built to the letter of VI 0.1 (tools/vi_build.py): verified; then generative changes, each signed again
   downstream: an unknown member at every level, a wrong type at every leaf, duplicates, encodings (padding, characters
   outside base64url, non-canonical last character), signatures altered, keys exchanged, times, bindings, constraints
   against the L3 values. None may end in `verified` unless SPEC 32.50 says the change is ignored (then the report names it).
On the tree before this commit these tests fail (no apc_vi module).
"""
import contextlib
import copy
import hashlib
import importlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
import apc_siglib  # noqa: E402

try:
    apc_siglib.load()
    WHY = None
except apc_siglib.SiglibError as e:  # only the absent signature library skips; an absent apc_vi is a failure
    WHY = str(e)
vi = None if WHY else importlib.import_module("apc_vi")
B = None if WHY else importlib.import_module("vi_build")
VECTORS = os.path.join(ROOT, "tests", "fixtures_vi", "vectors_356c296.json")
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def run(case):
    return vi.verify(json.loads(json.dumps(case)))


def bad(rep):
    return rep["verdict"] != "verified"


def setp(path, value):
    def f(obj):
        o = obj
        for k in path[:-1]:
            o = o[k]
        o[path[-1]] = value
        return obj
    return f


def delp(path):
    def f(obj):
        o = obj
        for k in path[:-1]:
            o = o[k]
        del o[path[-1]]
        return obj
    return f


def paths(v, pre=()):
    """every (path, value) of a JSON value, the value itself first"""
    yield pre, v
    if isinstance(v, dict):
        for k, c in v.items():
            yield from paths(c, pre + (k,))
    elif isinstance(v, list):
        for i, c in enumerate(v):
            yield from paths(c, pre + (i,))


@unittest.skipIf(WHY, WHY)
class ReferenceVectors(unittest.TestCase):
    """The SDK's chains, its verdict beside ours (SPEC 32.50)."""

    @classmethod
    def setUpClass(cls):
        with open(VECTORS, encoding="utf-8") as fh:
            cls.v = json.load(fh)

    def case(self, cid, expected=None):
        c = [x for x in self.v["cases"] if x["id"] == cid][0]
        out = {"case_version": "apc-vi-1", "at": self.v["at"], "issuer_jwk": self.v["issuer_jwk"],
               "l1": c["l1"], "l2": c["l2"]}
        for k in ("l3a", "l3b", "expected"):
            if k in c:
                out[k] = c[k]
        if expected:
            out["expected"] = expected
        return c["reference"], run(out)

    def test_immediate(self):
        ref, rep = self.case("immediate", {"l2_aud": "https://agent.verifiable-intent.example",
                                           "l2_nonce": "nonce-l2-imm"})
        self.assertTrue(ref["valid"])
        self.assertEqual(rep["verdict"], "verified", rep)
        self.assertEqual(rep["mode"], "immediate")
        self.assertIn("V1 claim 'aud'", rep["ignored"])       # the SDK's L1 carries aud, outside VI 3.3: named

    def test_the_program_says_no_charge_and_prints_no_number(self):
        """SPEC 32.50 (9) and (10): the exit codes, `charge` beside `verified`, and a card or account number written where a name is."""
        c = [x for x in self.v["cases"] if x["id"] == "immediate"][0]
        case = {"case_version": "apc-vi-1", "at": self.v["at"], "issuer_jwk": self.v["issuer_jwk"], "l1": c["l1"], "l2": c["l2"],
                "expected": {"l2_aud": "https://agent.verifiable-intent.example", "l2_nonce": "nonce-l2-imm"}}

        def main(doc):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "c")
                if doc is not None:
                    with open(p, "w", encoding="utf-8") as fh:
                        json.dump(doc, fh)
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = vi.main([p])
                return rc, out.getvalue(), err.getvalue()
        rc, out, _ = main(case)
        self.assertEqual((rc, json.loads(out)["verdict"], json.loads(out)["charge"]), (0, "verified", "not_established"))
        for number in ("4000000000000002", "4000 0000 0000 0002", "4000-0000-0000-0002", "ZZ11 0000 0000 0000 01", "12345678"):
            rc, out, err = main(dict(case, **{number: 1}))
            self.assertEqual((rc, json.loads(out)["verdict"], err), (3, "refused", ""))
            self.assertNotIn(number, out)
            self.assertIn("[number]", out)
        self.assertEqual(main(None)[:2], (64, ""))
        with mock.patch.object(vi, "verify", side_effect=KeyError("4000000000000002")):
            self.assertEqual(main(case), (70, "", "apc_vi: nothing decided, an error of this program: KeyError\n"))

    def test_network_view(self):
        ref, rep = self.case("autonomous_network", {"l2_aud": "https://agent.verifiable-intent.example",
                                                    "l2_nonce": "nonce-l2-auto", "l3a_aud": "https://www.mastercard.com",
                                                    "l3a_nonce": "nonce-l3a"})
        self.assertTrue(ref["valid"])
        self.assertEqual(rep["verdict"], "verified", rep)
        self.assertIn("V3a omits _sd (REQUIRED in VI's table, read by no verifier rule)", rep["conformance"])

    def test_full_l2_shares_merchant_digests(self):
        """The SDK references the same merchant disclosure from allowed_merchants and allowed_payees: a digest met
        twice, which RFC 9901 7.1 step 4 says MUST be rejected. The SDK accepts it."""
        ref, rep = self.case("autonomous_full")
        self.assertTrue(ref["valid"])
        self.assertEqual(rep["checks"]["V2"], "failed:digest_twice")

    def test_merchant_view_without_line_items(self):
        """The SDK's L3b has no line_items: VI constraints 4.2 step 4 says the line_items constraint is violated."""
        ref, rep = self.case("autonomous_merchant")
        self.assertTrue(ref["valid"])
        self.assertEqual(rep["verdict"], "failed")
        li = [v for k, v in rep["checks"].items() if k.endswith(":mandate.checkout.line_items")]
        self.assertEqual(li, ["failed:empty_cart"])

    def test_card_id_of_the_specification_example(self):
        """VI 3.6 card_id 'card-mc-8842' beside a payment_instrument token id (VI 4.4.2): the SDK refuses, no VI rule
        compares the two."""
        ref, rep = self.case("autonomous_card_id", {"l2_aud": "https://agent.verifiable-intent.example",
                                                    "l2_nonce": "nonce-l2-auto", "l3a_aud": "https://www.mastercard.com",
                                                    "l3a_nonce": "nonce-l3a"})
        self.assertFalse(ref["valid"])
        self.assertIn("card_id", ref["errors"][0])
        self.assertEqual(rep["verdict"], "verified", rep)

    def test_letter_of_the_specification(self):
        ref, rep = self.case("spec_full")
        self.assertTrue(ref["valid"])
        self.assertEqual(rep["verdict"], "incomplete")     # VI 5.4's merchant view carries no merchant disclosure
        self.assertEqual([v for v in rep["checks"].values() if v != "verified"], ["not_evaluated:no_merchant_disclosed"])
        ref, rep = self.case("spec_full_merchant_in_view")
        self.assertTrue(ref["valid"])
        self.assertEqual(rep["verdict"], "verified", rep)

    def test_every_vector_has_an_outcome(self):
        self.assertEqual(sorted(x["id"] for x in self.v["cases"]),
                         ["autonomous_card_id", "autonomous_full", "autonomous_merchant", "autonomous_network",
                          "immediate", "spec_full", "spec_full_merchant_in_view"])


@unittest.skipIf(WHY, WHY)
class Built(unittest.TestCase):
    def test_positive(self):
        rep = run(B.build())
        self.assertEqual(rep["verdict"], "verified", rep)
        self.assertEqual((rep["ignored"], rep["conformance"]), ([], []))
        self.assertEqual(run(B.build_immediate())["verdict"], "verified")

    def check(self, hooks, want, builder=None, **kw):
        rep = run((builder or B.build)(hooks, **kw))
        if want in ("refused", "incomplete", "verified", "failed"):
            self.assertEqual(rep["verdict"], want, rep)
        else:
            self.assertIn(want, rep["checks"].values(), rep)
        return rep

    def test_header(self):
        for layer, check in (("l1", "V1"), ("l2", "V2"), ("l3a", "V3a"), ("l3b", "V3b")):
            hd = layer + "_header"
            for alg in ("none", "HS256", "ES384", "ES256K", None):
                self.check({hd: setp(("alg",), alg)}, "failed:alg_not_es256")
            self.check({hd: setp(("typ",), "JWT")}, "failed")
            self.check({hd: setp(("crit",), ["b64"])}, "failed:crit_not_understood")
            rep = self.check({hd: setp(("x-new",), 1)}, "verified")
            self.assertIn("%s header 'x-new'" % check, rep["ignored"])
            self.check({hd: setp(("kid",), 7)}, "refused")
        for layer in ("l3a", "l3b"):
            for k in ("jwk", "x5c", "x5u", "jku"):
                self.check({layer + "_header": setp((k,), B.jwk("agent"))}, "failed:key_in_l3_header")
            self.check({layer + "_header": setp(("kid",), "other")}, "failed:kid_not_the_l2_cnf_kid")
            self.check({layer + "_header": delp(("kid",))}, "refused")
        self.check({"l1_header": delp(("kid",))}, "refused")
        self.check({"l1_header": setp(("kid",), "k2")}, "failed:issuer_key_kid_not_the_header_kid")

    def test_duplicate_members_and_encodings(self):
        for layer in ("l1", "l2", "l3a", "l3b"):
            self.check({layer + "_header_text": lambda t: t[:-1] + ',"alg":"ES256"}'}, "refused")
            self.check({layer + "_payload_text": lambda t: t[:-1] + ',"nonce":"x","nonce":"y"}'}, "refused")
            self.check({layer + "_payload_text": lambda t: t + " "}, "verified")   # the bytes signed are the bytes read
            for seg in ("_h64", "_p64", "_s64"):
                self.check({layer + seg: lambda s: s + "="}, "refused")
                self.check({layer + seg: lambda s: s.replace("-", "+").replace("_", "/") if ("-" in s or "_" in s)
                            else s[:-1] + "+"}, "refused")
            # non-canonical last character: the same bytes, other padding bits (len % 4 == 2 or 3)
            def noncanon(s):
                alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                assert len(s) % 4 == 2                 # 64 bytes: 86 characters, 4 padding bits in the last one
                return s[:-1] + alpha[alpha.index(s[-1]) ^ 1]
            self.check({layer + "_s64": noncanon}, "refused")
        self.check({"l1_text": lambda t: t[:-1]}, "refused")
        self.check({"l1_text": lambda t: t + "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"}, "refused")
        self.check({"l2_text": lambda t: t + "~"}, "refused")
        self.check({"l2_text": lambda t: t.replace("~", "~~", 1)}, "refused")

    def test_signatures_and_keys(self):
        for layer, check in (("l1", "V1"), ("l2", "V2"), ("l3a", "V3a"), ("l3b", "V3b")):
            for i in (0, 31, 32, 63):
                self.check({layer + "_sig": lambda s, i=i: s[:i] + bytes([s[i] ^ 1]) + s[i + 1:]},
                           "failed:signature_invalid")
            self.check({layer + "_sig": lambda s: s[:63]}, "failed:signature_invalid")
            self.check({layer + "_sig": lambda s: s[:32] + (0).to_bytes(32, "big")}, "failed:signature_invalid")
            self.check({layer + "_sig": lambda s: P256_N.to_bytes(32, "big") + s[32:]}, "failed:signature_invalid")
            # (r, n - s) is a valid ECDSA signature too: no low-s rule in RFC 7518 3.4 (SPEC 32.50 (3) step 3)
            self.check({layer + "_sig": lambda s: s[:32] + (P256_N - int.from_bytes(s[32:], "big")).to_bytes(32, "big")},
                       "verified")
            other = {"l1": "user", "l2": "agent", "l3a": "user", "l3b": "issuer"}[layer]
            self.check({layer + "_key": lambda k, o=other: o}, "failed:signature_invalid")

    def test_claims(self):
        req = {"l1": ("iss", "sub", "iat", "exp", "vct", "cnf", "pan_last_four", "scheme"),
               "l2": ("nonce", "aud", "iat", "exp", "sd_hash", "delegate_payload"),
               "l3a": ("nonce", "aud", "iat", "exp", "sd_hash", "delegate_payload"),
               "l3b": ("nonce", "aud", "iat", "exp", "sd_hash", "delegate_payload")}
        for layer, names in req.items():
            pl = layer + "_payload"
            for k in names:
                self.check({pl: delp((k,))}, "refused")
            for k in ("iat", "exp"):
                for v in ("1797580800", True, 1797580800.0, None, -1):
                    self.check({pl: setp((k,), v)}, "refused")
            self.check({pl: setp(("exp",), B.AT - 301)}, "failed:expired")
            self.check({pl: setp(("iat",), B.AT + 301)}, "failed:iat_in_the_future")
            self.check({pl: setp(("_sd_alg",), "sha-512")}, "failed:sd_alg_not_sha256")
            rep = self.check({pl: delp(("_sd_alg",))}, "verified")
            self.assertTrue(rep["conformance"])
            rep = self.check({pl: setp(("x_unknown",), {"a": 1})}, "verified")
            self.assertTrue(any("x_unknown" in x for x in rep["ignored"]))
        self.check({"l1_payload": setp(("sd_hash",), "x")}, "failed:sd_hash_in_l1")
        self.check({"l1_payload": setp(("vct",), "https://other.example/card")}, "failed:vct_not_accepted")
        self.check({"l1_payload": setp(("iss",), "not a uri")}, "refused")
        self.check({"l1_payload": setp(("pan_last_four",), "12a4")}, "refused")
        self.check({"l1_payload": setp(("cnf", "jwk", "d"), "AA")}, "refused")
        self.check({"l1_payload": setp(("cnf", "jku"), "https://x")}, "refused")
        self.check({"l2_payload": setp(("sd_hash",), "A" * 43)}, "failed:sd_hash_not_the_l1_presentation")
        self.check({"l2_payload": setp(("exp",), B.AT + 86401)}, "failed:l2_exp_after_l1_exp")
        self.check({"l2_payload": setp(("delegate_payload",), [])}, "failed:array_disclosure_only_in_sd")
        self.check({"l2_payload": setp(("delegate_payload",), []), "l2_discs": lambda d: []},
                   "failed:no_mandate_disclosed")
        for layer in ("l3a", "l3b"):
            pl = layer + "_payload"
            self.check({pl: setp(("cnf",), {"jwk": B.jwk("agent")})}, "failed:cnf_in_l3")
            self.check({pl: setp(("nonce",), "nonce-l2")}, "failed:nonce_equal_to_the_l2_nonce")
            self.check({pl: setp(("exp",), B.AT - 10 + 3601)}, "failed:exp_more_than_one_hour_after_iat")
            rep = self.check({pl: setp(("exp",), B.AT - 10 + 301)}, "verified")
            self.assertTrue(rep["conformance"])
            self.check({pl: setp(("sd_hash",), "A" * 43)}, "failed:sd_hash_not_the_l2_view")

    def test_disclosures(self):
        dup = lambda d: d + d[-1:]                                     # noqa: E731
        self.check({"l2_discs": dup}, "failed:duplicate_disclosure")
        self.check({"l3a_discs": dup}, "failed:duplicate_disclosure")
        extra = B.b64u(json.dumps(["salt", "x"]).encode())
        for layer in ("l1", "l2", "l3a", "l3b"):
            self.check({layer + "_discs": lambda d: d + [extra]}, "failed:unreferenced_disclosure")
        for arr in (["s", "a", 1, 2], ["s"], [1, "v"], ["s", 1, 2], ["s", "_sd", 1], ["s", "...", 1],
                    ["s", "_sd_alg", "sha-256"], {"s": 1}, "s"):
            d = B.b64u(json.dumps(arr).encode())
            self.check({"l2_discs": lambda x, d=d: x + [d]}, "refused")
        # the SDK's pattern: the payees' allowlist references the merchant disclosure of allowed_merchants (the
        # builder's salts follow a counter: a fresh builder writes the same first merchant disclosure again)
        b = B.Builder()
        b.disc("user@example.com", "email")
        shared = {"...": B.digest(b.disc(dict(B.MERCHANTS[0])))}
        self.check({"pa_mandate": setp(("constraints", 1, "allowed", 0), shared)}, "failed:digest_twice")
        # a 2-member disclosure referenced only from _sd
        def only_sd(p):
            p["delegate_payload"] = p["delegate_payload"][:1]
            return p
        self.check({"l2_payload": only_sd}, "failed:array_disclosure_only_in_sd")
        self.check({"l3a_payload": lambda p: (p.__setitem__("_sd", p["_sd"] + p["_sd"][:1]), p)[1]},
                   "failed:digest_twice")
        self.check({"l2_payload": lambda p: (p["delegate_payload"].append(p["delegate_payload"][0]), p)[1]},
                   "failed:digest_twice")
        self.check({"pa_mandate": setp(("_sd_alg",), "sha-256")}, "refused")
        # in a constraint, where unknown members are kept and named, _sd_alg is still refused (RFC 9901 4.1.1)
        self.check({"pa_mandate": setp(("constraints", 0, "_sd_alg"), "sha-256")}, "refused")
        # a 3-element (object) disclosure referenced as an array element (RFC 9901 7.1 3.c.ii.1)
        self.check({"l1_payload": lambda p: (p.__setitem__("x_list", [{"...": p["_sd"][0]}]), p)[1]},
                   "failed:object_disclosure_as_array_element")
        # a 2-element disclosure in an _sd below the top level of L2, also referenced as an element: VI's index
        # is accepted at the top only (SPEC 32.50 (3).5a)
        self.check({"pa_mandate": lambda m: (m.__setitem__("_sd", [m["constraints"][1]["allowed"][0]["..."]]), m)[1]},
                   "failed:array_disclosure_in_sd")
        # and in the top _sd of L1, where VI's index does not apply
        two = B.b64u(json.dumps(["salt-two", "v"]).encode())
        self.check({"l1_payload": lambda p: (p.update(x_list=[{"...": B.digest(two)}], _sd=p["_sd"] + [B.digest(two)]),
                                             p)[1], "l1_discs": lambda d: d + [two]}, "failed:array_disclosure_in_sd")
        self.check({"l1_payload": lambda p: (p.update(x_list=[{"...": B.digest(two)}]), p)[1],
                    "l1_discs": lambda d: d + [two]}, "verified")             # the same disclosure as an element only
        # a disclosed claim whose name is also a plain claim of the same object (RFC 9901 7.1 3.c.ii.3)
        self.check({"l1_payload": setp(("email",), "plain@example.com")}, "failed:disclosed_claim_already_present")
        self.check({"pa_mandate": setp(("...",), "x")}, "refused")
        self.check({"l2_payload": setp(("delegate_payload",), [{"vct": "mandate.payment.1"}])}, "refused")
        self.check({"l2_payload": lambda p: (p["delegate_payload"][0].__setitem__("x", 1), p)[1]}, "refused")
        self.check({"l2_payload": setp(("_sd",), "x")}, "refused")
        self.check({"l2_payload": setp(("_sd",), [1])}, "refused")

    def test_unknown_member_at_every_level(self):
        for hook in ("co_mandate", "pa_mandate", "fpa", "fco"):
            seen = []
            B.build({hook: lambda m: (seen.append(copy.deepcopy(m)), m)[1]})
            for path, v in paths(seen[0]):
                if not isinstance(v, dict) or "..." in v:
                    continue
                rep = run(B.build({hook: setp(path + ("zz_new",), 1)}))
                in_constraint = len(path) == 2 and path[0] == "constraints"
                in_line_item = len(path) == 2 and path[0] == "line_items"
                if in_constraint or in_line_item:       # VI constraints 3.2 / VI 5.5 (open items): kept, named
                    self.assertEqual(rep["verdict"], "verified", (hook, path, rep))
                    self.assertTrue(any("zz_new" in x for x in rep["ignored"]))
                else:
                    self.assertTrue(bad(rep), (hook, path, rep))

    def test_wrong_type_at_every_leaf(self):
        for hook in ("co_mandate", "pa_mandate", "fpa", "fco"):
            seen = []
            B.build({hook: lambda m: (seen.append(copy.deepcopy(m)), m)[1]})
            n = 0
            for path, v in paths(seen[0]):
                if not path or isinstance(v, (dict, list)):
                    continue
                if path[-1] in ("prompt_summary", "description"):
                    alts = (None, 1, True, [], {}, "")
                else:
                    alts = (None, 1.5, True, [], {}, "", "x" if not isinstance(v, str) else 7)
                for alt in alts:
                    if type(alt) is type(v) and alt == v:
                        continue
                    rep = run(B.build({hook: setp(path, alt)}))
                    self.assertTrue(bad(rep), (hook, path, alt, rep))
                    n += 1
            self.assertGreater(n, 20)

    def test_mandates_and_constraints(self):
        self.check({"pa_mandate": setp(("vct",), "mandate.payment.open.2")}, "failed:mandate_vct_not_recognized:mandate.payment.open.2")
        self.check({"pa_mandate": setp(("cnf", "jwk"), B.jwk("user", "agent-key-1"))}, "failed:cnf_jwk_differs_between_mandates")
        self.check({"pa_mandate": delp(("cnf", "jwk", "kid"))}, "refused")
        self.check({"co_mandate": delp(("cnf", "jwk", "kid"))}, "refused")
        self.check({"pa_mandate": setp(("constraints", 2, "conditional_transaction_id"), "A" * 43)},
                   "failed:orphan_payment_mandate")
        self.check({"pa_mandate": setp(("constraints", 2, "type"), "com.example.custom")},
                   "failed:unknown_constraint_type_in_open_mandate:com.example.custom")
        self.check({"pa_mandate": lambda m: (m["constraints"].append(
            {"type": "mandate.checkout.line_items", "items": []}), m)[1]}, "failed:constraint_in_the_wrong_mandate:mandate.checkout.line_items")
        rep = run(B.build({"payees": lambda p: [], "pa_mandate": setp(("constraints", 1, "allowed"), [])}))
        self.assertTrue(rep["checks"]["V2"].startswith("failed:empty_allowlist:"), rep)
        rep = run(B.build({"items": lambda i: [], "co_mandate": setp(("constraints", 1, "items"), [])}))
        self.assertTrue(rep["checks"]["V2"].startswith("failed:empty_allowlist:"), rep)
        self.check({"pa_mandate": setp(("constraints",), [])}, "failed")
        self.check({"pa_mandate": lambda m: (m["constraints"].append(m["constraints"][2]), m)[1]},
                   "failed:payment_mandate_without_one_reference")
        self.check({"pa_mandate": setp(("constraints", 0, "min"), 50000)}, "failed")
        self.check({"co_mandate": setp(("constraints", 1, "match_mode"), "loose")}, "failed")

    def test_values_against_constraints(self):
        self.check({"fpa": setp(("payment_amount", "amount"), 40001)}, "failed:amount_above_max")
        self.check({"fpa": setp(("payment_amount", "amount"), 9999)}, "failed:amount_below_min")
        self.check({"fpa": setp(("payment_amount", "currency"), "EUR")}, "failed:currency_mismatch")
        self.check({"fpa": setp(("payee",), {"id": "merchant-uuid-9", "name": "X", "website": "https://x"})},
                   "failed:payee_not_allowed")
        tw = {"name": "Tennis Warehouse", "website": "https://tennis-warehouse.com"}
        self.check({"fpa": setp(("payee",), tw)}, "verified")       # by name and website when one side has no id
        self.check({"fpa": setp(("payee",), dict(tw, website="https://tennis-warehouse.com/"))},
                   "failed:payee_not_allowed")       # exact comparison, VI constraints 7.3
        # Babolat is allowed in L2 but not disclosed to the network: only disclosed payees count (4.3 steps 2-5)
        self.check({"fpa": setp(("payee",), {"name": "Babolat", "website": "https://babolat.com"})},
                   "failed:payee_not_allowed")
        self.check({"fpa": setp(("payment_instrument", "id"), "other")}, "failed:payment_instrument_not_the_l2_one")
        self.check({"fpa": setp(("transaction_id",), "A" * 43)}, "failed:transaction_id_not_the_checkout_hash")
        self.check({"fco": setp(("checkout_hash",), "A" * 43)}, "failed:checkout_hash_not_the_checkout_jwt")
        self.check({"fco": setp(("line_items",), [{"id": "XYZ", "quantity": 1}])},
                   "not_evaluated:acceptable_item_not_disclosed")      # HEA23102 is not in the merchant's view
        self.check({"items": lambda i: i[:1], "fco": setp(("line_items",), [{"id": "XYZ", "quantity": 1}])},
                   "failed:item_not_acceptable")
        self.check({"fco": setp(("line_items",), [{"id": "BAB86345", "quantity": 2}])}, "failed:item_quantity_above_limit")
        self.check({"fco": setp(("line_items",), [])}, "failed:empty_cart")
        self.check({"fco": delp(("line_items",))}, "failed:empty_cart")
        self.check({"fco": setp(("line_items",), [{"sku": "BAB86345", "quantity": 1}])}, "verified")
        self.check({"fco": setp(("line_items",), [{"id": "line-1", "item": {"id": "BAB86345", "title": "t"}, "quantity": 1}])}, "verified")      # VI constraints 4.2 step 5a
        self.check({"items": lambda i: i[:1], "fco": setp(("line_items",), [{"id": "BAB86345", "item": {"id": "XYZ", "title": "t"}, "quantity": 1}])}, "failed:item_not_acceptable")
        self.check({"checkout_jwt_payload": setp(("merchant", "id"), "merchant-uuid-2")}, "failed:merchant_not_allowed")
        rep = self.check({"checkout_jwt_payload": delp(("merchant",))}, "not_evaluated:checkout_jwt_names_no_merchant")
        self.assertTrue(rep["conformance"])
        self.check({"co_mandate": setp(("constraints", 1, "match_mode"), "exact")}, "verified")
        self.check({"items": lambda i: [], "co_mandate": setp(("constraints", 1, "items", 0, "acceptable_items"), [])},
                   "verified")                         # an empty acceptable_items is a wildcard (4.2 step 5a)
        self.check({"co_mandate": setp(("constraints", 1, "items", 0, "acceptable_items"), [])},
                   "failed:array_disclosure_only_in_sd")     # the item disclosures left without their reference

    def test_budget_recurrence_spend(self):
        def add(c):
            return lambda m: (m["constraints"].append(c), m)[1]
        budget = {"type": "mandate.payment.budget", "currency": "USD", "max": 50000}
        self.check({"pa_mandate": add(budget)}, "not_evaluated:budget_needs_spend_state")
        self.check({"pa_mandate": add(budget), "case": setp(("spend",), {"cumulative_spent": 30000,
                                                                       "occurrence_count": 1})}, "failed:budget_exceeded")
        self.check({"pa_mandate": add(budget), "case": setp(("spend",), {"cumulative_spent": 0,
                                                                       "occurrence_count": 0})}, "verified")
        rec = {"type": "mandate.payment.agent_recurrence", "frequency": "ON_DEMAND", "start_date": "2026-12-01",
               "end_date": "2026-12-31", "max_occurrences": 2}
        self.check({"pa_mandate": add(rec)}, "failed:agent_recurrence_without_amount_range_and_budget")
        both = lambda m: (m["constraints"].extend([budget, rec]), m)[1]       # noqa: E731
        sp = {"cumulative_spent": 0, "occurrence_count": 2}
        self.check({"pa_mandate": both, "case": setp(("spend",), sp)}, "failed:max_occurrences_reached")
        self.check({"pa_mandate": both, "case": setp(("spend",), dict(sp, occurrence_count=1))}, "verified")
        self.check({"pa_mandate": both}, "not_evaluated:recurrence_needs_spend_state")
        late = dict(rec, start_date="2027-01-01", end_date="2027-01-31")
        self.check({"pa_mandate": lambda m: (m["constraints"].extend([budget, late]), m)[1]},
                   "failed:agent_recurrence_outside_its_period")
        self.check({"pa_mandate": add(dict(rec, end_date="2026-02-30"))}, "failed")
        self.check({"pa_mandate": add({"type": "mandate.payment.recurrence", "frequency": "MNTH",
                                       "start_date": "2026-12-01"})}, "not_evaluated:merchant_recurrence_metadata_not_defined")
        self.check({"pa_mandate": add({"type": "mandate.payment.recurrence", "frequency": "ON_DEMAND",
                                       "start_date": "2026-12-01"})}, "failed")

    def test_case_grammar_and_x402(self):
        for path in ((), ("expected",), ("l3a",), ("issuer_jwk",)):
            self.check({"case": setp(path + ("zz",), 1)}, "refused")
        self.check({"case": setp(("issuer_jwk", "d"), "AA")}, "refused")
        self.assertEqual(run(B.build({"case": setp(("case_version",), "apc-vi-proto-2")}))["verdict"], "unsupported")
        self.check({"case": setp(("at",), -1)}, "refused")
        self.check({"case": setp(("expected", "l3a_nonce"), "other")}, "failed:nonce_mismatch")
        self.check({"case": setp(("expected", "l2_aud"), "https://other")}, "failed:aud_mismatch")
        self.check({"case": setp(("issuer_jwk",), B.jwk("user", "issuer-key-1"))}, "failed:signature_invalid")
        self.check({"case": setp(("l3a", "l2_view"), None)}, "refused")
        base = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
        self.check({"case": setp(("x402",), {"network": "eip155:8453", "asset": base, "amount": "279990000"})},
                   "not_evaluated:vi_payee_names_no_address")
        rep = run(B.build({"case": setp(("x402",), {"network": "eip155:8453", "asset": base, "amount": "279990000"})}))
        self.assertEqual(rep["checks"]["V5.amount"], "verified")
        self.check({"case": setp(("x402",), {"network": "eip155:8453", "asset": base, "amount": "279990001"})},
                   "failed:value_not_the_mandate_amount")
        self.check({"case": setp(("x402",), {"network": "eip155:1", "asset": base, "amount": "1"})},
                   "not_evaluated:asset_currency_unknown")
        self.check({"case": setp(("x402",), {"network": "eip155:8453", "asset": base, "amount": "01"})}, "refused")
        rep = run(B.build_immediate({"case": setp(("x402",), {"network": "eip155:8453", "asset": base,
                                                               "amount": "279990000"})}))
        self.assertEqual(rep["checks"]["V5.amount"], "verified")

    def test_views_and_immediate(self):
        # the payee disclosure without the payment mandate that references it: referenced only by VI's _sd index
        self.check({"view_a_discs": lambda d: d[1:]}, "failed:array_disclosure_only_in_sd")
        self.check({"view_b_discs": lambda d: d[1:]}, "failed:array_disclosure_only_in_sd")
        self.check({"view_a_discs": lambda d: []}, "failed:no_mandate_disclosed")
        self.check({"case": lambda c: (c["l3a"].__setitem__("l2_view", c["l3b"]["l2_view"]), c)[1]},
                   "failed:view_does_not_disclose_one_payment_mandate")
        self.check({"case": lambda c: (c["l3b"].__setitem__("l2_view", c["l3a"]["l2_view"]), c)[1]},
                   "failed:view_does_not_disclose_one_checkout_mandate")
        self.check({"case": lambda c: (c["l3a"].__setitem__("l2_view", B.build_immediate()["l2"]), c)[1]},
                   "failed")
        rep = run(B.build(l3b_of_second_pair=True))
        self.assertEqual(rep["checks"]["V3"], "failed:l3a_and_l3b_of_different_pairs", rep)
        # an L3a (view and token, consistent with each other) taken from another L2 by the same user and agent
        other = B.build({"l2_payload": setp(("nonce",), "nonce-l2-other")})
        self.check({"case": setp(("l3a",), other["l3a"])}, "failed:view_not_of_this_l2")
        rep = run(B.build({"case": lambda c: (c.pop("l3b"), c)[1]}))
        self.assertEqual(rep["verdict"], "incomplete")
        self.assertIn("not_evaluated:no_l3_for_this_mandate", rep["checks"].values())
        imm = B.build_immediate
        self.check({"pa_mandate": setp(("transaction_id",), "A" * 43)}, "failed:orphan_payment_mandate", imm)
        self.check({"co_mandate": setp(("checkout_hash",), "A" * 43)}, "failed:checkout_hash_not_the_checkout_jwt", imm)
        self.check({"pa_mandate": setp(("cnf",), {"jwk": B.jwk("agent", "a")})}, "refused", imm)
        self.check({"pa_mandate": setp(("vct",), "mandate.payment.open.1")}, "refused", imm)   # closed members
        final = {"vct": "mandate.payment.1", "payment_instrument": dict(B.INSTRUMENT), "payee": dict(B.MERCHANTS[0]),
                 "payment_amount": {"currency": "USD", "amount": 1}, "transaction_id": "A" * 43}
        self.check({"payees": lambda p: [], "pa_mandate": lambda m: final}, "failed:open_and_final_mandates_mixed")
        self.check({"l2_header": setp(("typ",), "kb-sd-jwt+kb")}, "failed", imm)
        self.check({"l2_payload": setp(("exp",), B.AT + 1200)}, "verified", imm)

    def test_hostile_input_never_raises(self):
        """random edits of every presentation and of the case: a report, never a traceback, never `verified`"""
        import random
        rnd = random.Random(20261218)
        good = B.build()
        alphabet = "AZaz09-_.~=+/ \u00e9{}\"[]:,"
        n = 0
        for _ in range(400):
            case = copy.deepcopy(good)
            where = rnd.choice([("l1",), ("l2",), ("l3a", "token"), ("l3a", "l2_view"), ("l3b", "token"),
                                ("l3b", "l2_view")])
            o = case
            for k in where[:-1]:
                o = o[k]
            t = o[where[-1]]
            i = rnd.randrange(len(t))
            op = rnd.randrange(3)
            t2 = (t[:i] + rnd.choice(alphabet) + t[i + 1:] if op == 0 else t[:i] + t[i + 1:] if op == 1
                  else t[:i] + rnd.choice(alphabet) + t[i:])
            if t2 == t:
                continue
            o[where[-1]] = t2
            rep = run(case)
            self.assertIn(rep["verdict"], ("refused", "failed", "incomplete"), (where, i, op))
            n += 1
        self.assertGreater(n, 350)

    def test_nesting_through_disclosures(self):
        """a chain of disclosures each holding the next: refused past 128 levels, never a RecursionError"""
        def deep(depth):
            def f(m):
                b = B.Builder({})
                inner = "leaf"
                discs = []
                for _ in range(depth):
                    d = b.disc(inner)
                    discs.append(d)
                    inner = [{"...": B.digest(d)}]
                m["prompt_summary"] = inner
                deep.discs = discs
                return m
            return f
        for depth, want in ((5, "refused"), (400, "refused"), (3000, "refused")):
            rep = run(B.build({"co_mandate": deep(depth), "l2_discs": lambda d: d + deep.discs}))
            self.assertEqual(rep["verdict"], want, rep.get("reason"))
        self.assertIn("nested deeper", run(B.build({"co_mandate": deep(400),
                                                    "l2_discs": lambda d: d + deep.discs}))["reason"])

    def test_vectors_file_is_the_one_measured(self):
        with open(VECTORS, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), VECTORS_SHA256)


VECTORS_SHA256 = "0fd75b4075530460a4861321a997d8a79a34888d5edb88366963cb6dc85efb0b"

if __name__ == "__main__":
    unittest.main()
