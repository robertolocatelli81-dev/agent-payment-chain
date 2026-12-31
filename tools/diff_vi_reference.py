"""Differential of apc_vi.py (SPEC 32.51) against the reference verifier of Verifiable Intent (agent-intent/verifiable-intent
356c296, src/verifiable_intent/verification/chain.py verify_chain and constraint_checker.check_constraints; Apache-2.0).
The same chains, built by tools/vi_build.py with one change each, go to both; one line per case.

    python3 tools/diff_vi_reference.py VI_CLONE      (the reference needs Python >= 3.10 and `cryptography`)

Columns: case, the reference's verify_chain (accept/reject and its first error), its check_constraints on the L3a
payment mandate against the L2 payment constraints (the fulfillment its examples build), apc_vi's verdict and the
first check that is not verified. `chain` for apc = no refusal and no failed check outside V4/V5 (the reference's
verify_chain does not read constraints).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
VI = sys.argv[1]
sys.path.insert(0, os.path.join(VI, "src"))
import time  # noqa: E402

import apc_vi  # noqa: E402
import vi_build as B  # noqa: E402
from verifiable_intent.crypto.sd_jwt import decode_sd_jwt, resolve_disclosures  # noqa: E402
from verifiable_intent.crypto.signing import jwk_to_public_key  # noqa: E402
import verifiable_intent.verification.chain as chain  # noqa: E402
from verifiable_intent.verification.constraint_checker import StrictnessMode, check_constraints  # noqa: E402

time.time = lambda: B.AT


def setp(path, value):
    def f(o):
        x = o
        for k in path[:-1]:
            x = x[k]
        x[path[-1]] = value
        return o
    return f


def delp(path):
    def f(o):
        x = o
        for k in path[:-1]:
            x = x[k]
        del x[path[-1]]
        return o
    return f


def junk(s):
    return s[:5] + "$" + s[5:]


CASES = [
    ("baseline", {}),
    ("header member unknown (L3a)", {"l3a_header": setp(("x-new",), 1)}),
    ("crit in L3a header", {"l3a_header": setp(("crit",), ["b64"])}),
    ("alg none (L2)", {"l2_header": setp(("alg",), "none")}),
    ("whitespace in L3a payload (the signed bytes)", {"l3a_payload_text": lambda t: t.replace(",", ", ", 1)}),
    ("whitespace in L1 payload", {"l1_payload_text": lambda t: t.replace(",", ", ", 1)}),
    ("non-ASCII claim value in L1 (UTF-8 bytes signed)", {"l1_payload": setp(("sub",), "utente-è")}),
    ("padding '=' on the L3a signature", {"l3a_s64": lambda s: s + "=="}),
    ("padding '=' on the L1 payload", {"l1_p64": lambda s: s + "=="}),
    ("character outside base64url in the L3a payload", {"l3a_p64": junk}),
    ("character outside base64url in the L1 header", {"l1_h64": junk}),
    ("four characters outside base64url in the L3a signature", {"l3a_s64": lambda s: s[:8] + "$*!$" + s[8:]}),
    ("four characters outside base64url in the L3a payload", {"l3a_p64": lambda s: s[:8] + "$*!$" + s[8:]}),
    ("four characters outside base64url in the L2 payload", {"l2_p64": lambda s: s[:8] + "$*!$" + s[8:]}),
    ("duplicate member in the L3a header", {"l3a_header_text": lambda t: t[:-1] + ',"alg":"ES256"}'}),
    ("disclosure referenced nowhere (L2)", {"l2_discs": lambda d: d + [B.b64u(b'["s","x"]')]}),
    ("same disclosure twice (L2)", {"l2_discs": lambda d: d + d[-1:]}),
    ("disclosure referenced nowhere (L3a)", {"l3a_discs": lambda d: d + [B.b64u(b'["s","x"]')]}),
    ("_sd_alg absent in L3a", {"l3a_payload": delp(("_sd_alg",))}),
    ("_sd_alg sha-512 in L3a", {"l3a_payload": setp(("_sd_alg",), "sha-512")}),
    ("exp absent in L3a", {"l3a_payload": delp(("exp",))}),
    ("exp absent in L1", {"l1_payload": delp(("exp",))}),
    ("iss absent in L1", {"l1_payload": delp(("iss",))}),
    ("kid absent in L1 header", {"l1_header": delp(("kid",))}),
    ("L3a lives 3601 s", {"l3a_payload": setp(("exp",), B.AT - 10 + 3601)}),
    ("L3a nonce = L2 nonce", {"l3a_payload": setp(("nonce",), "nonce-l2")}),
    ("L3a expired", {"l3a_payload": setp(("exp",), B.AT - 301)}),
    ("L2 exp after L1 exp", {"l2_payload": setp(("exp",), B.AT + 86401)}),
    ("unknown constraint type in the open payment mandate",
     {"pa_mandate": lambda m: (m["constraints"].append({"type": "com.example.x"}), m)[1]}),
    ("unknown member in the open payment mandate", {"pa_mandate": setp(("zz",), 1)}),
    ("amount above the L2 maximum", {"fpa": setp(("payment_amount", "amount"), 40001)}),
    ("payee not in the disclosed allowlist", {"fpa": setp(("payee",), {"id": "m9", "name": "X", "website": "https://x"})}),
    ("L1 card_id beside a token id (VI 3.6 and 4.4.2)", {"l1_payload": setp(("card_id",), "card-mc-8842")}),
    ("high-s signature on L3a", {"l3a_sig": lambda s: s[:32] + (B.P256_N - int.from_bytes(s[32:], "big")).to_bytes(32, "big")}),
    ("jwk in the L3a header", {"l3a_header": setp(("jwk",), B.jwk("agent"))}),
    ("L3b without line_items", {"fco": delp(("line_items",))}),
    ("L3b item not acceptable", {"items": lambda i: i[:1], "fco": setp(("line_items",), [{"id": "XYZ", "quantity": 1}])}),
    ("cnf in L3a", {"l3a_payload": setp(("cnf",), {"jwk": B.jwk("agent")})}),
    ("L3a kid not the L2 cnf kid", {"l3a_header": setp(("kid",), "other")}),
    ("checkout_jwt merchant not allowed", {"checkout_jwt_payload": setp(("merchant", "id"), "merchant-uuid-9")}),
]


def reference(case):
    try:
        l1, l2 = decode_sd_jwt(case["l1"]), decode_sd_jwt(case["l2"])
        a, b = decode_sd_jwt(case["l3a"]["token"]), decode_sd_jwt(case["l3b"]["token"])
        e = case["expected"]
        r = chain.verify_chain(l1, l2, l3_payment=a, l3_checkout=b,
                               issuer_public_key=jwk_to_public_key(case["issuer_jwk"]),
                               l1_serialized=case["l1"], l2_serialized=case["l2"],
                               l2_payment_serialized=case["l3a"]["l2_view"],
                               l2_checkout_serialized=case["l3b"]["l2_view"],
                               expected_l2_aud=e["l2_aud"], expected_l2_nonce=e["l2_nonce"],
                               expected_l3_payment_aud=e["l3a_aud"], expected_l3_payment_nonce=e["l3a_nonce"],
                               expected_l3_checkout_aud=e["l3b_aud"], expected_l3_checkout_nonce=e["l3b_nonce"])
        chain_v = "accept" if r.valid else "reject: " + r.errors[0][:70]
        cons = "-"
        if r.valid:
            l2v = resolve_disclosures(decode_sd_jwt(case["l3a"]["l2_view"]))
            pm = [d for d in l2v["delegate_payload"] if isinstance(d, dict) and d.get("vct") == "mandate.payment.open.1"]
            fm = [d for d in resolve_disclosures(a)["delegate_payload"]
                  if isinstance(d, dict) and d.get("vct") == "mandate.payment.1"]
            if pm and fm:
                cr = check_constraints(pm[0]["constraints"], dict(fm[0]), mode=StrictnessMode.STRICT, is_open_mandate=True)
                cons = "satisfied" if cr.satisfied else "violated: " + cr.violations[0][:50]
        return chain_v, cons
    except Exception as ex:  # the reference raising is itself a result
        return "raised %s: %s" % (type(ex).__name__, str(ex)[:60]), "-"


def ours(case):
    rep = apc_vi.verify(json.loads(json.dumps(case)), case["issuer_jwk"])
    if rep["verdict"] in ("refused", "unsupported"):
        return "refused", rep["verdict"] + ": " + rep["reason"][:70]
    bad = [k + "=" + v for k, v in rep["checks"].items() if v != "verified"]
    chain_ok = not any(v.startswith("failed") and not k.startswith(("V4", "V5")) for k, v in rep["checks"].items())
    return ("accept" if chain_ok else "reject"), rep["verdict"] + (" " + bad[0] if bad else "")


def main():
    rows = []
    for name, hooks in CASES:
        case = B.build(hooks)
        rc, rk = reference(case)
        oc, ov = ours(case)
        rows.append((name, rc, rk, oc, ov))
        print("%-52s | ref chain: %-40s | ref constraints: %-30s | apc_vi: %s" % (name, rc[:40], rk[:30], ov[:90]))
    same = sum(1 for r in rows if r[1].startswith("accept") == (r[3] == "accept"))
    print("chain verdict equal on %d of %d; apc stricter on %d; reference stricter on %d" % (
        same, len(rows), sum(1 for r in rows if r[1].startswith("accept") and r[3] != "accept"),
        sum(1 for r in rows if not r[1].startswith("accept") and r[3] == "accept")))


if __name__ == "__main__":
    main()
