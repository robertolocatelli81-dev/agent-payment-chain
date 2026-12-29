"""Builds Verifiable Intent v0.1 chains (SPEC 32.50) in pure Python, for tests/test_vi_20261218.py and
tools/diff_vi_reference.py. The shape is VI 0.1 to the letter (credential-format 3-5, constraints 4): separate
disclosures for the merchants of allowed_merchants and the payees of allowed_payees, `_sd` in every layer, the L3b
line_items, a checkout_jwt naming its merchant. Every step takes a hook, so a test changes one thing and the chain is
signed again after it (a change upstream re-binds every sd_hash downstream).

Keys: the four demo private values of agent-intent/verifiable-intent examples/helpers.py at 356c296 (Apache-2.0;
that file says "NOT secret, demo/test keys only"). The ECDSA nonce here is derived from the key and the message
(test only; never a signing tool).
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from apc_ap2 import P256_G, P256_N, P256_P, _jmul, b64u  # noqa: E402

KEYS = {"issuer": 0x1A2B3C4D5E6F708192A3B4C5D6E7F80112233445566778899AABBCCDDEEFF01,
        "user": 0x2B3C4D5E6F708192A3B4C5D6E7F80112233445566778899AABBCCDDEEFF0102,
        "agent": 0x3C4D5E6F708192A3B4C5D6E7F80112233445566778899AABBCCDDEEFF010203,
        "merchant": 0x4D5E6F708192A3B4C5D6E7F80112233445566778899AABBCCDDEEFF01020304}
AT = 1797580800                     # 2026-12-18T00:00:00Z... the clock of every built chain (a fixed value)
MERCHANTS = [{"id": "merchant-uuid-1", "name": "Tennis Warehouse", "website": "https://tennis-warehouse.com"},
             {"id": "merchant-uuid-2", "name": "Babolat", "website": "https://babolat.com"}]
ITEMS = [{"id": "BAB86345", "title": "Babolat Pure Aero Tennis Racket"},
         {"id": "HEA23102", "title": "Head Graphene 360 Speed"}]
INSTRUMENT = {"type": "mastercard.srcDigitalCard", "id": "f199c3dd-7106-478b-9b5f-7af9ca725170",
              "description": "Mastercard **** 1234"}


def _affine(j):
    zi = pow(j[2], -1, P256_P)
    return j[0] * zi * zi % P256_P, j[1] * zi * zi * zi % P256_P


def jwk(name, kid=None):
    x, y = _affine(_jmul(KEYS[name], P256_G))
    d = {"kty": "EC", "crv": "P-256", "x": b64u(x.to_bytes(32, "big")), "y": b64u(y.to_bytes(32, "big"))}
    if kid is not None:
        d["kid"] = kid
    return d


def sign(name, msg):
    d = KEYS[name]
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    k = int.from_bytes(hashlib.sha256(d.to_bytes(32, "big") + msg).digest(), "big") % (P256_N - 1) + 1
    r = _affine(_jmul(k, P256_G))[0] % P256_N
    s = pow(k, -1, P256_N) * (e + r * d) % P256_N
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def dumps(v):
    return json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def digest(text):
    return b64u(hashlib.sha256(text.encode("ascii")).digest())


class Builder:
    def __init__(self, hooks=None):
        self.hooks = hooks or {}
        self.n = 0
        self.used = set()

    def h(self, name, obj):
        f = self.hooks.get(name)
        if f:
            self.used.add(name)
        return f(obj) if f else obj

    def done(self, case):
        """a hook that names no step is an error, never a test that changes nothing"""
        unused = set(self.hooks) - self.used
        if unused:
            raise ValueError("hooks naming no step: %s" % sorted(unused))
        return case

    def disc(self, value, name=None):
        self.n += 1
        salt = b64u(hashlib.sha256(b"salt%d" % self.n).digest()[:16])
        return b64u(dumps([salt, value] if name is None else [salt, name, value]).encode("utf-8"))

    def jwt(self, layer, header, payload, key):
        htext = self.h(layer + "_header_text", dumps(self.h(layer + "_header", header)))
        ptext = self.h(layer + "_payload_text", dumps(self.h(layer + "_payload", payload)))
        h64, p64 = b64u(htext.encode("utf-8")), b64u(ptext.encode("utf-8"))
        h64, p64 = self.h(layer + "_h64", h64), self.h(layer + "_p64", p64)
        sig = self.h(layer + "_sig", sign(self.h(layer + "_key", key), (h64 + "." + p64).encode("ascii")))
        return h64 + "." + p64 + "." + self.h(layer + "_s64", b64u(sig))

    def pres(self, layer, jwt, discs):
        return self.h(layer + "_text", "~".join([jwt] + self.h(layer + "_discs", discs)) + "~")


def ref(d):
    return {"...": digest(d)}


def build(hooks=None, merchant_in_view=True, at=AT, l3b_of_second_pair=False):
    """The autonomous chain (L1, L2, the two views, L3a, L3b) as an apc-vi-1 case."""
    b = Builder(hooks)
    email = b.disc("user@example.com", "email")
    l1p = {"iss": "https://www.mastercard.com", "sub": "user-test-001", "iat": at - 60, "exp": at + 86400,
           "vct": "https://credentials.mastercard.com/card", "cnf": {"jwk": jwk("user")}, "pan_last_four": "1234",
           "scheme": "Mastercard", "_sd_alg": "sha-256", "_sd": [digest(email)]}
    l1 = b.pres("l1", b.jwt("l1", {"alg": "ES256", "typ": "sd+jwt", "kid": "issuer-key-1"}, l1p, "issuer"), [email])
    mc = [b.disc(m) for m in b.h("merchants", [dict(m) for m in MERCHANTS])]
    mp = [b.disc(m) for m in b.h("payees", [dict(m) for m in MERCHANTS])]
    it = [b.disc(i) for i in b.h("items", [dict(i) for i in ITEMS])]
    ajwk = jwk("agent", "agent-key-1")
    co = b.disc(b.h("co_mandate", {"vct": "mandate.checkout.open.1", "cnf": {"jwk": dict(ajwk)}, "constraints": [
        {"type": "mandate.checkout.allowed_merchants", "allowed": [ref(d) for d in mc]},
        {"type": "mandate.checkout.line_items",
         "items": [{"id": "line-item-1", "acceptable_items": [ref(d) for d in it], "quantity": 1}]}],
        "prompt_summary": "Buy a racket under $400"}))
    pa = b.disc(b.h("pa_mandate", {"vct": "mandate.payment.open.1", "cnf": {"jwk": dict(ajwk)},
                                   "payment_instrument": dict(INSTRUMENT), "constraints": [
        {"type": "mandate.payment.amount_range", "currency": "USD", "min": 10000, "max": 40000},
        {"type": "mandate.payment.allowed_payees", "allowed": [ref(d) for d in mp]},
        {"type": "mandate.payment.reference", "conditional_transaction_id": digest(co)}]}))
    second = []
    if l3b_of_second_pair:        # a second checkout/payment pair in L2; the L3b view then discloses its checkout
        it2 = b.disc(dict(ITEMS[0]))
        co2 = b.disc({"vct": "mandate.checkout.open.1", "cnf": {"jwk": dict(ajwk)}, "constraints": [
            {"type": "mandate.checkout.line_items",
             "items": [{"id": "line-item-1", "acceptable_items": [ref(it2)], "quantity": 1}]}],
            "prompt_summary": "Second pair"})
        pa2 = b.disc({"vct": "mandate.payment.open.1", "cnf": {"jwk": dict(ajwk)},
                      "payment_instrument": dict(INSTRUMENT), "constraints": [
            {"type": "mandate.payment.amount_range", "currency": "USD", "max": 40000},
            {"type": "mandate.payment.reference", "conditional_transaction_id": digest(co2)}]})
        second = [co2, pa2, it2]
    discs = mc + mp + it + [co, pa] + second
    l2p = {"nonce": "nonce-l2", "aud": "https://agent.example", "iss": "https://wallet.example.com",
           "iat": at - 600, "exp": at + 86000, "sd_hash": digest(l1),
           "delegate_payload": [ref(d) for d in [co, pa] + second[:2]],
           "_sd_alg": "sha-256", "_sd": [digest(d) for d in discs]}
    l2jwt = b.jwt("l2", {"alg": "ES256", "typ": "kb-sd-jwt+kb", "kid": "user-device-key-1"}, l2p, "user")
    l2 = b.pres("l2", l2jwt, discs)
    cjp = b.h("checkout_jwt_payload", {"iss": "https://tennis-warehouse.com", "iat": at, "exp": at + 3600,
                                       "merchant": dict(MERCHANTS[0]),
                                       "cart": {"items": [{"sku": "BAB86345", "quantity": 1}],
                                                "subTotal": {"amount": 27999, "currencyCode": "USD"}}})
    h64 = b64u(dumps({"alg": "ES256", "typ": "JWT", "kid": "merchant-key-1"}).encode())
    p64 = b64u(dumps(cjp).encode())
    cj = h64 + "." + p64 + "." + b64u(sign("merchant", (h64 + "." + p64).encode()))
    chh = digest(cj)
    va = b.pres("view_a", l2jwt, [pa] + mp[:1])
    vb = b.pres("view_b", l2jwt, ([second[0], second[2]] if second else [co] + it[:1])
                + (mc[:1] if merchant_in_view and not second else []))
    fpa = b.disc(b.h("fpa", {"vct": "mandate.payment.1", "payment_instrument": dict(INSTRUMENT),
                             "payment_amount": {"currency": "USD", "amount": 27999}, "payee": dict(MERCHANTS[0]),
                             "transaction_id": chh}))
    sel = b.disc(dict(MERCHANTS[0]))
    l3ad = [fpa, sel]
    l3a = b.pres("l3a", b.jwt("l3a", {"alg": "ES256", "typ": "kb-sd-jwt", "kid": "agent-key-1"},
                              {"nonce": "nonce-l3a", "aud": "https://network.example", "iat": at - 10,
                               "exp": at + 290, "sd_hash": digest(va), "delegate_payload": [ref(d) for d in l3ad],
                               "_sd_alg": "sha-256", "_sd": [digest(d) for d in l3ad]}, "agent"), l3ad)
    fco = b.disc(b.h("fco", {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": chh,
                             "line_items": [{"id": "BAB86345", "quantity": 1}]}))
    l3b = b.pres("l3b", b.jwt("l3b", {"alg": "ES256", "typ": "kb-sd-jwt", "kid": "agent-key-1"},
                              {"nonce": "nonce-l3b", "aud": "https://tennis-warehouse.com", "iat": at - 10,
                               "exp": at + 290, "sd_hash": digest(vb), "delegate_payload": [ref(fco)],
                               "_sd_alg": "sha-256", "_sd": [digest(fco)]}, "agent"), [fco])
    return b.done(b.h("case", {"case_version": "apc-vi-1", "at": at,
                               "issuer_jwk": jwk("issuer", "issuer-key-1"), "l1": l1, "l2": l2,
                               "l3a": {"l2_view": va, "token": l3a}, "l3b": {"l2_view": vb, "token": l3b},
                               "expected": {"l2_aud": "https://agent.example", "l2_nonce": "nonce-l2",
                                            "l3a_aud": "https://network.example", "l3a_nonce": "nonce-l3a",
                                            "l3b_aud": "https://tennis-warehouse.com", "l3b_nonce": "nonce-l3b"}}))


def build_immediate(hooks=None, at=AT):
    """The immediate chain (L1, L2 with final values) as an apc-vi-1 case."""
    b = Builder(hooks)
    l1p = {"iss": "https://www.mastercard.com", "sub": "user-test-001", "iat": at - 60, "exp": at + 86400,
           "vct": "https://credentials.mastercard.com/card", "cnf": {"jwk": jwk("user")}, "pan_last_four": "1234",
           "scheme": "Mastercard", "_sd_alg": "sha-256", "_sd": []}
    l1 = b.pres("l1", b.jwt("l1", {"alg": "ES256", "typ": "sd+jwt", "kid": "issuer-key-1"}, l1p, "issuer"), [])
    cj = "eyJhbGciOiJFUzI1NiJ9.eyJjYXJ0IjoxfQ.c2ln"
    chh = digest(cj)
    co = b.disc(b.h("co_mandate", {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": chh}))
    pa = b.disc(b.h("pa_mandate", {"vct": "mandate.payment.1", "payment_instrument": dict(INSTRUMENT),
                                   "payment_amount": {"currency": "USD", "amount": 27999},
                                   "payee": dict(MERCHANTS[0]), "transaction_id": chh}))
    l2p = {"nonce": "nonce-l2", "aud": "https://agent.example", "iat": at - 30, "exp": at + 600,
           "sd_hash": digest(l1), "delegate_payload": [ref(co), ref(pa)], "_sd_alg": "sha-256",
           "_sd": [digest(co), digest(pa)]}
    l2 = b.pres("l2", b.jwt("l2", {"alg": "ES256", "typ": "kb-sd-jwt", "kid": "user-device-key-1"}, l2p, "user"),
                [co, pa])
    return b.done(b.h("case", {"case_version": "apc-vi-1", "at": at,
                               "issuer_jwk": jwk("issuer", "issuer-key-1"), "l1": l1, "l2": l2,
                               "expected": {"l2_aud": "https://agent.example", "l2_nonce": "nonce-l2"}}))
