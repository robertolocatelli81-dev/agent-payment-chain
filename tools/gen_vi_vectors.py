"""Builds Verifiable Intent v0.1 chains with the reference SDK (agent-intent/verifiable-intent 356c296, Apache-2.0)
and records, for each, the reference verify_chain verdict at a fixed clock. Run with the SDK's src and examples on
the path: python3 gen_vi_vectors.py VI_CLONE OUT.json"""
import json
import sys
import time

VI = sys.argv[1]
sys.path[:0] = [VI + "/src", VI + "/examples"]
NOW = 1797580800  # 2026-12-18T00:00:00Z... fixed clock of the vectors

import helpers as H  # noqa: E402
from verifiable_intent.crypto.disclosure import build_selective_presentation, hash_bytes  # noqa: E402
from verifiable_intent.crypto.sd_jwt import decode_sd_jwt  # noqa: E402
from verifiable_intent.issuance.agent import create_layer3_checkout, create_layer3_payment  # noqa: E402
from verifiable_intent.issuance.issuer import create_layer1  # noqa: E402
from verifiable_intent.issuance.user import create_layer2_autonomous, create_layer2_immediate  # noqa: E402
from verifiable_intent.models.agent_mandate import (CheckoutL3Mandate, FinalCheckoutMandate,  # noqa: E402
                                                    FinalPaymentMandate, PaymentL3Mandate)
from verifiable_intent.models.constraints import (AllowedMerchantConstraint, AllowedPayeeConstraint,  # noqa: E402
                                                  CheckoutLineItemsConstraint, PaymentAmountConstraint)
from verifiable_intent.models.issuer_credential import IssuerCredential  # noqa: E402
from verifiable_intent.models.user_mandate import CheckoutMandate, MandateMode, PaymentMandate, UserMandate  # noqa: E402
import verifiable_intent.verification.chain as chain  # noqa: E402

time.time = lambda: NOW          # the SDK reads the clock in create_checkout_jwt and verify_chain
iss, user, agent, merchant = H.get_issuer_keys(), H.get_user_keys(), H.get_agent_keys(), H.get_merchant_keys()


def l1_make(card_id=None):
    cred = IssuerCredential(iss="https://www.mastercard.com", sub="user-test-001", iat=NOW - 60, exp=NOW + 86400,
                            aud="https://wallet.example.com", cnf_jwk=user.public_jwk, email="user@example.com",
                            pan_last_four="1234", scheme="Mastercard", card_id=card_id)
    return create_layer1(cred, iss.private_key)


def find(sd, pred):
    for s, v in zip(sd.disclosures, sd.disclosure_values):
        if pred(v[-1]):
            return s
    return None


def ref_verdict(l1s, l2s, l3a=None, l3b=None, l2a_view=None, l2b_view=None, **kw):
    r = chain.verify_chain(decode_sd_jwt(l1s), decode_sd_jwt(l2s),
                           l3_payment=decode_sd_jwt(l3a) if l3a else None,
                           l3_checkout=decode_sd_jwt(l3b) if l3b else None,
                           issuer_public_key=iss.public_key, l1_serialized=l1s, l2_serialized=l2s,
                           l2_payment_serialized=l2a_view, l2_checkout_serialized=l2b_view, **kw)
    return {"valid": r.valid, "errors": r.errors}


cases = []
# immediate
l1 = l1_make()
l1s = l1.serialize()
cj = H.create_checkout_jwt([{"sku": "BAB86345", "quantity": 1}], merchant)
ch = H.checkout_hash_from_jwt(cj)
m = UserMandate(nonce="nonce-l2-imm", aud="https://agent.verifiable-intent.example", iat=NOW - 30,
                iss="https://wallet.example.com", exp=NOW + 870, mode=MandateMode.IMMEDIATE,
                sd_hash=hash_bytes(l1s.encode("ascii")), prompt_summary="Purchase racket",
                checkout_mandate=CheckoutMandate(vct="mandate.checkout.1", checkout_jwt=cj, checkout_hash=ch),
                payment_mandate=PaymentMandate(vct="mandate.payment.1", payment_instrument=H.PAYMENT_INSTRUMENT,
                                               payee=H.MERCHANTS[0], currency="USD", amount=27999, transaction_id=ch))
l2s = create_layer2_immediate(m, user.private_key).serialize()
cases.append({"id": "immediate", "l1": l1s, "l2": l2s, "reference": ref_verdict(l1s, l2s)})

# autonomous
def make_auto(l1s):
    return UserMandate(nonce="nonce-l2-auto", aud="https://agent.verifiable-intent.example", iat=NOW - 600,
                iss="https://wallet.example.com", exp=NOW + 86400, mode=MandateMode.AUTONOMOUS,
                sd_hash=hash_bytes(l1s.encode("ascii")), prompt_summary="Buy a racket under $400",
                checkout_mandate=CheckoutMandate(vct="mandate.checkout.open.1", cnf_jwk=agent.public_jwk,
                                                 cnf_kid="agent-key-1", constraints=[
                                                     AllowedMerchantConstraint(allowed=H.MERCHANTS),
                                                     CheckoutLineItemsConstraint(items=[{"id": "line-item-1",
                                                         "acceptable_items": H.ACCEPTABLE_ITEMS, "quantity": 1}])]),
                payment_mandate=PaymentMandate(vct="mandate.payment.open.1", cnf_jwk=agent.public_jwk,
                                               cnf_kid="agent-key-1", payment_instrument=H.PAYMENT_INSTRUMENT,
                                               risk_data={"device_id": "dev-1"}, constraints=[
                                                   PaymentAmountConstraint(currency="USD", min=10000, max=40000),
                                                   AllowedPayeeConstraint(allowed=H.MERCHANTS)]),
                merchants=H.MERCHANTS, acceptable_items=H.ACCEPTABLE_ITEMS)


l1 = l1_make()
l1s = l1.serialize()
l2 = create_layer2_autonomous(make_auto(l1s), user.private_key)
l2s = l2.serialize()
base = l2s.split("~")[0]
pd = find(l2, lambda v: isinstance(v, dict) and v.get("vct") == "mandate.payment.open.1")
cd = find(l2, lambda v: isinstance(v, dict) and v.get("vct") == "mandate.checkout.open.1")
md = find(l2, lambda v: isinstance(v, dict) and v.get("name") == "Tennis Warehouse")
idd = find(l2, lambda v: isinstance(v, dict) and v.get("id") == "BAB86345")
cj = H.create_checkout_jwt([{"sku": "BAB86345", "quantity": 1}], merchant)
ch = H.checkout_hash_from_jwt(cj)
l3a = create_layer3_payment(PaymentL3Mandate(nonce="nonce-l3a", aud="https://www.mastercard.com", iat=NOW - 10,
                                             iss="https://agent.example.com", exp=NOW + 290,
                                             final_payment=FinalPaymentMandate(transaction_id=ch, payee=H.MERCHANTS[0],
                                                 payment_amount={"currency": "USD", "amount": 27999},
                                                 payment_instrument=H.PAYMENT_INSTRUMENT),
                                             final_merchant=H.MERCHANTS[0]), agent.private_key, base, pd, md).serialize()
l3b = create_layer3_checkout(CheckoutL3Mandate(nonce="nonce-l3b", aud="https://tennis-warehouse.com", iat=NOW - 10,
                                               iss="https://agent.example.com", exp=NOW + 290,
                                               final_checkout=FinalCheckoutMandate(checkout_jwt=cj, checkout_hash=ch)),
                             agent.private_key, base, cd, idd).serialize()
va = build_selective_presentation(base, [pd, md])
vb = build_selective_presentation(base, [cd, idd])
cases.append({"id": "autonomous_full", "l1": l1s, "l2": l2s, "l3a": {"l2_view": va, "token": l3a},
              "l3b": {"l2_view": vb, "token": l3b},
              "reference": ref_verdict(l1s, l2s, l3a, l3b, va, vb)})
cases.append({"id": "autonomous_network", "l1": l1s, "l2": va, "l3a": {"l2_view": va, "token": l3a},
              "reference": ref_verdict(l1s, va, l3a, None, va, None)})
cases.append({"id": "autonomous_merchant", "l1": l1s, "l2": vb, "l3b": {"l2_view": vb, "token": l3b},
              "reference": ref_verdict(l1s, vb, None, l3b, None, vb)})
# the specification's own example combination: an L1 card_id that is not the payment_instrument token id (VI 3.6
# card_id "card-mc-8842", 4.4.2 payment_instrument.id a token UUID); the network's view, as autonomous_network
l1c = l1_make(card_id="card-mc-8842")
l1cs = l1c.serialize()
l2c = create_layer2_autonomous(make_auto(l1cs), user.private_key)
l2cs = l2c.serialize()
bc = l2cs.split("~")[0]
pdc = find(l2c, lambda v: isinstance(v, dict) and v.get("vct") == "mandate.payment.open.1")
mdc = find(l2c, lambda v: isinstance(v, dict) and v.get("name") == "Tennis Warehouse")
l3ac = create_layer3_payment(PaymentL3Mandate(nonce="nonce-l3a", aud="https://www.mastercard.com", iat=NOW - 10,
                                              exp=NOW + 290, final_payment=FinalPaymentMandate(transaction_id=ch,
                                                  payee=H.MERCHANTS[0], payment_amount={"currency": "USD", "amount": 27999},
                                                  payment_instrument=H.PAYMENT_INSTRUMENT),
                                              final_merchant=H.MERCHANTS[0]), agent.private_key, bc, pdc, mdc).serialize()
vac = build_selective_presentation(bc, [pdc, mdc])
cases.append({"id": "autonomous_card_id", "l1": l1cs, "l2": vac, "l3a": {"l2_view": vac, "token": l3ac},
              "reference": ref_verdict(l1cs, vac, l3ac, None, vac, None)})

# a chain written to the letter of VI 0.1 with the SDK's own primitives: separate disclosures for the merchants of
# allowed_merchants and for the payees of allowed_payees (RFC 9901 7.1 step 4: a digest met once), `_sd` in L3, the
# L3b line_items (VI 5.5) and a checkout_jwt that names its merchant by id (VI 6.3)
from verifiable_intent.crypto.disclosure import create_disclosure, hash_disclosure  # noqa: E402
from verifiable_intent.crypto.sd_jwt import create_sd_jwt  # noqa: E402
from verifiable_intent.crypto.signing import _jwt_encode  # noqa: E402


def ref(d):
    return {"...": hash_disclosure(d)}


def spec_chain(merchant_in_view=False):
    l1s = l1_make().serialize()
    mc = [create_disclosure(None, m) for m in H.MERCHANTS]
    mp = [create_disclosure(None, m) for m in H.MERCHANTS]
    it = [create_disclosure(None, i) for i in H.ACCEPTABLE_ITEMS]
    ajwk = dict(agent.public_jwk, kid="agent-key-1")
    co = create_disclosure(None, {"vct": "mandate.checkout.open.1", "cnf": {"jwk": ajwk}, "constraints": [
        {"type": "mandate.checkout.allowed_merchants", "allowed": [ref(d) for d in mc]},
        {"type": "mandate.checkout.line_items", "items": [{"id": "line-item-1",
                                                           "acceptable_items": [ref(d) for d in it], "quantity": 1}]}],
        "prompt_summary": "Buy a racket under $400"})
    pa = create_disclosure(None, {"vct": "mandate.payment.open.1", "cnf": {"jwk": ajwk},
                                  "payment_instrument": H.PAYMENT_INSTRUMENT, "constraints": [
        {"type": "mandate.payment.amount_range", "currency": "USD", "min": 10000, "max": 40000},
        {"type": "mandate.payment.allowed_payees", "allowed": [ref(d) for d in mp]},
        {"type": "mandate.payment.reference", "conditional_transaction_id": hash_disclosure(co)}]})
    discs = mc + mp + it + [co, pa]
    l2p = {"nonce": "nonce-l2-spec", "aud": "https://agent.verifiable-intent.example", "iss": "https://wallet.example.com",
           "iat": NOW - 600, "exp": NOW + 86400, "sd_hash": hash_bytes(l1s.encode("ascii")),
           "delegate_payload": [ref(co), ref(pa)], "_sd_alg": "sha-256", "_sd": [hash_disclosure(d) for d in discs]}
    l2 = create_sd_jwt({"alg": "ES256", "typ": "kb-sd-jwt+kb", "kid": "user-device-key-1"}, l2p, discs,
                       user.private_key)
    l2s = l2.serialize()
    base = l2s.split("~")[0]
    cjp = {"iss": "https://tennis-warehouse.com", "iat": NOW, "exp": NOW + 3600,
           "merchant": H.MERCHANTS[0], "cart": {"items": [{"sku": "BAB86345", "quantity": 1}],
                                                "subTotal": {"amount": 27999, "currencyCode": "USD"}}}
    cj = _jwt_encode({"alg": "ES256", "typ": "JWT", "kid": merchant.kid}, cjp, merchant.private_key)
    chh = H.checkout_hash_from_jwt(cj)
    va = build_selective_presentation(base, [pa, mp[0]])
    vb = build_selective_presentation(base, [co, it[0]] + ([mc[0]] if merchant_in_view else []))
    fpa = create_disclosure(None, {"vct": "mandate.payment.1", "payment_instrument": H.PAYMENT_INSTRUMENT,
                                   "payment_amount": {"currency": "USD", "amount": 27999}, "payee": H.MERCHANTS[0],
                                   "transaction_id": chh})
    sel = create_disclosure(None, H.MERCHANTS[0])
    l3a = create_sd_jwt({"alg": "ES256", "typ": "kb-sd-jwt", "kid": "agent-key-1"},
                        {"nonce": "nonce-l3a-spec", "aud": "https://www.mastercard.com", "iat": NOW - 10,
                         "exp": NOW + 290, "sd_hash": hash_bytes(va.encode("ascii")),
                         "delegate_payload": [ref(fpa), ref(sel)], "_sd_alg": "sha-256",
                         "_sd": [hash_disclosure(fpa), hash_disclosure(sel)]}, [fpa, sel], agent.private_key).serialize()
    fco = create_disclosure(None, {"vct": "mandate.checkout.1", "checkout_jwt": cj, "checkout_hash": chh,
                                   "line_items": [{"id": "BAB86345", "quantity": 1}]})
    l3b = create_sd_jwt({"alg": "ES256", "typ": "kb-sd-jwt", "kid": "agent-key-1"},
                        {"nonce": "nonce-l3b-spec", "aud": "https://tennis-warehouse.com", "iat": NOW - 10,
                         "exp": NOW + 290, "sd_hash": hash_bytes(vb.encode("ascii")),
                         "delegate_payload": [ref(fco)], "_sd_alg": "sha-256", "_sd": [hash_disclosure(fco)]},
                        [fco], agent.private_key).serialize()
    return l1s, l2s, va, vb, l3a, l3b


for cid, miv in (("spec_full", False), ("spec_full_merchant_in_view", True)):
  l1s, l2s, va, vb, l3a, l3b = spec_chain(miv)
  exp = {"l2_aud": "https://agent.verifiable-intent.example", "l2_nonce": "nonce-l2-spec",
       "l3a_aud": "https://www.mastercard.com", "l3a_nonce": "nonce-l3a-spec",
       "l3b_aud": "https://tennis-warehouse.com", "l3b_nonce": "nonce-l3b-spec"}
  cases.append({"id": cid, "l1": l1s, "l2": l2s, "l3a": {"l2_view": va, "token": l3a},
              "l3b": {"l2_view": vb, "token": l3b}, "expected": exp,
              "reference": ref_verdict(l1s, l2s, l3a, l3b, va, vb, expected_l2_aud=exp["l2_aud"],
                                       expected_l2_nonce=exp["l2_nonce"], expected_l3_payment_aud=exp["l3a_aud"],
                                       expected_l3_payment_nonce=exp["l3a_nonce"],
                                       expected_l3_checkout_aud=exp["l3b_aud"],
                                       expected_l3_checkout_nonce=exp["l3b_nonce"])})
out = {"generator": "gen_vi_vectors.py", "source": "agent-intent/verifiable-intent 356c296 (Apache-2.0)",
       "at": NOW, "issuer_jwk": dict(iss.public_jwk, kid=iss.kid), "cases": cases}
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, indent=1)
for c in cases:
    print(c["id"], c["reference"])
