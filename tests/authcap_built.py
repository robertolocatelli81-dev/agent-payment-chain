"""The auth-capture `authorization` (charge) payment built and signed by the tests with test keys (anvil keys; moved
out of tests/test_authcap.py, which skips without the real corpus, for the tests that do not need it:
tests/test_x402_drift_20261223.py)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_authcap as ac  # noqa: E402
import apc_verify as av  # noqa: E402
from lib.secp256k1 import GX, GY, _mul, sign  # noqa: E402

N = av.SECP_N
PAYER = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
AUTHZ = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d


def _sig(dg, priv):
    r, s, rec = sign(dg, priv, int.from_bytes(hashlib.sha256(dg + priv.to_bytes(32, "big")).digest(), "big") % N)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + rec])


def _addr(priv):
    import apc_offer as ao
    return ao.evm_address(_mul(priv, (GX, GY)))


def charge_bundle():
    esc = ac.DEFAULT_ESCROW
    _, col, _ = ac.DEPLOY[esc]
    ra, payer = _addr(AUTHZ), _addr(PAYER)
    r = {"chain_id": 8453, "network": "eip155:8453", "amount": 1000000, "asset": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
         "pay_to": "0x" + "ab" * 20, "captureAuthorizer": "0x" + "cd" * 20, "feeRecipient": "0x" + "ef" * 20,
         "receiverAuthorizer": ra, "policy": ac.ZERO, "escrow": esc, "captureDeadline": 1900000000,
         "refundDeadline": 1900086400, "minFeeBps": 100, "maxFeeBps": 100}
    salt_nonce = 0xabc
    salt = ac.salt_binding(ra, ac.ZERO, salt_nonce)
    au = {"from": payer, "to": col, "value": 1000000, "validAfter": 0, "validBefore": 1899999000}
    pi = [r["captureAuthorizer"], payer, r["pay_to"], r["asset"], 1000000, au["validBefore"], r["captureDeadline"],
          r["refundDeadline"], 100, 100, r["feeRecipient"], salt]
    au["nonce"] = ac.signature_nonce(8453, esc, pi)
    csig = _sig(ac.receive_digest("USD Coin", "2", 8453, r["asset"], au), PAYER)
    amt, fee = 750000, 7500
    asig = _sig(ac.charge_digest(8453, r["captureAuthorizer"], "feeAmount", ac.get_hash(8453, esc, pi), amt, col, csig,
                                 fee, r["feeRecipient"]), AUTHZ)
    acc = {"scheme": "auth-capture", "network": "eip155:8453", "amount": "1000000", "asset": r["asset"],
           "payTo": r["pay_to"], "maxTimeoutSeconds": 60,
           "extra": {"name": "USD Coin", "version": "2", "captureAuthorizer": r["captureAuthorizer"],
                     "receiverAuthorizer": ra, "paymentFlow": "authorization", "captureDeadline": r["captureDeadline"],
                     "refundDeadline": r["refundDeadline"], "minFeeBps": 100, "maxFeeBps": 100,
                     "feeRecipient": r["feeRecipient"]}}
    return {"bundle_version": "apc-0.15", "payment_payload": {"x402Version": 2, "accepted": acc, "payload": {
        "authorization": {"from": payer, "to": col, "value": "1000000", "validAfter": "0",
                          "validBefore": str(au["validBefore"]), "nonce": "0x" + au["nonce"].hex()},
        "signature": "0x" + csig.hex(), "salt": "0x" + salt.to_bytes(32, "big").hex(),
        "saltNonce": "0x" + salt_nonce.to_bytes(32, "big").hex(), "amount": str(amt), "feeAmount": str(fee),
        "feeReceiver": r["feeRecipient"], "authorizerSignature": "0x" + asig.hex()}}}
