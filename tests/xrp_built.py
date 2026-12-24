"""The XRPL payments built and signed by the tests with test keys (moved out of tests/test_xrp.py, which skips without
the real corpus, for the tests that do not need it: tests/test_x402_drift_20261223.py)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_solana as sol  # noqa: E402
import apc_xrpl as xr  # noqa: E402
from lib.secp256k1 import GX, GY, _mul, sign  # noqa: E402


# ------------------------------------------------------------------ a small encoder for the synthetic payments
def _fid(name):
    f = xr.BY_NAME[name]
    t, n = f["code"], f["nth"]
    if t < 16 and n < 16:
        return bytes([t << 4 | n])
    if t >= 16 and n < 16:
        return bytes([n, t])
    if t < 16:
        return bytes([t << 4, n])
    return bytes([0, t, n])


def _vl(b):
    assert len(b) <= 192
    return bytes([len(b)]) + b


def _iou(value, cur, iss):
    m, e = value
    while m and m < 10 ** 15:
        m, e = m * 10, e - 1
    while m >= 10 ** 16:
        m, e = m // 10, e + 1
    v = (1 << 63) | (1 << 62) | ((e + 97) << 54) | m
    return v.to_bytes(8, "big") + cur + iss


def _enc(name, v):
    f = xr.BY_NAME[name]
    t = f["type"]
    if t in xr.FIXED:
        return _fid(name) + (v if isinstance(v, bytes) else v.to_bytes(xr.FIXED[t], "big"))
    if t == "Amount":
        return _fid(name) + ((0x4000000000000000 | v[1]).to_bytes(8, "big") if v[0] == "xrp" else _iou(*v[1:]))
    if t in ("Blob", "AccountID"):
        return _fid(name) + _vl(v)
    if t == "STArray":                      # Memos: [Memo{MemoData}]
        return _fid(name) + b"".join(_fid("Memo") + _enc("MemoData", x) + b"\xe1" for x in v) + b"\xf1"
    raise ValueError(t)


def build(fields, key):
    """fields: {name: value} without SigningPubKey/TxnSignature; key: ('secp', int) or ('ed', seed)."""
    if key[0] == "secp":
        x, y = _mul(key[1], (GX, GY))
        pk = bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    else:
        pk = b"\xed" + sol.ed25519_public(key[1])
    fields = dict(fields, SigningPubKey=pk)
    order = sorted(fields, key=lambda n: (xr.BY_NAME[n]["code"], xr.BY_NAME[n]["nth"]))
    data = b"STX\0" + b"".join(_enc(n, fields[n]) for n in order)
    if key[0] == "secp":
        dg = xr.sha512half(data)
        r, s, _ = sign(dg, key[1], int.from_bytes(hashlib.sha256(dg + b"k").digest(), "big") % xr.SECP_N)

        def der(i):
            b = i.to_bytes((i.bit_length() + 8) // 8, "big")
            return b"\x02" + bytes([len(b)]) + b
        body = der(r) + der(s)
        sig = b"\x30" + bytes([len(body)]) + body
    else:
        sig = sol.ed25519_sign(key[1], data)
    fields["TxnSignature"] = sig
    order = sorted(fields, key=lambda n: (xr.BY_NAME[n]["code"], xr.BY_NAME[n]["nth"]))
    return b"".join(_enc(n, fields[n]) for n in order), xr.key_account(pk)


SECP = ("secp", 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80)
ED = ("ed", hashlib.sha256(b"apc xrp test seed").digest())
DEST = hashlib.sha256(b"dest").digest()[:20]
ISSUER = hashlib.sha256(b"issuer").digest()[:20]
USD = bytes(12) + b"USD" + bytes(5)


def payment(key=SECP, **over):
    acct = build({}, key)[1]
    f = {"TransactionType": xr.TX_TYPES["Payment"].to_bytes(2, "big"), "Flags": 0, "Sequence": 7,
         "LastLedgerSequence": 1000, "Amount": ("xrp", 1000000), "Fee": ("xrp", 12), "Account": acct, "Destination": DEST}
    for k, v in over.items():
        if v is None:
            f.pop(k, None)
        else:
            f[k] = v
    return build(f, key)


def bundle(blob, extra=None, asset="XRP", amount="1000000", network="xrpl:0", ledger=999, meta_over=None):
    meta = {"TransactionIndex": 0, "TransactionResult": 0}
    meta.update(meta_over or {})
    order = sorted(meta, key=lambda n: (xr.BY_NAME[n]["code"], xr.BY_NAME[n]["nth"]))
    mb = b"".join(_enc(n, meta[n]) for n in order)
    tid = xr.tx_id(blob)
    try:
        acct = xr.decode(blob)[1]["Account"]
    except (xr.XrplError, KeyError):
        acct = bytes(20)                    # an undecodable blob: the verifier must refuse it, not this helper
    return {"bundle_version": "apc-0.16",
            "payment_payload": {"x402Version": 2, "accepted": {
                "scheme": "exact", "network": network, "asset": asset, "payTo": xr.classic_address(DEST),
                "amount": amount, "maxTimeoutSeconds": 600, "extra": dict({"areFeesSponsored": False}, **(extra or {}))},
                "payload": {"signedTxBlob": blob.hex().upper()}},
            "settlement": {"success": True, "transaction": tid, "network": network,
                           "payer": xr.classic_address(acct)},
            "chain_tx": {"tx_blob": blob.hex().upper(), "meta": mb.hex().upper(), "ledger_index": ledger}}
