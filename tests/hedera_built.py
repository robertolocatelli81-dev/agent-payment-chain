"""The Hedera payments built and signed by the tests: a protobuf writer of its own, so that the reader of apc_hedera.py is not checked by itself."""
import base64
import hashlib
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.svm_built import Key  # noqa: E402
import apc_hedera  # noqa: E402
import apc_verify as av  # noqa: E402

NET, USDC, HBAR = "hedera:mainnet", "0.0.456858", "0.0.0"
FEE, PAYEE, PAYER, START = "0.0.7001", "0.0.7002", "0.0.8001", 1798490000


def var(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])


def num(k, v):
    return var(k << 3) + var(v) if v else b""


def sub(k, b):
    return var(k << 3 | 2) + var(len(b)) + b


def ent(x):
    a = [int(v) for v in x.split(".")]
    return num(1, a[0]) + num(2, a[1]) + num(3, a[2])


def amounts(moves, k):
    return b"".join(sub(k, sub(1, ent(a)) + num(2, n * 2 if n >= 0 else -n * 2 - 1)) for a, n in moves)


def body(moves, node="0.0.3", fee_payer=FEE, start=(START, 5), lasts=120, memo="", extra=b""):
    """moves: {asset: [(account, amount)]}."""
    t = (sub(1, amounts(moves[HBAR], 1)) if HBAR in moves else b"") + b"".join(sub(2, sub(1, ent(k)) + amounts(v, 2)) for k, v in moves.items() if k != HBAR)
    return sub(1, sub(1, num(1, start[0]) + num(2, start[1])) + sub(2, ent(fee_payer))) + sub(2, ent(node)) + num(3, 10 ** 8) + sub(4, num(1, lasts)) \
        + (sub(6, memo.encode()) if memo else b"") + sub(14, t) + extra


def transaction(bodies, signers=(Key(2),), alone=False):
    out = [sub(5, sub(1, b) + sub(2, b"".join(sub(1, sub(1, k.pub) + sub(3, k.sign(b))) for k in signers))) for b in bodies]
    return base64.b64encode(out[0] if alone else b"".join(sub(1, x) for x in out)).decode()


def accepted(amount=1000, asset=USDC, **kw):
    return dict({"scheme": "exact", "network": NET, "amount": str(amount), "asset": asset, "payTo": PAYEE, "maxTimeoutSeconds": 180, "extra": {"feePayer": FEE}}, **kw)


def rows(moves, asset):
    return [{"account": a, "amount": n} for a, n in moves.get(asset, [])]


def record(moves, memo="", start=(START, 5), at=3, fee=70000, **kw):
    """What a mirror node says of the transaction that did what `moves` says."""
    return dict({"consensus_timestamp": "%d.%09d" % (start[0] + at, 7), "transaction_id": "%s-%d-%09d" % (FEE, *start), "name": "CRYPTOTRANSFER", "result": "SUCCESS", "nonce": 0,
                 "memo_base64": base64.b64encode(memo.encode()).decode(), "scheduled": False, "charged_tx_fee": fee,
                 "transfers": rows(moves, HBAR) + [{"account": FEE, "amount": -fee}, {"account": "0.0.98", "amount": fee}], "staking_reward_transfers": [],
                 "token_transfers": [dict(r, token_id=k) for k in moves if k != HBAR for r in rows(moves, k)]}, **kw)


def built(amount=1000, asset=USDC, chain=True, memo="", start=(START, 5), moves=None, **kw):
    """One payment, right in everything: two copies for two nodes, signed by Key(2)."""
    moves = moves or {asset: [(PAYER, -amount), (PAYEE, amount)]}
    doc = {"bundle_version": "apc-0.26", "payer_keys": [{"account": PAYER, "key": {"_type": "ED25519", "key": Key(2).pub.hex()}}],
           "payment_payload": {"x402Version": 2, "accepted": accepted(amount, asset), "payload": {"transaction": transaction([body(moves, n, start=start, memo=memo, **kw) for n in ("0.0.3", "0.0.4")])}}}
    if chain:
        tid = "%s@%d.%09d" % (FEE, *start)
        doc.update(settlement={"success": True, "transaction": tid, "network": NET, "payer": PAYER}, chain_tx=record(moves, memo, start))
    return doc


def reader(d):
    """The reader asked the network for the keys that `d` names, and got the same (SPEC 32.49: only by the reader's keys is H1 `verified`)."""
    try:
        keys = apc_hedera.payer_keys(d["payer_keys"], "payer_keys")
    except (KeyError, av.Refusal, av.Unsupported):
        keys = None
    return mock.patch.object(apc_hedera, "READER_KEYS", [keys])


def memo_of(chain):
    return hashlib.sha256(chain.encode("ascii")).hexdigest()
