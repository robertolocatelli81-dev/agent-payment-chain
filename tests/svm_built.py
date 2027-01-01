"""The Solana payments built and signed by the tests (moved out of tests/test_svm.py, which skips without the real
corpus, for the tests that do not need it: tests/test_x402_drift_20261223.py)."""
import base64
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_solana as sol  # noqa: E402

LIGHTHOUSE = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95"


def _enc(p):
    zi = pow(p[2], sol.P - 2, sol.P)
    x, y = p[0] * zi % sol.P, p[1] * zi % sol.P
    return (y | (x & 1) << 255).to_bytes(32, "little")


class Key:
    def __init__(self, n):
        h = hashlib.sha512(hashlib.sha256(b"apc test key %d" % n).digest()).digest()
        a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
        self.a, self.prefix = a, h[32:]
        self.pub = _enc(sol._mul(a, sol.G))
        self.addr = sol.b58encode(self.pub)

    def sign(self, m):
        r = int.from_bytes(hashlib.sha512(self.prefix + m).digest(), "little") % sol.L
        rb = _enc(sol._mul(r, sol.G))
        k = int.from_bytes(hashlib.sha512(rb + self.pub + m).digest(), "little") % sol.L
        return rb + ((r + k * self.a) % sol.L).to_bytes(32, "little")


def message(header, keys, ixs, version="legacy", lookups=()):
    """keys: 32-byte strings; ixs: (program index, [account indices], data)."""
    m = bytes([0x80]) if version == 0 else b""
    m += bytes(header) + bytes([len(keys)]) + b"".join(keys) + bytes(32)
    m += bytes([len(ixs)]) + b"".join(bytes([p, len(a)]) + bytes(a) + bytes([len(d)]) + d for p, a, d in ixs)
    if version == 0:
        m += bytes([len(lookups)]) + b"".join(t + bytes([len(w)]) + bytes(w) + bytes([len(r)]) + bytes(r)
                                              for t, w, r in lookups)
    return m


def built(nsigners=2, version="legacy", lookups=(), extra_accounts=0, amount=1000, sign_fee_payer=False, tc_mint=None,
          memos=1, fee_payer_program=False, inner=False, chain=False, loaded=None, guards=(), ata_create=False,
          ata_data=b"\x01", ata_inner=False, ata_funder=0, memo=b"0123456789abcdef0123456789abcdef"):
    """A Path-1 payment: fee payer (account 0, unsigned), client authority, extra signers, source, destination ATA,
    mint, token program, ComputeBudget, Memo. tc_mint: the TransferChecked names another mint account; inner: the
    transfer is made by an unknown program (a wallet) and appears only in chain_tx's inner instructions; chain: add the
    confirmed transaction (fee payer signed), its balances, and the settlement reply. guards: the data of Lighthouse
    instructions after the memos; ata_create: a top-level CreateIdempotent of the destination ATA funded by account
    ata_funder (0 is the fee payer), before the transfer (SVM 5.4 and 5.7 at x402 737fae0)."""
    fp, client, merchant, mint = Key(1), Key(2), Key(3), Key(4)
    signers = [fp, client] + [Key(10 + i) for i in range(nsigners - 2)]
    dest = sol.ata(merchant.addr, mint.addr, sol.SPL_TOKEN)
    src = sol.ata(client.addr, mint.addr, sol.SPL_TOKEN)
    ro = [mint.pub, sol.b58decode(sol.SPL_TOKEN, 32), sol.b58decode(sol.COMPUTE_BUDGET, 32),
          sol.b58decode(sol.MEMO_PROGRAM, 32)] + ([tc_mint.pub] if tc_mint else []) + ([Key(20).pub] if inner else []) \
        + ([sol.b58decode(LIGHTHOUSE, 32)] if guards else []) + ([sol.b58decode(sol.ATA_PROGRAM, 32)] if ata_create else [])
    keys = [x.pub for x in signers] + [sol.b58decode(src, 32), sol.b58decode(dest, 32)] \
        + [bytes([200 + i]) * 32 for i in range(extra_accounts)] + ro
    k = {x: keys.index(x) for x in keys}
    i_src, i_dst, i_mint = nsigners, nsigners + 1, k[mint.pub]
    i_tok, i_cb, i_memo = k[sol.b58decode(sol.SPL_TOKEN, 32)], k[sol.b58decode(sol.COMPUTE_BUDGET, 32)], \
        k[sol.b58decode(sol.MEMO_PROGRAM, 32)]
    tc_accounts = [i_src, k[tc_mint.pub] if tc_mint else i_mint, i_dst, 1]
    tc_data = b"\x0c" + amount.to_bytes(8, "little") + b"\x06"
    pay = (k[Key(20).pub], tc_accounts + [i_tok], b"\x01") if inner else (i_tok, tc_accounts, tc_data)
    ata = [(k[sol.b58decode(sol.ATA_PROGRAM, 32)], [ata_funder, i_dst, k[mint.pub]], ata_data)] if ata_create else []
    ixs = [(i_cb, [], b"\x02" + (40000).to_bytes(4, "little")), (i_cb, [], b"\x03" + (1).to_bytes(8, "little"))] + ata \
        + [pay] + [(i_memo, [], memo)] * memos + ([(0, [], b"")] if fee_payer_program else []) \
        + [(k[sol.b58decode(LIGHTHOUSE, 32)], [], g) for g in guards]
    m = message((nsigners, 0, len(ro)), keys, ixs, version, lookups)
    sigs = [fp.sign(m) if sign_fee_payer else bytes(64)] + [x.sign(m) for x in signers[1:]]
    raw = bytes([nsigners]) + b"".join(sigs) + m
    d = {"bundle_version": "apc-0.5",
         "payment_payload": {"x402Version": 2, "accepted": {
             "scheme": "exact", "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "amount": str(amount),
             "asset": mint.addr, "payTo": merchant.addr, "maxTimeoutSeconds": 60, "extra": {"feePayer": fp.addr}},
             "payload": {"transaction": base64.b64encode(raw).decode()}}}
    if chain:
        full = bytes([nsigners]) + fp.sign(m) + b"".join(sigs[1:]) + m
        bal = [{"accountIndex": i_dst, "mint": mint.addr, "uiTokenAmount": {"amount": a, "decimals": 6}}
               for a in ("0", str(amount))]
        d["chain_tx"] = {"slot": 1, "blockTime": 1, "transaction": base64.b64encode(full).decode(), "meta": {
            "err": None, "fee": 10001, "preTokenBalances": [bal[0]], "postTokenBalances": [bal[1]],
            "innerInstructions": [{"index": ixs.index(pay), "instructions": [{"programIdIndex": i_tok, "accounts": tc_accounts,
                                                                  "data": sol.b58encode(tc_data), "stackHeight": 2}]}]
            if inner else [] + ([{"index": ixs.index(ata[0]), "instructions": [   # the rent from the fee payer (CPI)
                {"programIdIndex": i_tok, "accounts": [0, i_dst], "data": sol.b58encode(b"\x00"), "stackHeight": 2}]}]
                if ata_inner else []),
            "loadedAddresses": loaded or {"writable": [], "readonly": []}}}
        d["settlement"] = {"success": True, "transaction": sol.b58encode(full[1:65]),
                           "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"}
    return d
