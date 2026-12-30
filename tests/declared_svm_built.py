"""Solana bundles that say what the signed message does not (SPEC 32.49). Everything is invented here, the keys, the accounts and the block.
Needs neither the real corpus nor cryptography."""
import base64
import hashlib

from tests.svm_built import Key as SolKey, built, message
import apc_solana as sol

SOL_VICTIM = sol.b58encode(hashlib.sha256(b"a wallet nobody here has the key of").digest())


def solana(top=False, amount=1000, chain=True):
    """A Solana payment out of the account of SOL_VICTIM, whose key signed nothing. top: the transfer is a top-level instruction whose authority is not
    one of the signers; else it is said to be made inside the call of a program (the CPI trace is the bundle's own word)."""
    fp, mine, payee, mint, program = SolKey(1), SolKey(2), SolKey(3), SolKey(4), SolKey(20)
    who = sol.b58decode(SOL_VICTIM, 32)
    keys = [fp.pub, mine.pub] + [sol.b58decode(sol.ata(a, mint.addr, sol.SPL_TOKEN), 32) for a in (SOL_VICTIM, payee.addr)] \
        + [who, mint.pub, sol.b58decode(sol.SPL_TOKEN, 32), program.pub]
    data, accounts = b"\x0c" + amount.to_bytes(8, "little") + b"\x06", [2, 5, 3, 4]
    m = message((2, 0, 4), keys, [(6, accounts, data) if top else (7, [1] + accounts + [6], b"\x01")])
    d = built(amount=amount, chain=True)
    sent = [bytes([2]) + s + mine.sign(m) + m for s in (bytes(64), fp.sign(m))]
    d["payment_payload"]["payload"]["transaction"] = base64.b64encode(sent[0]).decode()
    ct = d["chain_tx"]
    ct["transaction"], d["settlement"]["transaction"] = base64.b64encode(sent[1]).decode(), sol.b58encode(sent[1][1:65])
    for k in ("preTokenBalances", "postTokenBalances"):
        ct["meta"][k][0]["accountIndex"] = 3
    if not top:
        ct["meta"]["innerInstructions"] = [{"index": 0, "instructions": [{"programIdIndex": 6, "accounts": accounts, "data": sol.b58encode(data), "stackHeight": 2}]}]
    if not chain:
        del d["chain_tx"], d["settlement"]
    return d


def told(amount):
    """A transaction that the payer did sign, a call of a program: that the call moved `amount` is what the bundle says. The signed message is the same whatever `amount` is."""
    d = built(chain=True, inner=True)
    d["payment_payload"]["accepted"]["amount"] = str(amount)
    d["chain_tx"]["meta"]["innerInstructions"][0]["instructions"][0]["data"] = sol.b58encode(b"\x0c" + amount.to_bytes(8, "little") + b"\x06")
    d["chain_tx"]["meta"]["postTokenBalances"][0]["uiTokenAmount"]["amount"] = str(amount)
    return d


def tabled(payee, mint, places=("payee", "mint")):
    """A transfer that the payer did sign, with the accounts of `places` in an address lookup table: what is there is what the bundle says. The signed
    message is the same whoever they are."""
    fp, client = SolKey(1), SolKey(2)
    who = {"source": bytes([99]) * 32, "payee": sol.b58decode(sol.ata(payee.addr, mint.addr, sol.SPL_TOKEN), 32), "mint": mint.pub, "authority": client.pub}
    here = [n for n in who if n not in places and n != "authority"]       # the authority is account 1, the client, unless the table is said to hold it
    keys = [fp.pub, client.pub] + [who[n] for n in here] + [sol.b58decode(sol.SPL_TOKEN, 32)]
    at = {n: 2 + i for i, n in enumerate(here + ["token"] + list(places))}
    m = message((2, 0, 1), keys, [(at["token"], [at["source"], at["mint"], at["payee"], at.get("authority", 1)], b"\x0c" + (1000).to_bytes(8, "little") + b"\x06")], 0,
                [(bytes([7]) * 32, list(range(len(places))), [])])
    d = built(chain=True, loaded={"writable": [sol.b58encode(who[n]) for n in places], "readonly": []})
    d["payment_payload"]["accepted"].update(payTo=payee.addr, asset=mint.addr)
    sent = [bytes([2]) + s + client.sign(m) + m for s in (bytes(64), fp.sign(m))]
    d["payment_payload"]["payload"]["transaction"] = base64.b64encode(sent[0]).decode()
    d["chain_tx"]["transaction"], d["settlement"]["transaction"] = base64.b64encode(sent[1]).decode(), sol.b58encode(sent[1][1:65])
    for k in ("preTokenBalances", "postTokenBalances"):
        d["chain_tx"]["meta"][k][0].update(accountIndex=at["payee"], mint=mint.addr)
    return d
