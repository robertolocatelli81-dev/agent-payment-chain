"""Bundles in which whoever writes them signs for an account that is not theirs (SPEC 32.49). Everything is invented here, the keys, the accounts and
the block: no chain saw any of it. VICTIM is an address nobody here has a key for."""
import base64
import hashlib

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tools import synth_mandate_block as SB
from tests.svm_built import Key as SolKey, built, message
import apc_mandate as am
import apc_solana as sol
import apc_verify as av

K, VICTIM, ATTACKER, SETTLER = av.keccak256, "0x" + "5a" * 20, 0xA77AC, 0x5E771E
SOL_VICTIM = sol.b58encode(hashlib.sha256(b"a wallet nobody here has the key of").digest())
PROXY = "0x363d3d373d3d363d7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc545af43d6000803e6038573d6000fd5b3d6000f3"
DELEGATED = "0xef0100" + next(iter(av.WALLET_7702))[2:]
FORMS = ("address", "compact", "passkey")


def w(n):
    return n.to_bytes(32, "big")


def tail(b):
    return w(len(b)) + b + bytes(-len(b) % 32)


def wallet_hash(who, digest):
    """What CoinbaseSmartWallet.isValidSignature recovers over, written from ERC1271.sol, not taken from the verifier."""
    dom = K(K(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)") + K(b"Coinbase Smart Wallet") + K(b"1") + w(8453) + SB.word(who))
    return K(b"\x19\x01" + dom + K(K(b"CoinbaseSmartWalletMessage(bytes32 hash)") + digest))


def signer(form, who=VICTIM, key=ATTACKER, index=0):
    """(the owner that the attacker declares, digest -> the bytes the wallet would read)."""
    passkey = T.Key() if form == "passkey" else None

    def sign(digest):
        h = wallet_hash(who, digest)
        if passkey is not None:
            ad = hashlib.sha256(b"keys.coinbase.com").digest() + b"\x05" + bytes(4)
            cdj = b'{"type":"webauthn.get","challenge":"' + T.b64u(h).encode() + b'","origin":"https://keys.coinbase.com"}'
            r, s = T.decode_dss_signature(passkey.sk.sign(ad + hashlib.sha256(cdj).digest(), T.ec.ECDSA(T.hashes.SHA256())))
            n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
            s = min(s, n - s)
            data = w(32) + w(0xc0) + w(0xc0 + len(tail(ad))) + w(cdj.index(b'"challenge"')) + w(1) + w(r) + w(s) + tail(ad) + tail(cdj)
        else:
            r, s, rec = SB.sig65(h, key)
            if s > av.SECP_N // 2:
                s, rec = av.SECP_N - s, rec ^ 1
            data = w(r) + (w(s | rec << 255) if form == "compact" else w(s) + bytes([27 + rec]))
        return w(32) + w(index) + w(64) + tail(data)
    if passkey is None:
        return w(32) + w(32) + SB.word(SB.addr(key)), sign
    n = passkey.sk.public_key().public_numbers()
    return w(32) + w(64) + w(n.x) + w(n.y), sign


def payer_wallet(who, owner, code, block, index=0):
    read = {"to": who, "data": "0x" + K(b"ownerAtIndex(uint256)")[:4].hex() + w(index).hex()}
    return {"owner_index": str(index), "code": {"method": "eth_getCode", "params": [who, block], "result": code},
            "implementation": {"method": "eth_getStorageAt", "params": [who, av.ERC1967_SLOT, block], "result": "0x" + SB.word(next(iter(av.WALLET_IMPL))).hex()},
            "owner": {"method": "eth_call", "params": [read, block], "result": "0x" + owner.hex()}}


def forged(form="address", code=PROXY, value=999 * 10 ** 6, chain="block", who=VICTIM, payload=None, when=None, batch=False, key=ATTACKER):
    """A payment of `value` units of USDC that the account `who` never signed. chain: "block" (transaction, receipt, logs and block header invented),
    "tx" (transaction and logs) or None (the payload alone)."""
    owner, sign = signer(form, who, key)
    pp = T.payload("forged", value) if payload is None else payload
    d = SB.settled(pp, who, SETTLER, when or T.NOW, batch, sign)
    d["payer_wallet"] = payer_wallet(who, owner, code, d["chain_tx"]["tx"]["blockNumber"])
    if chain != "block":
        d["bundle_version"] = "apc-0.2"
        del d["inclusion"]
    if chain is None:
        del d["chain_tx"], d["settlement"]
    return d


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


def with_mandate(cents=1250, chain="block"):
    """A forged payment under a mandate that the user and the agent did sign: only the signature of the account that pays is false."""
    inst = dict(T.INSTRUMENT, id="eip155:8453:" + VICTIM, payee_address=T.PAYEE)
    o = T.issue(T.open_content(T.BASE[:2] + [{"type": "payment.allowed_payment_instruments", "allowed": [inst]}]))
    hop, text = T.present(o, T.closed_content(cents, payment_instrument=inst))
    pack = T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, None)
    return dict(forged(payload=T.payload(text, cents * 10000), chain=chain), mandate={"profile": am.PROFILE, "pack": pack, "chain": text})
