"""Bundles in which whoever writes them signs for an account that is not theirs (SPEC 32.49). Everything is invented here, the keys, the accounts and
the block: no chain saw any of it. VICTIM is an address nobody here has a key for."""
import hashlib

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tools import synth_mandate_block as SB
import apc_mandate as am
import apc_verify as av

K, VICTIM, ATTACKER, SETTLER = av.keccak256, "0x" + "5a" * 20, 0xA77AC, 0x5E771E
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


def with_mandate(cents=1250, chain="block"):
    """A forged payment under a mandate that the user and the agent did sign: only the signature of the account that pays is false."""
    inst = dict(T.INSTRUMENT, id="eip155:8453:" + VICTIM, payee_address=T.PAYEE)
    o = T.issue(T.open_content(T.BASE[:2] + [{"type": "payment.allowed_payment_instruments", "allowed": [inst]}]))
    hop, text = T.present(o, T.closed_content(cents, payment_instrument=inst))
    pack = T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, None)
    return dict(forged(payload=T.payload(text, cents * 10000), chain=chain), mandate={"profile": am.PROFILE, "pack": pack, "chain": text})
