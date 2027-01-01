"""apc_sample.py: a mandate and a signed payment to try the programs with (SPEC 32.60 (c)). Everything in them is invented, and the signed text says so.

  python3 apc_sample.py DIRECTORY [--amount CENTS] [--max CENTS] [--budget UNITS] [--price CENTS] [--no-address]

It writes bundle.json, an AP2 mandate signed by an invented user with a payment signed by an invented account, and user.json, the user's public key:
  python3 apc_guard.py DIRECTORY/bundle.json --user-key DIRECTORY/user.json --state DIRECTORY/state.db --new-state --budget-unit major
--amount: what the agent pays (1250). --max: the most that the user allows for one payment (5000). --budget: the most in all, in whole dollars. --price: the user states this exact
amount instead of a range. --no-address: the user's mandate does not name the address to pay. The network is Base Sepolia, a test network; the keys are made for this run and not
kept, and the account has nothing: the payment cannot be made. Exit 0: written. Exit 64: usage, a file already there, or a library that is missing."""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import time

import apc_siglib
apc_siglib.guard("apc_sample", __name__ == "__main__")  # SPEC 32.12 (f)
import apc_arguments  # noqa: E402
import apc_mandate  # noqa: E402
import apc_verify as av  # noqa: E402
from nucleo.files import private_tmpdir  # noqa: E402
from lib.secp256k1 import N, public_key_to_address, recover_public_key, sign  # noqa: E402

NETWORK, TOKEN, DOMAIN = "eip155:84532", "0x036cbd53842c5426634e7929541ec2318f3dcf7e", ("USDC", "2")      # test USDC on Base Sepolia: no value
SHOP = {"id": "invented-shop", "name": "Invented Shop (test data, no such merchant)", "website": "https://shop.example"}
PAYEE = "0x" + av.keccak256(b"an invented payee of agent-payment-chain, nobody has its key")[-20:].hex()


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _token(key, typ, content, **top):
    """An SD-JWT in the form of the AP2 SDK: the content in one disclosure of `delegate_payload`, ES256."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    d = _b64(json.dumps([_b64(os.urandom(12)), content]).encode("utf-8"))
    body = dict(top, _sd_alg="sha-256", delegate_payload=[{"...": _b64(hashlib.sha256(d.encode("ascii")).digest())}])
    head = ".".join(_b64(json.dumps(x).encode("utf-8")) for x in ({"alg": "ES256", "typ": typ}, body))
    r, s = decode_dss_signature(key.sign(head.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    return "%s.%s~%s~" % (head, _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")), d)


def _payer():
    """(private number, address) of an account made now."""
    k, h = secrets.randbelow(N - 1) + 1, bytes(31) + b"\x01"
    return k, public_key_to_address(recover_public_key(h, *sign(h, k, secrets.randbelow(N - 1) + 1)), av.keccak256)


def sample(now, amount=1250, top=5000, budget=None, price=None, address=True):
    """(bundle, the user's public key). `now`: Unix seconds; the mandate lasts an hour from it."""
    from cryptography.hazmat.primitives.asymmetric import ec
    mod = apc_mandate._load()[0]
    if mod is None:
        raise ValueError("ap2-evidence-pack is not usable: %s" % apc_mandate.cause())
    user, agent = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    jwks = []
    for k in (user, agent):
        p = k.public_key().public_numbers()
        jwks.append({"kty": "EC", "crv": "P-256", "x": _b64(p.x.to_bytes(32, "big")), "y": _b64(p.y.to_bytes(32, "big"))})
    private, payer = _payer()
    used = {"id": "%s:%s" % (NETWORK, payer.lower()), "type": "x402", "description": "invented account, test data", "payee_address": PAYEE}
    known = used if address else {k: v for k, v in used.items() if k != "payee_address"}
    cons = [{"type": "payment.allowed_payees", "allowed": [SHOP]}, {"type": "payment.allowed_payment_instruments", "allowed": [known]}]
    if price is None:
        cons.append({"type": "payment.amount_range", "currency": "USD", "min": 0, "max": top})
    if budget is not None:
        cons += [{"type": "payment.budget", "max": budget, "currency": "USD"}, {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"}]
    exact = {} if price is None else {"payment_amount": {"amount": price, "currency": "USD"}}
    opened = _token(user, "example+sd-jwt", dict({"vct": "mandate.payment.open.1", "constraints": cons, "cnf": {"jwk": jwks[1]}, "iat": now, "exp": now + 3600}, **exact))
    closed = _token(agent, "kb+sd-jwt", {"vct": "mandate.payment.1", "transaction_id": "invented-order-" + secrets.token_hex(8), "payee": SHOP, "payment_amount": {"amount": amount, "currency": "USD"},
                                         "payment_instrument": used}, iat=now, aud="invented-credential-provider", nonce=secrets.token_hex(8), sd_hash=_b64(hashlib.sha256(opened.encode("ascii")).digest()))
    chain = opened[:-1] + "~~" + closed
    t = private_tmpdir("apc-sample-")
    try:
        path = os.path.join(t, "pack.json")
        mod.build_evidence([{"name": "open_payment", "sd_jwt": opened}, {"name": "closed_payment", "sd_jwt": closed}], path, keys={"open_payment": jwks[0], "closed_payment": jwks[1]})
        with open(path, encoding="utf-8") as fh:
            pack = json.load(fh)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    units = amount * 10 ** 4
    au = {"from": payer, "to": PAYEE, "value": str(units), "validAfter": "0", "validBefore": str(now + 3600), "nonce": "0x" + av.keccak256(chain.encode("ascii")).hex()}
    digest = av.signing_digest({"name": DOMAIN[0], "version": DOMAIN[1], "chainId": int(NETWORK.split(":")[1]), "verifyingContract": TOKEN}, "TransferWithAuthorization", av.TYPES,
                               dict(au, value=units, validAfter=0, validBefore=now + 3600), av.DOMAIN4)
    r, s, v = sign(digest, private, secrets.randbelow(N - 1) + 1)
    pay = {"x402Version": 2, "accepted": {"scheme": "exact", "network": NETWORK, "amount": str(units), "asset": TOKEN, "payTo": PAYEE, "maxTimeoutSeconds": 60, "extra": {"name": DOMAIN[0], "version": DOMAIN[1]}},
           "payload": {"signature": "0x" + (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + v])).hex(), "authorization": au}}
    return {"bundle_version": "apc-0.1", "payment_payload": pay, "mandate": {"profile": apc_mandate.PROFILE, "pack": pack, "chain": chain}}, jwks[0]


def main(argv):
    if apc_arguments.refused("apc_sample", argv[1:]):
        return 64
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    a, opt, names = argv[1:], {}, {"--amount": "amount", "--max": "top", "--budget": "budget", "--price": "price"}
    try:
        folder = a.pop(0) if a and not a[0].startswith("-") else None
        while a:
            k = a.pop(0)
            if k == "--no-address" and "address" not in opt:
                opt["address"] = False
            elif k in names and names[k] not in opt and a and re.fullmatch("[1-9][0-9]{0,8}", a[0]):
                opt[names[k]] = int(a.pop(0))
            else:
                folder = None
                break
        if not folder or {"top", "price"} <= set(opt):
            raise ValueError("usage: apc_sample.py DIRECTORY [--amount CENTS] [--max CENTS | --price CENTS] [--budget UNITS] [--no-address] (--help)")
        paths = [os.path.join(folder, n) for n in ("bundle.json", "user.json")]
        if any(map(os.path.lexists, paths)):
            raise ValueError("%s: bundle.json or user.json is already there" % folder)
        docs = sample(int(time.time()), **opt)
        os.makedirs(folder, exist_ok=True)
        for path, doc in zip(paths, docs):
            with open(path, "x", encoding="utf-8", newline="\n") as fh:
                json.dump(doc, fh, indent=1, sort_keys=True)
                fh.write("\n")
    except (OSError, ValueError, ImportError) as e:
        print("apc_sample: nothing written: %s" % e, file=sys.stderr)
        return 64
    print("written: %s (invented data, no payment was made)" % ", ".join(paths))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
