"""Which tokens of a list take an EIP-3009 signature, and under which EIP-712 domain (SPEC section 19). Read only and
free: eth_call with a throwaway key and value 0, nothing is sent, no account is needed.

  APC_SIGLIB=... python3 tools/measure_assets.py LIST.json RPC.json OUT.json

LIST.json: [[network, asset, symbol, source], ...]. RPC.json: {network: [endpoint, ...]}, yours: none is written here,
their terms are yours. A row of OUT.json is `measured` when the low-s signature is taken and the same one with s + 1 is
reverted (the control); `high_s_refused` is what the token did with n - s. Any other outcome is named, never guessed."""
import concurrent.futures
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_siglib  # noqa: E402
apc_siglib.guard("tools/measure_assets", __name__ == "__main__")
import apc_verify as av  # noqa: E402
from lib.eip712 import domain_separator  # noqa: E402
from lib.secp256k1 import GX, GY, _mul, sign  # noqa: E402

SIG = b"transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)"
TO = "0x" + "11" * 20
UNTIL = 2 ** 40


def post(url, method, params):
    """The JSON-RPC reply, or None when no reply says anything of the token (network, limits)."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for wait in (0, 2, 5):
        time.sleep(wait)
        try:
            req = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "curl/8"})
            with urllib.request.urlopen(req, timeout=15) as r:
                raw = apc_siglib.read_reply(r, 1 << 20)
        except urllib.error.HTTPError as e:
            try:
                raw = apc_siglib.read_reply(e, 1 << 20)
            except OSError:
                continue
        except OSError:
            continue
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if isinstance(d, dict) and (isinstance(d.get("result"), str) or reverted(d)):
            return d
    return None


def reverted(d):
    e = d.get("error")
    return isinstance(e, dict) and (e.get("code") == 3 or "revert" in str(e.get("message")).lower())


def text(d):
    """An ABI string result, or None."""
    try:
        b = bytes.fromhex(d["result"][2:])
        n = int.from_bytes(b[32:64], "big")
        return b[64:64 + n].decode("utf-8") if 0 < n <= len(b) - 64 else None
    except (KeyError, TypeError, ValueError):
        return None


def word(n):
    return n.to_bytes(32, "big")


def measure(row, rpcs, ask=post):
    net, asset, symbol, source = row
    asset = asset.lower()
    chain = int(net.split(":")[1])
    out = {"network": net, "asset": asset, "listed_symbol": symbol, "source": source}
    url = next((u for u in rpcs.get(net, []) if (ask(u, "eth_chainId", []) or {}).get("result") == hex(chain)), None)
    if url is None:
        return dict(out, outcome="no_endpoint")

    def call(data):
        return ask(url, "eth_call", [{"to": asset, "data": "0x" + data.hex()}, "latest"])

    def view(sig):
        return call(av.keccak256(sig)[:4]) or {}
    code = (ask(url, "eth_getCode", [asset, "latest"]) or {}).get("result")
    if code in (None, "0x"):
        return dict(out, outcome="no_reply" if code is None else "no_contract")
    out["symbol"], name, version = text(view(b"symbol()")), text(view(b"name()")), text(view(b"version()"))
    dec = view(b"decimals()").get("result")
    out["decimals"] = int(dec, 16) if isinstance(dec, str) and len(dec) == 66 else None
    live = view(b"DOMAIN_SEPARATOR()").get("result")
    key = secrets.randbelow(av.SECP_N - 1) + 1
    x, y = _mul(key, (GX, GY))
    frm = "0x" + av.keccak256(word(x) + word(y))[-20:].hex()
    nonce = secrets.token_bytes(32)
    msg = {"from": frm, "to": TO, "value": 0, "validAfter": 0, "validBefore": UNTIL, "nonce": "0x" + nonce.hex()}

    def send(v, r, s):
        return call(av.keccak256(SIG)[:4] + bytes(12) + bytes.fromhex(frm[2:]) + bytes(12) + bytes.fromhex(TO[2:]) + word(0)
                    + word(0) + word(UNTIL) + nonce + word(v) + word(r) + word(s))
    own = view(b"eip712Domain()").get("result")               # ERC-5267, when the token has it
    try:
        b = bytes.fromhex(own[2:])
        o1, o2 = (int.from_bytes(b[i:i + 32], "big") for i in (32, 64))
        own = tuple(b[o + 32:o + 32 + int.from_bytes(b[o:o + 32], "big")].decode("utf-8") for o in (o1, o2))
    except (TypeError, ValueError):
        own = ("", "")
    silent = False
    for n in dict.fromkeys(x for x in (own[0], name, symbol, out["symbol"]) if x):
        for v in dict.fromkeys(x for x in (own[1], version, "1", "2", "3") if x):
            dom = {"name": n, "version": v, "chainId": chain, "verifyingContract": asset}
            if isinstance(live, str) and len(live) == 66 and domain_separator(dom, av.DOMAIN4).hex() != live[2:]:
                continue
            r, s, rec = sign(av.signing_digest(dom, "TransferWithAuthorization", av.TYPES, msg, av.DOMAIN4), key,
                             secrets.randbelow(av.SECP_N - 1) + 1)
            if s > av.SECP_N // 2:
                s, rec = av.SECP_N - s, rec ^ 1
            low = send(27 + rec, r, s)
            silent = silent or low is None
            if low is None or "result" not in low:
                continue
            bad, high = send(27 + rec, r, s + 1), send(27 + (rec ^ 1), r, av.SECP_N - s)
            if bad is None or high is None:
                return dict(out, outcome="no_reply")
            if "result" in bad:
                return dict(out, outcome="control_failed")       # it returns for any signature
            return dict(out, outcome="measured", name=n, version=v, high_s_refused="result" not in high)
    if silent:
        return dict(out, outcome="no_reply")
    state = call(av.keccak256(b"authorizationState(address,bytes32)")[:4] + bytes(12) + bytes.fromhex(frm[2:]) + nonce)
    if state is None:
        return dict(out, outcome="no_reply")
    # EIP-3009 requires authorizationState: a token that answers has the functions, under a domain not found here
    return dict(out, outcome="domain_not_found" if state.get("result") == "0x" + "0" * 64 else "not_eip3009")


def main(argv):
    if len(argv) != 4:
        sys.exit(__doc__)
    with open(argv[1], encoding="utf-8") as f, open(argv[2], encoding="utf-8") as g:
        rows, rpcs = json.load(f), json.load(g)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        res = list(pool.map(lambda row: measure(row, rpcs), rows))
    with open(argv[3], "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
        f.write("\n")
    count = {}
    for r in res:
        count[r["outcome"]] = count.get(r["outcome"], 0) + 1
    print(json.dumps(count, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv)
