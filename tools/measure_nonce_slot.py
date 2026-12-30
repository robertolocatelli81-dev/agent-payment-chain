"""Where a token keeps the state of its EIP-3009 nonces (SPEC 32.32): the base slot of
mapping(address => mapping(bytes32 => ...)), read back from nonces the token itself logged as used. Read only and free.

  APC_SIGLIB=... python3 tools/measure_nonce_slot.py RPC.json OUT.json [KNOWN.json]

RPC.json: {network: [endpoint, ...]}, yours. A row is `measured` when, at one base slot only of those tried (0 to 399, ten at a time, up to the first ten with an answer), every used nonce found reads
non-zero and the same nonce with its last bit turned reads zero (the control). Where no used nonce is found the token is asked:
`authorizationState` in an eth_call whose state holds 1 at the slot of one base answers 1 at that base only, and 0 with nothing
set (the control). Where both ways answer they must agree. KNOWN.json: {"network asset": [[payer, nonce], ...]}, payments known to be executed, for a token whose log is too far
back to search: read on chain like the others. `implementation` is the slot and the value of the
proxy's pointer, or null where neither known pointer is set. Any other outcome is named, never guessed."""
import concurrent.futures
import json
import os
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
import apc_siglib  # noqa: E402
apc_siglib.guard("tools/measure_nonce_slot", __name__ == "__main__")
import apc_assets  # noqa: E402
import apc_l1proof as lp  # noqa: E402
from apc_block import keccak256  # noqa: E402

USED = "0x" + keccak256(b"AuthorizationUsed(address,bytes32)").hex()
POINTERS = (0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc,                          # EIP-1967
            int.from_bytes(keccak256(b"org.zeppelinos.proxy.implementation"), "big"))


def post(url, calls):
    """The results, in order; ValueError when any is missing. Batches of ten: public nodes refuse or cut longer ones."""
    if len(calls) > 10:
        return post(url, calls[:10]) + post(url, calls[10:])
    body = json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)]).encode()
    why = "no answer"
    for wait in (0, 2, 5):
        time.sleep(wait)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "rpc-client"}), timeout=20) as r:
                got = json.loads(apc_siglib.read_reply(r, 1 << 24))
            if isinstance(got, list) and len(got) == len(calls) and all("result" in x for x in got):
                return [x["result"] for x in sorted(got, key=lambda x: x["id"])]
            why = json.dumps(got)[:120]
        except (OSError, ValueError, KeyError, TypeError) as e:
            why = str(e)[:120]
    raise ValueError(why)


def slot(authorizer, nonce, base):
    return "0x%064x" % lp.mapping_slot(bytes.fromhex(nonce[2:]), lp.mapping_slot(bytes.fromhex(authorizer[2:]).rjust(32, b"\0"), base))


def used(url, asset, head, want=3):
    """The latest nonces the token logged as used: windows back from the head, smaller when the node refuses the size."""
    found, hi, size, asked = [], head, 10000, 0
    while hi > 0 and len(found) < want and asked < 40:
        asked += 1
        try:
            logs = post(url, [("eth_getLogs", [{"address": asset, "topics": [USED], "fromBlock": hex(max(hi - size + 1, 0)), "toBlock": hex(hi)}])])[0]
        except ValueError:
            if size <= 10:
                raise
            size //= 10
            continue
        found += [("0x" + x["topics"][1][-40:], x["topics"][2]) for x in reversed(logs)]
        hi -= size
    return list(dict.fromkeys(found))[:want]


def asked(url, asset, at):
    """The bases at which the token itself reads a word put there for this call only (state override: nothing is written)."""
    who, nonce = "0x" + "5a" * 20, "0x" + "c3" * 32
    data = "0x" + keccak256(b"authorizationState(address,bytes32)")[:4].hex() + who[2:].rjust(64, "0") + nonce[2:]
    say = lambda b: ("eth_call", [{"to": asset, "data": data}, at] + ([] if b is None else [{asset: {"stateDiff": {slot(who, nonce, b): "0x%064x" % 1}}}]))  # noqa: E731
    if int(post(url, [say(None)])[0], 16):
        raise ValueError("the control of authorizationState is not 0")
    for lo in range(0, 400, 10):
        hits = [lo + i for i, w in enumerate(post(url, [say(b) for b in range(lo, lo + 10)])) if int(w, 16)]
        if hits:
            return hits
    return []


def measure(key, urls, known=()):
    net, asset = key
    row, why = {"network": net, "asset": asset, "symbol": apc_assets.ASSETS[key][0]}, "no_endpoint"
    for url in urls:
        try:
            chain, head = post(url, [("eth_chainId", []), ("eth_blockNumber", [])])
            if int(chain, 16) != int(net.split(":")[1]):
                raise ValueError("another chain")
            at, hits = "latest", []
            try:
                uses = [tuple(x) for x in known] or used(url, asset, int(head, 16))
            except ValueError:                      # this node does not serve the log
                uses = []
            for lo in range(0, 400, 10) if uses else ():
                words = post(url, [("eth_getStorageAt", [asset, slot(*uses[0], b), at]) for b in range(lo, lo + 10)])
                hits += [lo + i for i, w in enumerate(words) if int(w, 16)]
                if hits:
                    break
            try:
                told_ = asked(url, asset, at)
            except (ValueError, TypeError) as e:    # this node takes no state override, or the token has no such function
                told_, why = None, "not asked: %s" % e
            if uses and told_ is not None and hits != told_:
                return dict(row, outcome="the_two_ways_disagree", used=hits, asked=told_)
            hits = hits if uses else told_ or []
            if len(hits) != 1:
                why = why if told_ is None and not uses else "slot_not_found"
                continue
            other = [(a, "0x%064x" % (int(n, 16) ^ 1)) for a, n in uses]
            words = post(url, [("eth_getStorageAt", [asset, slot(a, n, hits[0]), at]) for a, n in uses + other]) if uses else []
            if not all(int(w, 16) for w in words[:len(uses)]) or any(int(w, 16) for w in words[len(uses):]):
                why = "control_failed"
                continue
            ptr = post(url, [("eth_getStorageAt", [asset, "0x%064x" % p, at]) for p in POINTERS])
            set_ = [("0x%064x" % p, "0x%064x" % int(w, 16)) for p, w in zip(POINTERS, ptr) if int(w, 16)]
            return dict(row, outcome="measured", base=hits[0], nonces=len(uses), asked=told_ is not None, implementation=set_, block=int(head, 16))
        except (ValueError, TypeError, IndexError) as e:
            why = "node: %s" % e
    return dict(row, outcome=why)


def told(row):
    print(row["network"], row["symbol"], row["outcome"], row.get("base", ""), flush=True)
    return row


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 64
    with open(argv[1], encoding="utf-8") as f:
        rpcs = json.load(f)
    known = {}
    if len(argv) == 4:
        with open(argv[3], encoding="utf-8") as f:
            known = json.load(f)
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        res = list(pool.map(lambda k: told(measure(k, rpcs.get(k[0], []), known.get("%s %s" % k, ()))), sorted(apc_assets.ASSETS)))
    with open(argv[2], "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    print("%d measured of %d" % (sum(r["outcome"] == "measured" for r in res), len(res)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
