"""apc_statement.py RPC_URL SOURCE NETWORK ASSET ACCOUNT FROM [TO] > FILE: every movement of ASSET in ACCOUNT, as one node tells it
(apc-spend-statement/1, SPEC 32.30 (f)). FROM and TO are Unix times; read-only JSON-RPC. TO must be at least two minutes ago; on
EVM it must be in a block the node holds final. Without TO: two minutes ago, on EVM the second before the node's final block. Ask the node yourself: the file carries no signature.
Solana: the finalized transactions that name the owner or one of its token accounts of this mint (the associated ones and those
these transactions show), each account from its balance before FROM to its balance now, with no gap. Nothing leaves without the
owner's signature, a delegate's aside: another account of the owner that only a delegate moves is not seen.
EVM: the token's Transfer events, and balanceOf at both ends.
A movement is the net of one transaction: where the token both enters and leaves the account in one transaction, no statement is
made. An answer that does not add up, or a node whose history does not go back to FROM, is an error, not a statement."""
import json
import sys
import time
import urllib.request

import apc_solana as sol

TOKENS = ("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def rpc(url, method, params, tries=8):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for n in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "rpc-client"}), timeout=30) as f:
                r = json.load(f)
        except OSError as e:
            r = {"error": str(e)}
        if "result" in r:
            return r["result"]
        time.sleep(1 + n)
    raise SystemExit("no answer to %s: %s" % (method, json.dumps(r.get("error"))[:200]))


def _flows(t, mine):
    """What the token program's own transfers bring into the accounts `mine` from outside, and take out of them."""
    into = out = 0
    for i in t["transaction"]["message"]["instructions"] + [i for g in t["meta"].get("innerInstructions") or [] for i in g["instructions"]]:
        p = i.get("parsed")
        if i.get("programId") in TOKENS and isinstance(p, dict) and str(p.get("type")).startswith("transfer"):
            f = p["info"]
            n, s, d = int(f["amount"] if "amount" in f else f["tokenAmount"]["amount"]), f["source"] in mine, f["destination"] in mine
            into, out = into + n * (d and not s), out + n * (s and not d)
    return into, out


def solana(url, mint, owner, start, end):
    fin = {"commitment": "finalized"}
    known, order, before, txs = set(), {}, {}, {}
    oldest = rpc(url, "getFirstAvailableBlock", [])     # 0: the whole chain; else the time of a block a little later, still held
    if oldest:
        t = rpc(url, "getBlockTime", [rpc(url, "getBlocks", [oldest + 2000, oldest + 2100])[0]])
        if type(t) is not int or t > start:
            raise SystemExit("this node's history does not go back to FROM")

    def history(addr):                                  # from FROM to now, oldest first, and the last one before FROM
        out, last = [], None
        while True:
            page = rpc(url, "getSignaturesForAddress", [addr, dict(fin, limit=1000, **({"before": last} if last else {}))])
            if any(type(x["blockTime"]) is not int for x in page):
                raise SystemExit("the node gives no time for a transaction of %s" % addr)
            out += [x for x in page if x["err"] is None]
            if not page or page[-1]["blockTime"] < start:       # a short page is not the end: a node may cap its pages
                old = [x["signature"] for x in out if x["blockTime"] < start]
                return [x["signature"] for x in reversed(out) if x["blockTime"] >= start], old[0] if old else None
            last = page[-1]["signature"]

    def read(sig):
        if sig not in txs:
            t = rpc(url, "getTransaction", [sig, dict(fin, encoding="jsonParsed", maxSupportedTransactionVersion=0)])
            if t is None or type(t["blockTime"]) is not int:
                raise SystemExit("the node lists %s and does not have it, or gives no time for it" % sig)
            keys, m = [k["pubkey"] for k in t["transaction"]["message"]["accountKeys"]], t["meta"]
            bal = [{keys[b["accountIndex"]]: int(b["uiTokenAmount"]["amount"]) for b in m[w] if b["mint"] == mint and b.get("owner") == owner}
                   for w in ("preTokenBalances", "postTokenBalances")]
            mine = set(bal[0]) | set(bal[1])
            into, out = _flows(t, mine)
            if start <= t["blockTime"] <= end and into and out:
                raise SystemExit("%s moves the token into the account and out of it: not a statement" % sig)
            if start <= t["blockTime"] <= end and into - out != sum(bal[1].values()) - sum(bal[0].values()):
                raise SystemExit("%s moves the token in a way this tool does not read" % sig)
            txs[sig] = (t["blockTime"], bal)
            todo.extend(mine - set(order))
            known.update(mine)
        return txs[sig]

    todo = [owner] + [sol.ata(owner, mint, p) for p in TOKENS]
    while todo:
        addr = todo.pop()
        if addr not in order:
            order[addr], before[addr] = history(addr)
            for sig in order[addr] + [before[addr]] * (before[addr] is not None):
                read(sig)
    out = []
    for addr in sorted(known):
        info = rpc(url, "getAccountInfo", [addr, dict(fin, encoding="jsonParsed")])["value"]
        now = int(info["data"]["parsed"]["info"]["tokenAmount"]["amount"]) if info and info["owner"] in TOKENS else 0
        last = None if before[addr] is None else read(before[addr])[1][1].get(addr, 0)
        moves, first = [], last or 0
        closing = first
        for sig in order[addr]:
            t, (pre, post) = read(sig)
            a, b = pre.get(addr, 0), post.get(addr, 0)
            if last is None and a:                      # nothing listed before FROM: the account begins here, empty
                raise SystemExit("the node's history of %s does not go back to FROM" % addr)
            if last is not None and a != last:
                raise SystemExit("a movement is missing before %s" % sig)
            last = b
            if t <= end:
                closing = b
                if a != b:
                    moves.append({"transaction": sig, "time": t, "change": b - a})
        if (last or 0) != now:                          # to the balance now: a movement the node left out shows here
            raise SystemExit("the balance is not the one of the last movement: %s" % addr)
        out.append({"address": addr, "opening": first, "closing": closing, "movements": moves})
    return out


def evm(url, network, asset, owner, start, end):
    if int(rpc(url, "eth_chainId", []), 16) != int(network.split(":")[1]):
        raise SystemExit("the node is of another network")
    head = int(rpc(url, "eth_getBlockByNumber", ["finalized", False])["number"], 16)     # a block not final can still be undone
    when = lambda n: int(rpc(url, "eth_getBlockByNumber", [hex(n), False])["timestamp"], 16)

    def first(t):                                       # the first block at or after the time t
        step, hi = 1, head + 1                          # backwards from the head: a node may have dropped the old blocks
        while hi - step > 0 and when(hi - step) >= t:
            hi, step = hi - step, step * 2
        lo = max(hi - step, 0)
        while lo < hi:
            mid = (lo + hi) // 2
            lo, hi = (mid + 1, hi) if when(mid) < t else (lo, mid)
        return lo
    a, b = first(start), first(end + 1) - 1
    if b >= head:
        raise SystemExit("TO is not yet in a block this node holds final")
    topic, logs = "0x" + owner[2:].lower().rjust(64, "0"), {}
    lo, size = a, 10000                                 # Base makes a block every 200 ms: 200 blocks are 40 seconds. Nodes cap the range each at its own size
    while lo <= b:
        try:
            got = [x for topics in ([TRANSFER, topic], [TRANSFER, None, topic]) for x in rpc(url, "eth_getLogs", [
                {"address": asset, "fromBlock": hex(lo), "toBlock": hex(min(b, lo + size - 1)), "topics": topics}], 8 if size == 200 else 2)]
        except SystemExit:
            if size == 200:
                raise
            size = max(size // 5, 200)
            continue
        logs.update({(int(x["blockNumber"], 16), int(x["logIndex"], 16)): x for x in got})
        lo += size
    balance = lambda n: int(rpc(url, "eth_call", [{"to": asset, "data": "0x70a08231" + topic[2:]}, hex(n)]), 16)
    net, times, ways = {}, {}, {}
    for (n, _), x in sorted(logs.items()):
        way = (x["topics"][2] == topic) - (x["topics"][1] == topic)
        v = int(x["data"], 16) * way
        if {1, -1} <= ways.setdefault(x["transactionHash"], set()) | {way}:
            raise SystemExit("%s moves the token into the account and out of it: not a statement" % x["transactionHash"])
        ways[x["transactionHash"]].add(way)
        net[x["transactionHash"]] = net.get(x["transactionHash"], 0) + v
        times.setdefault(x["transactionHash"], when(n))
    out = {"address": owner.lower(), "opening": balance(a - 1), "closing": balance(b),
           "movements": [{"transaction": t, "time": times[t], "change": v} for t, v in net.items() if v]}
    if out["opening"] + sum(net.values()) != out["closing"]:
        raise SystemExit("the movements do not give the balance")
    return [out]


def main(argv):
    if len(argv) not in (7, 8) or not all(x.isdigit() for x in argv[6:]):
        print(__doc__.split(":")[0], file=sys.stderr)
        return 64
    url, source, network, asset, account, start = argv[1:7]
    start, end = int(start), int(argv[7]) if len(argv) == 8 else int(time.time()) - 120
    if len(argv) == 7 and not network.startswith("solana:"):
        # no TO given: up to the last second before the block the node holds final (often minutes behind), not past two minutes ago
        end = min(end, int(rpc(url, "eth_getBlockByNumber", ["finalized", False])["timestamp"], 16) - 1)
    if end > time.time() - 120 or start > end:
        print("TO must be at least two minutes ago, and not before FROM", file=sys.stderr)
        return 64
    if network.startswith("solana:"):
        if rpc(url, "getGenesisHash", [])[:32] != network.split(":")[1]:
            raise SystemExit("the node is of another network")
        accounts = solana(url, asset, account, start, end)
    else:
        accounts = evm(url, network, asset, account, start, end)
    print(json.dumps({"format": "apc-spend-statement/1", "source": source, "network": network, "asset": asset, "account": account,
                      "from_time": start, "to_time": end, "accounts": accounts}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
