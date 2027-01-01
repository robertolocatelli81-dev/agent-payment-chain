"""apc_statement.py RPC_URL SOURCE NETWORK ASSET ACCOUNT FROM [TO] > FILE: every movement of ASSET in ACCOUNT, as one node tells it
(apc-spend-statement/1, SPEC 32.30 (f); on EVM apc-spend-statement/3, SPEC 32.68). FROM and TO are Unix times; read-only JSON-RPC. TO must be at least two minutes ago; on
EVM it must be in a block the node holds final. Without TO: two minutes ago, on EVM the second before the node's final block. Ask the node yourself: the file carries no signature.
Solana: the finalized transactions that name the owner or one of its token accounts of this mint (the associated ones and those
these transactions show), each account from its balance before FROM to its balance now, with no gap. One that names no token program
moves no token and is left out: anyone can name any account (SPEC 32.65). Nothing leaves without the
owner's signature, a delegate's aside: another account of the owner that only a delegate moves is not seen,
nor one closed since, or given to another owner, of which the node lists nothing.
EVM: the token's Transfer events, each a movement with its log index and the other address, and balanceOf at both ends.
Hedera: RPC_URL is a mirror node (https://mainnet-public.mirrornode.hedera.com); the movements between its balance snapshots around FROM and TO must give the
difference between them. TO: at most its last snapshot (one about every 15 minutes), which is taken when no TO is given.
On Solana and Hedera a movement is the net of one transaction: where the token both enters and leaves the account in one transaction, no statement is
made. An answer that does not add up, or a node whose history does not go back to FROM, is an error, not a statement. What a
node leaves out of every list, and leaves the balance as it was, is not seen: ask two nodes."""
import json
import re
import sys
import time
import urllib.request

import apc_solana as sol
import apc_arguments  # noqa: E402

TOKENS = ("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
USED = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5"          # AuthorizationUsed(address,bytes32)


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


def get(url, path, tries=8):
    for n in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url.rstrip("/") + path, headers={"User-Agent": "rpc-client"}), timeout=60) as f:
                return json.load(f)
        except OSError as e:
            why = str(e)
        time.sleep(1 + n)
    raise SystemExit("no answer to %s: %s" % (path.split("?")[0], why))


def hedera_id(x):
    """The transaction id as the Hedera SDK writes it; a mirror node writes 0.0.N-seconds-nanos and the rest beside it."""
    who, s, ns = x["transaction_id"].split("-")
    return "%s@%s.%s%s%s" % (who, s, ns, "?scheduled" if x["scheduled"] else "", "/%d" % x["nonce"] if x["nonce"] else "")


def _snapshot(url, asset, owner, bound):
    """(time in nanoseconds, balance) of a balance snapshot the bound allows; None when the account is in none of them."""
    ask = "balances?account.id=%s&timestamp=%s&limit=1" % (owner, bound)
    d = {} if asset == "0.0.0" else get(url, "/api/v1/tokens/%s/%s" % (asset, ask))
    if not d.get("balances"):
        d = get(url, "/api/v1/" + ask)                  # HBAR, or an account that does not hold the token: the list says so, unless it is cut
        if not d.get("balances"):
            return None
        held = [t["token_id"] for t in d["balances"][0]["tokens"]]
        if asset != "0.0.0" and (asset in held or any(      # the list is cut, at 50 today, and anyone can send tokens (SPEC 32.65 (c))
                t["token_id"] != asset or _ns(t["created_timestamp"]) <= _ns(d["timestamp"]) for t in get(url, "/api/v1/accounts/%s/tokens?token.id=%s" % (owner, asset))["tokens"])):
            raise SystemExit("the node has no balance of the account at %s" % bound)
        d["balances"][0]["balance"] *= asset == "0.0.0"
    if d["balances"][0]["account"] != owner:
        raise SystemExit("the node answers for another account")
    return _ns(d["timestamp"]), d["balances"][0]["balance"]


def _ns(t):
    return int(t.split(".")[0]) * 10 ** 9 + int(t.split(".")[1])


def _opened(url, owner, start):
    """An account younger than every snapshot before `start` held nothing before it was made (SPEC 32.71): (that moment, 0)."""
    d = get(url, "/api/v1/accounts/%s?limit=1&transactions=false" % owner)
    if d["account"] != owner:
        raise SystemExit("the node answers for another account")
    if not d["created_timestamp"]:
        raise SystemExit("the node has no balance of the account at lt:%d" % start)
    return _ns(d["created_timestamp"]) - 1, 0


def hedera(url, asset, owner, start, end):
    a, first = _snapshot(url, asset, owner, "lt:%d" % start) or _opened(url, owner, start)
    newest = _snapshot(url, asset, owner, "gte:%d" % (end + 1))         # the newest snapshot there is
    if newest is None:
        raise SystemExit("the node has no balance of the account at gte:%d" % (end + 1))
    b, last = newest
    path, moves, prev = "/api/v1/transactions?account.id=%s&timestamp=gt:%d.%09d&timestamp=lte:%d.%09d&limit=100&order=asc" % (owner, *divmod(a, 10 ** 9), *divmod(b, 10 ** 9)), [], a
    while path:
        d = get(url, path)
        for x in d["transactions"]:
            t, rows = _ns(x["consensus_timestamp"]), x["transfers"] if asset == "0.0.0" else [r for r in x["token_transfers"] if r["token_id"] == asset]
            if not prev < t <= b:
                raise SystemExit("the node's list is not in order, or outside the time asked")
            prev, mine = t, [r["amount"] for r in rows if r["account"] == owner]
            if mine and min(mine) < 0 < max(mine):
                raise SystemExit("%s moves the token into the account and out of it: not a statement" % hedera_id(x))
            if sum(mine):
                moves.append((t, hedera_id(x), sum(mine)))
        path = d["links"]["next"]
    if first + sum(m[2] for m in moves) != last:
        raise SystemExit("the movements do not give the balance")
    inside = [m for m in moves if start * 10 ** 9 <= m[0] < (end + 1) * 10 ** 9]
    opening = first + sum(m[2] for m in moves if m[0] < start * 10 ** 9)
    return [{"address": owner, "opening": opening, "closing": opening + sum(m[2] for m in inside),
             "movements": [{"transaction": i, "time": t // 10 ** 9, "change": n} for t, i, n in inside]}]


def _flows(t, mine):
    """What the token program's own transfers bring into the accounts `mine` from outside, and take out of them."""
    into = out = 0
    rows = [i.get("parsed") for i in t["transaction"]["message"]["instructions"] + [i for g in t["meta"].get("innerInstructions") or [] for i in g["instructions"]]
            if i.get("programId") in TOKENS]
    for p in [q for p in rows if isinstance(p, dict) for q in (p["info"]["instructions"] if p.get("type") == "batch" else [p])]:       # a batch holds no batch
        if str(p.get("type")).startswith("transfer"):
            f = p["info"]
            n, s, d = int(f["amount"] if "amount" in f else f["tokenAmount"]["amount"]), f["source"] in mine, f["destination"] in mine
            into, out = into + n * (d and not s), out + n * (s and not d)
    return into, out


def _multisig(t, owner):
    """Whether a token program's instruction shows the owner to be a multisig account of it: that address never signs, its members do; one not parsed shows its accounts alone."""
    return any(i.get("programId") in TOKENS and (owner in (i.get("accounts") or ()) or re.search('"multisig[A-Za-z]*": "%s"' % owner, json.dumps(i)))
               for i in t["transaction"]["message"]["instructions"] + [i for g in t["meta"].get("innerInstructions") or [] for i in g["instructions"]])


def solana(url, mint, owner, start, end):
    fin = {"commitment": "finalized"}
    known, order, before, txs, raw = set(), {}, {}, {}, {}
    wallet = sol.on_curve(sol.b58decode(owner, 32))     # a key signs or does nothing; a program's address can act with no signature of its own
    oldest = rpc(url, "getFirstAvailableBlock", [])     # 0: the whole chain; else the time of a block a little later, still held
    if oldest:
        t = rpc(url, "getBlockTime", [rpc(url, "getBlocks", [oldest + 2000, oldest + 2100])[0]])
        if type(t) is not int or t > start:
            raise SystemExit("this node's history does not go back to FROM")

    def fetch(sig):
        if sig not in raw:
            t = raw[sig] = rpc(url, "getTransaction", [sig, dict(fin, encoding="jsonParsed", maxSupportedTransactionVersion=1)])
            if t is None or type(t["blockTime"]) is not int:
                raise SystemExit("the node lists %s and does not have it, or gives no time for it" % sig)
        return raw[sig]

    def idle(sig):                                      # it names no token program, so it moves no token and the node gives no balances (SPEC 32.65 (a))
        t = fetch(sig)
        return not any(k["pubkey"] in TOKENS for k in t["transaction"]["message"]["accountKeys"]) and not t["meta"]["preTokenBalances"] and not t["meta"]["postTokenBalances"]

    def history(addr):                                  # from FROM to now, oldest first, and the last one before FROM
        out, last = [], None
        while True:
            page = rpc(url, "getSignaturesForAddress", [addr, dict(fin, limit=1000, **({"before": last} if last else {}))])
            if any(type(x["blockTime"]) is not int for x in page):
                raise SystemExit("the node gives no time for a transaction of %s" % addr)
            out += [x for x in page if x["err"] is None]
            old = next((x["signature"] for x in out if x["blockTime"] < start and (addr == owner or not idle(x["signature"]))), None)
            if not page or old:                         # a short page is not the end: a node may cap its pages
                return [x["signature"] for x in reversed(out) if x["blockTime"] >= start and not idle(x["signature"])], old
            last = page[-1]["signature"]

    def read(sig):
        if sig not in txs:
            t = fetch(sig)
            keys, m = [k["pubkey"] for k in t["transaction"]["message"]["accountKeys"]], t["meta"]
            bal = [{keys[b["accountIndex"]]: int(b["uiTokenAmount"]["amount"]) for b in m[w] if b["mint"] == mint and b.get("owner") == owner}
                   for w in ("preTokenBalances", "postTokenBalances")]
            mine = set(bal[0]) | set(bal[1])
            # an account made for the owner, or given to it, while it did not sign: whatever others did with it before, the owner receives what it holds (SPEC 32.65 (b))
            given = set(bal[1]) - set(bal[0]) if wallet and not _multisig(t, owner) and not any(k["pubkey"] == owner and k.get("signer") is not False for k in t["transaction"]["message"]["accountKeys"]) else set()
            into, out = _flows(t, mine - given)
            into += sum(bal[1][k] for k in given)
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

    def held(addr):                                     # what the owner has there now; None: no account, or another's (its owner can be changed)
        info = rpc(url, "getAccountInfo", [addr, dict(fin, encoding="jsonParsed")])["value"]
        info = info["data"]["parsed"]["info"] if info and info["owner"] in TOKENS else {}
        return int(info["tokenAmount"]["amount"]) if (info.get("owner"), info.get("mint")) == (owner, mint) else None

    for addr in sorted(set(order) - known - {owner}):   # an account that is there was made by a transaction: a node that lists none has lost them
        if held(addr) is not None:
            raise SystemExit("the node has the account %s and lists no transaction of it" % addr)
    for sig, (t, bal) in txs.items():                   # read under one address, it names another: that one's list must have it too
        for addr in set(bal[0]) | set(bal[1]):
            if sig not in order[addr] and (t >= start or before[addr] is None or txs[before[addr]][0] < t):
                raise SystemExit("the node lists %s, and not among the transactions of %s" % (sig, addr))
    out = []
    for addr in sorted(known):
        now = held(addr) or 0
        last = None if before[addr] is None else read(before[addr])[1][1].get(addr, 0)
        moves, first = [], last or 0
        closing = first
        for sig in order[addr]:
            t, (pre, post) = read(sig)
            a, b = pre.get(addr, 0), post.get(addr, 0)
            if last is None and addr in pre:            # nothing listed before FROM: the account begins here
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
            got = [x for topics in ([TRANSFER, topic], [TRANSFER, None, topic], [USED, topic]) for x in rpc(url, "eth_getLogs", [
                {"address": asset, "fromBlock": hex(lo), "toBlock": hex(min(b, lo + size - 1)), "topics": topics}], 8 if size == 200 else 2)]
        except SystemExit:
            if size == 200:
                raise
            size = max(size // 5, 200)
            continue
        logs.update({(int(x["blockNumber"], 16), int(x["logIndex"], 16)): x for x in got})
        lo += size
    balance = lambda n: int(rpc(url, "eth_call", [{"to": asset, "data": "0x70a08231" + topic[2:]}, hex(n)]), 16)
    times, moves = {}, []
    for (n, i), x in sorted(logs.items()):
        if x["topics"][0] == USED:
            continue
        way = (x["topics"][2] == topic) - (x["topics"][1] == topic)        # 0: the account pays itself
        v = int(x["data"], 16) * way
        if v:
            if n not in times:
                times[n] = when(n)
            by = logs.get((n, i - 1), x) if v < 0 else x         # the token tells which authorization it used, then moves the money: the rule of C3 (SPEC 32.68 (a))
            by = by["topics"][2].lower() if by["topics"][0] == USED and by["transactionHash"].lower() == x["transactionHash"].lower() else None
            moves.append({"nonce": by, "transaction": x["transactionHash"].lower(), "index": i, "counterparty": "0x" + x["topics"][2 if way < 0 else 1][-40:].lower(), "time": times[n], "change": v})
    out = {"address": owner.lower(), "opening": balance(a - 1), "closing": balance(b), "movements": moves}
    if out["opening"] + sum(m["change"] for m in moves) != out["closing"]:
        raise SystemExit("the movements do not give the balance")
    return [out]


def main(argv):
    if apc_arguments.refused("apc_statement", argv[1:]):
        return 64
    if len(argv) not in (7, 8) or not all(x.isdigit() for x in argv[6:]):
        print(__doc__.split(":")[0], file=sys.stderr)
        return 64
    url, source, network, asset, account, start = argv[1:7]
    start, end = int(start), int(argv[7]) if len(argv) == 8 else int(time.time()) - 120
    hbar = network.startswith("hedera:")
    if hbar and len(argv) == 7:
        end = min(end, _ns(get(url, "/api/v1/balances?limit=1&timestamp=lte:%d" % end)["timestamp"]) // 10 ** 9 - 1)
    elif len(argv) == 7 and not network.startswith("solana:"):
        # no TO given: up to the last second before the block the node holds final (often minutes behind), not past two minutes ago
        end = min(end, int(rpc(url, "eth_getBlockByNumber", ["finalized", False])["timestamp"], 16) - 1)
    if end > time.time() - 120 or start > end:
        print("TO must be at least two minutes ago, and not before FROM", file=sys.stderr)
        return 64
    if network.startswith("solana:"):
        if rpc(url, "getGenesisHash", [])[:32] != network.split(":")[1]:
            raise SystemExit("the node is of another network")
        accounts = solana(url, asset, account, start, end)
    elif hbar:
        accounts = hedera(url, asset, account, start, end)
    else:
        accounts = evm(url, network, asset, account, start, end)
    print(json.dumps({"format": "apc-spend-statement/%d" % (3 if network.startswith("eip155:") else 1), "source": source, "network": network, "asset": asset, "account": account,
                      "from_time": start, "to_time": end, "accounts": accounts}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
