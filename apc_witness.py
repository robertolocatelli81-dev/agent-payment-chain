"""apc_witness.py: which payments of an account belong to a mandate that names its purchases, the WITNESS form `rwe-1` (SPEC 32.56). Offline.

  python3 apc_witness.py --user-key HEX --first-block N --last-block N --last-hash HASH MANDATE.json BLOCKS.witness

Such a mandate names what may be bought and how many copies, and each copy has one payment number, computed from the mandate, the payer, the network, the
token, the purchase and the copy. The payer signs it as the EIP-3009 nonce and the token writes it on the chain. Whoever holds the mandate computes the same numbers.
MANDATE.json: the root mandate, one object or a list of one. --user-key: the Ed25519 key of the user, 32 bytes in hexadecimal: yours to know, not the file's to say.
BLOCKS.witness: `witness-evidence-draft-1`, the headers of the blocks and the receipts of those where the account can have paid, plain or gzip.
--first-block, --last-block, --last-hash: the blocks you ask about, and the hash of the last, that you had from nodes of your own choice.
Two reports, apart: `mandate`, the payments whose number is one of the mandate's, against its limits; `others`, every other payment out of the account, left open:
an unrelated one, or the agent going round its mandate, a number does not say.
Exit 0: `payments_within_the_mandate`, from the start of the mandate to the last block asked. Exit 1: `mandate_exceeded`. Exit 2: `not_established`, with the reason; a block that can hold a payment
and is not in the file gives no list at all, unless the other blocks show a breach: then exit 1, and `also` names it. Exit 64: usage, a file outside its grammar, a signature that does not verify. Exit 70: an error of this program."""
import base64
import binascii
import datetime
import hashlib
import json
import re
import sys
import zlib
from decimal import Decimal

import apc_siglib
apc_siglib.guard("apc_witness", __name__ == "__main__")  # SPEC 32.12 (f)
import apc_arguments  # noqa: E402
import apc_block as ab  # noqa: E402
import apc_solana  # noqa: E402
import apc_spend  # noqa: E402
import apc_verify  # noqa: E402

FORMAT, ORDER = "witness-evidence-draft-1", "runtime-witness.order.v1"
CORE = {"version", "agent_id", "created_by", "purpose", "parent_authority_ref", "delegation_depth", "valid_from", "valid_until", "scopes", "budget", "revocation_endpoint"}
RULES = {"allowed_destinations", "max_amount", "networks", "assets", "allowed_hosts", "purchases", "payer"}
USED, TRANSFER = (ab.keccak256(x) for x in (b"AuthorizationUsed(address,bytes32)", b"Transfer(address,address,uint256)"))
DECIMALS = {"USDC": 6}      # the one currency whose unit WITNESS states
# shortcut: the hash is in Python, about 4 MiB of blocks at a time; more blocks need a native Keccak
MAX_BYTES, MAX_NUMBERS, MAX_BLOCKS = 4 << 20, 100000, 10000
LIMITS = ("paid_before_the_mandate", "paid_after_the_mandate", "another_payee", "amount_over_the_mandate", "budget")
DOES_NOT_SHOW = ("that a payment in `others` was not the agent's: one signed outside the mandate has a number of no purchase",
                 "that the number covers the payee or the amount: it covers the mandate, the payer, the network, the token, the purchase and the copy",
                 "when the user signed the mandate: `valid_from` is the clock of whoever issued it",
                 "payments outside the blocks asked, of another account or in another token",
                 "what was delivered")
LATE_START = "a payment of the mandate before the first block asked: when every copy is paid here there is none only if the token refuses a number already used, as EIP-3009 says, and that is not checked here"
address = re.compile("0[xX][0-9a-fA-F]{40}").fullmatch


def _canon(v):
    """RFC 8785, for strings, booleans, null, integers and the fractions whose shortest digits Python and ECMAScript write alike."""
    if isinstance(v, dict):
        return "{" + ",".join(_canon(k) + ":" + _canon(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(v, list):
        return "[" + ",".join(map(_canon, v)) + "]"
    if type(v) in (int, float):
        if v != 0 and not 1e-6 <= abs(v) < 2 ** 53:
            raise ValueError("a number that this program does not write as RFC 8785 does")
        return str(int(v)) if v == int(v) else format(Decimal(repr(v)), "f")       # repr goes to an exponent below 0.0001, ECMAScript below 0.000001
    return json.dumps(v, ensure_ascii=False)


def _need(ok, what):
    if not ok:
        raise ValueError("mandate: " + what)


def _amount(v, decimals, what):
    _need(type(v) in (int, float) and v >= 0, what + " is not an amount")
    units = Decimal(repr(v)).scaleb(decimals)
    _need(units == units.to_integral_value(), what + " has more decimals than the token")
    return int(units)


def _time(t):
    _need(isinstance(t, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{6})?[+]00:00", t), "a time is not in the form of rwe-1")
    return datetime.datetime.fromisoformat(t).timestamp()


def read_mandate(doc, user_key):
    """The root mandate with its limits in token units and {number: (purchase, copy)}; closed, or ValueError."""
    doc = doc[0] if isinstance(doc, list) and len(doc) == 1 else doc        # shortcut: the root alone; a delegated mandate narrows it, and is not read
    _need(isinstance(doc, dict) and set(doc) == CORE | {"authority_ref", "signature"}, "not one rwe-1 mandate, with its members and no other")
    core = {k: doc[k] for k in CORE}
    _need(core["version"] == "rwe-1" and core["parent_authority_ref"] is None and core["delegation_depth"] == 0 and type(core["delegation_depth"]) is int, "not the root of an rwe-1 mandate")
    _need(all(isinstance(core[k], str) for k in ("agent_id", "created_by", "purpose")) and (core["revocation_endpoint"] is None or isinstance(core["revocation_endpoint"], str)), "a member is not a text")
    _need(doc["authority_ref"] == "sha256:" + hashlib.sha256(_canon(core).encode("utf-8")).hexdigest(), "its reference is not its digest")
    try:
        _need(isinstance(doc["signature"], str) and doc["signature"].startswith("ed25519:"), "the signature is not in the form of rwe-1")
        sig = base64.b64decode(doc["signature"][8:], validate=True)
        _need(base64.b64encode(sig).decode("ascii") == doc["signature"][8:], "the signature is not in the form of rwe-1")       # spare bits that are not zero: two spellings
    except binascii.Error:
        raise ValueError("mandate: the signature is not in the form of rwe-1") from None
    _need(apc_solana.ed25519_verify(user_key, _canon(dict(core, authority_ref=doc["authority_ref"])).encode("utf-8"), sig), "not signed by the user's key")
    scopes, budget = core["scopes"], core["budget"]
    _need(isinstance(scopes, list) and len(scopes) == 1 and isinstance(scopes[0], dict) and set(scopes[0]) == {"tool", "constraints"} and scopes[0]["tool"] == "x402:pay", "its scope is not one, for x402:pay")
    c = scopes[0]["constraints"]
    _need(isinstance(c, dict) and {"networks", "assets", "payer", "purchases"} <= set(c) <= RULES, "it names no purchases, or has a constraint that is not known")
    for k in ("networks", "assets", "allowed_destinations", "allowed_hosts"):
        _need(k not in c or (isinstance(c[k], list) and c[k] and all(isinstance(x, str) for x in c[k])), k + " is not a list of texts")
    _need(len(c["networks"]) == len(c["assets"]) == 1 and re.fullmatch("eip155:[1-9][0-9]{0,31}", c["networks"][0]), "a mandate with purchases fixes one EVM network and one token")
    _need(all(isinstance(x, str) and address(x) for x in [c["payer"], *c["assets"], *c.get("allowed_destinations", [])]), "an address is malformed")
    _need(isinstance(budget, dict) and set(budget) == {"currency", "max_per_action", "max_total"} and isinstance(budget["currency"], str) and budget["currency"] in DECIMALS, "its budget is not read: currency USDC, max_per_action and max_total")
    names = c["purchases"]
    _need(isinstance(names, dict) and names and all(k.strip() == k and 0 < len(k) <= 200 and type(n) is int and 1 <= n <= 10000 for k, n in names.items()), "a purchase is malformed")
    _need(sum(names.values()) <= MAX_NUMBERS, "more than %d copies" % MAX_NUMBERS)
    dec, payer, asset = DECIMALS[budget["currency"]], c["payer"].lower(), c["assets"][0].lower()
    order = {"schema": ORDER, "mandate": doc["authority_ref"], "payer": payer, "network": c["networks"][0], "asset": asset}
    numbers = {hashlib.sha256(_canon(dict(order, purchase=k, copy=i)).encode("utf-8")).digest(): (k, i) for k, n in names.items() for i in range(1, n + 1)}
    caps = [_amount(budget["max_per_action"], dec, "max_per_action")] + ([_amount(c["max_amount"], dec, "max_amount")] if "max_amount" in c else [])
    return {"ref": doc["authority_ref"], "network": c["networks"][0], "payer": payer, "asset": asset, "currency": budget["currency"], "numbers": numbers, "cap": min(caps),
            "total": _amount(budget["max_total"], dec, "max_total"), "payees": [x.lower() for x in c.get("allowed_destinations", [])], "from": _time(core["valid_from"]), "until": _time(core["valid_until"]),
            "gaps": ["a_revocation_is_not_read"] * (core["revocation_endpoint"] is not None) + ["a_term_of_the_mandate_is_not_read:allowed_hosts"] * ("allowed_hosts" in c)}


def read_blocks(raw):
    """The file, plain or gzip, closed at its first level; nothing of it is believed before the hashes."""
    if raw[:2] == b"\x1f\x8b":
        z = zlib.decompressobj(31)
        try:
            raw = z.decompress(raw, MAX_BYTES + 1)
        except zlib.error:
            raise ValueError("blocks: the gzip is damaged") from None
        if len(raw) <= MAX_BYTES and (not z.eof or z.unused_data):
            raise ValueError("blocks: the gzip is damaged")
    if len(raw) > MAX_BYTES:
        raise ValueError("blocks: more than %d bytes" % MAX_BYTES)
    d = apc_verify.strict_json(raw.decode("utf-8"))
    if not isinstance(d, dict) or set(d) != {"format", "headers", "receipts", "agent_receipts"} or d["format"] != FORMAT or not isinstance(d["headers"], list) or not isinstance(d["receipts"], dict) \
            or d["agent_receipts"] != []:
        raise ValueError("blocks: not %s, with headers, receipts and an empty agent_receipts" % FORMAT)
    return d


def _bytes(x):
    if not isinstance(x, str) or not re.fullmatch("0x(?:[0-9a-f]{2})+", x):
        raise ValueError("blocks: not lower-case hexadecimal")
    return bytes.fromhex(x[2:])


def _in_bloom(bloom, *words):
    """Whether a block can have a log with these words: a bit that is not set says no."""
    v = int.from_bytes(bloom, "big")
    return all(v >> (int.from_bytes(h[i:i + 2], "big") & 2047) & 1 for h in map(ab.keccak256, words) for i in (0, 2, 4))


def payments(d, m, first, last, last_hash):
    """Every Transfer of the token out of the payer in the blocks first..last, with the number of the authorization just before it, and what leaves the list with a hole."""
    if not 0 <= last - first < MAX_BLOCKS or len(d["headers"]) != last - first + 1:
        raise ValueError("blocks: the headers are not one for each block asked, at most %d" % MAX_BLOCKS)
    if any(not re.fullmatch("0|[1-9][0-9]{0,18}", k) or not first <= int(k) <= last for k in d["receipts"]):
        raise ValueError("blocks: receipts of a block that is not asked")
    token, who, want, out, times, holes = bytes.fromhex(m["asset"][2:]), bytes(12) + bytes.fromhex(m["payer"][2:]), last_hash, [], [], []
    for i, raw in enumerate(d["headers"]):
        raw, n = _bytes(raw), last - i
        h = ab.rlp_decode(raw)
        if ab.keccak256(raw) != want or not isinstance(h, list) or not 15 <= len(h) <= 24 or any(isinstance(x, list) for x in h) or int.from_bytes(h[8], "big") != n or len(h[5]) != 32 or len(h[6]) != 256:
            raise ValueError("blocks: the headers do not lead from the hash given to block %d" % n)
        want, given = h[0], d["receipts"].get(str(n))
        times.append(int.from_bytes(h[11], "big"))
        if given is None:
            if _in_bloom(h[6], token, TRANSFER, who):
                holes.append("a_block_is_missing:%d" % n)
            continue
        if not isinstance(given, list):
            raise ValueError("blocks: receipts that are not a list")
        given = [_bytes(x) for x in given]
        if ab.trie_root([(ab.rlp(ab._int_bytes(k)), x) for k, x in enumerate(given)]) != h[5]:
            raise ValueError("blocks: the receipts of block %d are not those of its header" % n)
        logs = [log for x in given for log in ab.rlp_decode(x if x[0] >= 0xc0 else x[1:])[3]]
        for k, (where, topics, data) in enumerate(logs):
            if where == token and len(topics) == 3 and topics[0] == TRANSFER and topics[1] == who and topics[2] != who and int.from_bytes(data, "big"):
                before = logs[k - 1] if k else (b"", [], b"")
                used = before[0] == token and len(before[1]) == 3 and before[1][:2] == [USED, who]
                out.append({"block": n, "index": k, "time": times[-1], "to": "0x" + topics[2][12:].hex(), "units": int.from_bytes(data, "big"), "number": before[1][2] if used else None})
            elif where == token and len(topics) == 3 and topics[:2] == [USED, who] and topics[2] in m["numbers"]:
                after = logs[k + 1] if k + 1 < len(logs) else (b"", [], b"")
                if after[0] != token or len(after[1]) != 3 or after[1][:2] != [TRANSFER, who] or after[1][2] == who or not int.from_bytes(after[2], "big"):
                    holes.append("a_payment_number_is_used_and_no_payment_follows:%d" % n)
    numbers = [x["number"] for x in out if x["number"] in m["numbers"]]
    twice = {x for x in numbers if numbers.count(x) > 1} if len(set(numbers)) != len(numbers) else ()       # an EIP-3009 token uses a number once: neither is counted
    holes += ["a_payment_number_is_used_twice"] * bool(twice)
    return sorted((x for x in out if x["number"] not in twice), key=lambda x: (x["block"], x["index"])), times[-1], times[0], list(dict.fromkeys(holes))


def answer(m, d, first, last, last_hash):
    moves, start, end, holes = payments(d, m, first, last, last_hash)
    mine, others, total, tolerance = [], [], 0, apc_spend.CLOCK_TOLERANCE
    for x in moves:
        number = x.pop("number")
        x["number"] = None if number is None else "0x" + number.hex()
        bought = m["numbers"].get(number)
        if bought is None:
            others.append(x)
            continue
        total += x["units"]
        payee = "not_stated" if not m["payees"] else "matches" if x["to"] in m["payees"] else "differs"
        amount = "within" if x["units"] <= m["cap"] else "over"         # a cap of one payment, and never a price: the mandate names none
        past = {"paid_before_the_mandate": x["time"] < m["from"] - tolerance, "paid_after_the_mandate": x["time"] > m["until"] + tolerance, "another_payee": payee == "differs",
                "amount_over_the_mandate": amount == "over", "budget": total > m["total"]}
        mine.append(dict(x, purchase=bought[0], copy=bought[1], against_the_mandate={"purchase": "matches", "payee": payee, "amount": amount}, over=[k for k in LIMITS if past[k]], total_so_far=total))
    over = [k for k in LIMITS if any(k in x["over"] for x in mine)]
    if holes and not over:          # no list with a hole in it, unless what it shows is a breach (SPEC 32.64 (e))
        return {"verdict": "not_established", "reason": holes[0], "also": holes[1:] + m["gaps"], "mandate_ref": m["ref"]}
    paid = len({x["number"] for x in mine})             # every number used in these blocks: the token uses each once, so an earlier block holds none (SPEC 32.66 (a))
    reasons = over + holes + ["the_blocks_start_after_the_mandate"] * (start > m["from"] and paid < len(m["numbers"])) + m["gaps"]
    return dict({"verdict": "mandate_exceeded" if over else "not_established" if reasons else "payments_within_the_mandate", "also": reasons[1:], "mandate_ref": m["ref"], "network": m["network"], "account": m["payer"], "asset": m["asset"],
                 "blocks": {"first": first, "last": last, "from_time": start, "as_of": end}, "clock_tolerance": tolerance,
                 "mandate": {"payments": mine, "units": total, "max_total": m["total"], "max_per_payment": m["cap"], "copies_named": len(m["numbers"]), "copies_paid": paid},
                 "others": {"payments": others, "units": sum(x["units"] for x in others)}, "does_not_show": list(DOES_NOT_SHOW) + [LATE_START] * (start > m["from"])}, **({"reason": reasons[0]} if reasons else {}))


def main(argv):
    if apc_arguments.refused("apc_witness", argv[1:]):
        return 64
    a, opt = argv[1:], {}
    if a in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    try:
        names = ("--user-key", "--first-block", "--last-block", "--last-hash")
        while len(a) > 1 and a[0] in names and a[0] not in opt:
            opt[a[0]] = a[1]
            a = a[2:]
        if len(a) != 2 or set(opt) != set(names) or not all(re.fullmatch("0|[1-9][0-9]{0,18}", opt[k]) for k in names[1:3]) or not all(re.fullmatch("(?:0x)?[0-9a-fA-F]{64}", opt[k]) for k in (names[0], names[3])):
            raise ValueError("usage: apc_witness.py --user-key HEX --first-block N --last-block N --last-hash HASH MANDATE.json BLOCKS.witness (--help)")
        m = read_mandate(apc_verify.strict_json(apc_verify.read_bundle_bytes(a[0]).decode("utf-8")), bytes.fromhex(opt[names[0]][-64:]))
        out = answer(m, read_blocks(apc_verify.read_bundle_bytes(a[1])), int(opt[names[1]]), int(opt[names[2]]), bytes.fromhex(opt[names[3]][-64:]))
    except (OSError, ValueError, apc_verify.Refusal, ab.BlockRefusal) as e:
        print("apc_witness: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `mandate_exceeded`
        print("apc_witness: nothing decided, an error of this program: %r" % e, file=sys.stderr)
        return 70
    print(json.dumps(out, sort_keys=True))
    return {"payments_within_the_mandate": 0, "mandate_exceeded": 1}.get(out["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
