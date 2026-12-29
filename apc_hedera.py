"""SPEC 32.43: x402 `exact` on Hedera, method cryptoTransfer, bundle apc-0.26. Sources: x402-foundation/x402 specs/schemes/exact/scheme_exact_hedera.md at
8228bd6 and the messages of hiero-ledger/hiero-consensus-node 3ea2d87. Standard library only, offline. Every message is read closed: an unknown field, a field
given twice, a varint not in its shortest form or bytes left over are refused. What this version knows and does not read is `unsupported`."""
import base64
import binascii
import hashlib
import re

import apc_block
import apc_solana as sol
from apc_siglib import bare_name
from apc_verify import (Refusal, Unsupported, _int_json, _json_eq, _obj, _str, builder_code_checks, exchange_checks, no_splits, offer_receipt_checks,
                        payment_required_obj, provenance, read_bundle_bytes, resource_info, strict_json)

HBAR = "0.0.0"
NUM = r"(?:0|[1-9][0-9]{0,18})"
ENTITY = re.compile(r"%s\.%s\.%s" % (NUM, NUM, NUM))
TX_ID = re.compile(r"(%s)(?:@([1-9][0-9]{0,11}\.[0-9]{9})|-([1-9][0-9]{0,11}-[0-9]{9}))" % ENTITY.pattern)
NETWORKS = ("hedera:mainnet", "hedera:testnet")
MAX_COPIES, MAX_CHECKS = 64, 1000       # nodes a transaction is written for; signature checks of one bundle
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# ------------------------------------------------------------------ protobuf
def _varint(b, i, path):
    n = shift = 0
    while True:
        if i >= len(b) or shift > 63:
            raise Refusal("%s: a varint cut short or longer than 64 bits" % path)
        c, i = b[i], i + 1
        n |= (c & 127) << shift
        if c < 128:
            if c == 0 and shift or n >> 64:
                raise Refusal("%s: a varint not in its shortest form" % path)
            return n, i
        shift += 7


def _message(b, path, fields, repeated=(), unread=()):
    """{name: value, or list for a repeated one}. fields: number -> (name, "int" | "bytes"); unread: numbers this version knows and does not read."""
    out, i = {fields[k][0]: [] for k in repeated}, 0
    while i < len(b):
        tag, i = _varint(b, i, path)
        num, wire = tag >> 3, tag & 7
        if num in unread:
            raise Unsupported("%s: field %d (SPEC 32.43 (a): not read)" % (path, num))
        if num not in fields or wire != {"int": 0, "bytes": 2}[fields[num][1]]:
            raise Refusal("%s: field %d of wire type %d is not one of this message" % (path, num, wire))
        v, i = _varint(b, i, path)
        if wire == 2:
            if v > len(b) - i:
                raise Refusal("%s: field %d is cut short" % (path, num))
            v, i = b[i:i + v], i + v
        name = fields[num][0]
        if num in repeated:
            out[name].append(v)
        elif name in out:
            raise Refusal("%s: %s given twice" % (path, name))
        else:
            out[name] = v
    return out


def _entity(b, path, unread=()):
    m = _message(b, path, {1: ("shard", "int"), 2: ("realm", "int"), 3: ("num", "int")}, unread=unread)
    v = [m.get(k, 0) for k in ("shard", "realm", "num")]
    if max(v) >> 63:
        raise Refusal("%s: a negative number" % path)
    return "%d.%d.%d" % tuple(v)


def _account(b, path):
    return _entity(b, path, unread=(4,))            # 4: an alias


def _amounts(items, path):
    """AccountAmount list -> {account: net}; sint64 is zigzag."""
    net = {}
    for x in items:
        m = _message(x, path, {1: ("account", "bytes"), 2: ("amount", "int"), 3: ("approval", "int")}, unread=(4, 5))
        if m.get("approval"):
            raise Unsupported("%s: a transfer that spends an allowance (SPEC 32.43 (a): not read)" % path)
        if "account" not in m:
            raise Refusal("%s: a transfer without an account" % path)
        n, who = m.get("amount", 0), _account(m["account"], path + ".accountID")
        net[who] = net.get(who, 0) + ((n >> 1) ^ -(n & 1))
    return net


BODY = {1: ("id", "bytes"), 2: ("node", "bytes"), 3: ("fee", "int"), 4: ("duration", "bytes"), 5: ("record", "int"), 6: ("memo", "bytes"), 14: ("transfer", "bytes")}
OTHER_KINDS = tuple(range(7, 14)) + tuple(range(15, 30)) + tuple(range(31, 61)) + tuple(range(65, 73)) + tuple(range(74, 95))       # `data`: another transaction


def _body(b, path):
    m = _message(b, path, BODY, unread=OTHER_KINDS + (73, 1001, 1002))
    if "transfer" not in m or "id" not in m or "duration" not in m:
        raise Refusal("%s: not a transfer with an id and a validity" % path)
    i = _message(m["id"], path + ".transactionID", {1: ("start", "bytes"), 2: ("account", "bytes")}, unread=(3, 4))
    _account(m.get("node", b""), path + ".nodeAccountID")
    if "start" not in i or "account" not in i:
        raise Refusal("%s.transactionID: no start or no account" % path)
    s = _message(i["start"], path + ".transactionValidStart", {1: ("s", "int"), 2: ("ns", "int")})
    sec, ns, last = s.get("s", 0), s.get("ns", 0), _message(m["duration"], path + ".transactionValidDuration", {1: ("s", "int")}).get("s", 0)
    if not 0 < sec < 10 ** 12 or ns >= 10 ** 9 or not 0 < last < 10 ** 6:
        raise Refusal("%s: a validity out of range" % path)
    try:
        memo = m.get("memo", b"").decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("%s.memo: not UTF-8" % path)
    t = _message(m["transfer"], path + ".cryptoTransfer", {1: ("hbar", "bytes"), 2: ("tokens", "bytes")}, repeated=(2,))
    moves = {}
    if t.get("hbar"):
        moves[HBAR] = _amounts(_message(t["hbar"], path + ".transfers", {1: ("a", "bytes")}, repeated=(1,))["a"], path + ".transfers")
    for x in t["tokens"]:
        k = _message(x, path + ".tokenTransfers", {1: ("token", "bytes"), 2: ("a", "bytes"), 4: ("decimals", "bytes")}, repeated=(2,), unread=(3,))
        token = _entity(k.get("token", b""), path + ".token")
        if token in moves or token == HBAR:
            raise Refusal("%s.tokenTransfers: a token twice, or none" % path)
        moves[token] = _amounts(k["a"], path + ".tokenTransfers")
    who = _account(i["account"], path + ".transactionID.accountID")
    return {"id": "%s@%d.%09d" % (who, sec, ns), "fee_payer": who, "window": (sec, sec + last), "memo": memo, "moves": moves,
            "rest": dict(m, node=None)}


def parse(text, path):
    """The base64 `transaction` of a payload: what every copy says, and each copy's bytes and signatures."""
    s = _str(text, path)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if not raw or base64.b64encode(raw).decode() != s:
        raise Refusal("%s: not canonical base64 (RFC 4648, padded)" % path)
    # the SDK writes TransactionList{repeated Transaction = 1}, or one Transaction{signedTransactionBytes = 5}
    copies = _message(raw, path, {1: ("t", "bytes")}, repeated=(1,))["t"] if raw[0] == 10 else [raw]
    if len(copies) > MAX_COPIES:
        raise Unsupported("%s: more than %d copies" % (path, MAX_COPIES))
    out, signed = None, []
    for c in copies:
        t = _message(c, path, {5: ("signed", "bytes")}, unread=(1, 2, 3, 4))          # 1-4: the deprecated forms
        g = _message(t.get("signed", b""), path + ".signedTransactionBytes", {1: ("body", "bytes"), 2: ("map", "bytes")}, unread=(3,))
        body, pairs = _body(g.get("body", b""), path + ".body"), []
        if out is not None and body != out:
            raise Refusal("%s: two copies that differ in more than the node" % path)
        out = body
        for p in _message(g.get("map", b""), path + ".sigMap", {1: ("p", "bytes")}, repeated=(1,))["p"]:
            m = _message(p, path + ".sigPair", {1: ("prefix", "bytes"), 3: ("ed25519", "bytes"), 6: ("ecdsa", "bytes")}, unread=(2, 4, 5))
            if ("ed25519" in m) == ("ecdsa" in m):
                raise Refusal("%s.sigPair: not one signature" % path)
            pairs.append((m.get("prefix", b""), m.get("ed25519", m.get("ecdsa"))))
        signed.append((g["body"], pairs))
    return dict(out, signed=signed)


# ------------------------------------------------------------------ keys and signatures
def _key(b, path, depth=0):
    """A Key message -> ("ed25519" | "ecdsa", bytes), or ("threshold", n, [keys])."""
    if depth > 8:
        raise Unsupported("%s: keys nested deeper than 8" % path)
    m = _message(b, path, {2: ("ed25519", "bytes"), 5: ("threshold", "bytes"), 6: ("list", "bytes"), 7: ("ecdsa", "bytes")}, unread=(1, 3, 4, 8))
    if len(m) != 1:
        raise Refusal("%s: not one key" % path)
    (kind, v), = m.items()
    if kind in ("ed25519", "ecdsa"):
        return _single(kind, v, path)
    n = None
    if kind == "threshold":
        t = _message(v, path, {1: ("n", "int"), 2: ("keys", "bytes")})
        n, v = t.get("n", 0), t.get("keys", b"")
    keys = [_key(k, path, depth + 1) for k in _message(v, path, {1: ("k", "bytes")}, repeated=(1,))["k"]]
    n = len(keys) if n is None else n
    if not 0 < n <= len(keys):
        raise Refusal("%s: a threshold of %d on %d keys" % (path, n, len(keys)))
    return ("threshold", n, keys)


def _single(kind, v, path):
    if len(v) != {"ed25519": 32, "ecdsa": 33}[kind] or kind == "ecdsa" and v[0] not in (2, 3):
        raise Refusal("%s: not a public key" % path)
    return (kind, v)


def payer_keys(v, path):
    """[{"account", "key": {"_type", "key"}}] -> {account: key}."""
    if not isinstance(v, list) or not v:
        raise Refusal("%s: not a non-empty array" % path)
    out = {}
    for x in v:
        k = _obj(_obj(x, path, ("account", "key"))["key"], path + ".key", ("_type", "key"))
        who, kind, h = _id(x["account"], path + ".account"), _str(k["_type"], path + "._type"), _str(k["key"], path + ".key.key")
        if not re.fullmatch(r"(?:[0-9a-f]{2}){1,20000}", h) or who in out:
            raise Refusal("%s: a key that is not lower-case hex, or an account twice" % path)
        if kind not in ("ED25519", "ECDSA_SECP256K1", "ProtobufEncoded"):
            raise Unsupported("%s._type %r" % (path, kind))
        b = bytes.fromhex(h)
        out[who] = _key(b, path) if kind == "ProtobufEncoded" else _single("ed25519" if kind == "ED25519" else "ecdsa", b, path)
    return out


READER_KEYS = [None]        # SPEC 32.49 (c): --payer-keys, the reader's own, never read from the bundle


def read_payer_keys(path):
    """The file of --payer-keys, the array that a bundle carries as `payer_keys`, or None without one."""
    return None if path is None else payer_keys(strict_json(read_bundle_bytes(path).decode("utf-8")), "--payer-keys")


def _ecdsa(pub, msg, sig):
    from lib.secp256k1 import recover_public_key
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if len(sig) != 64 or s > SECP_N // 2:       # r and s out of range: refused by the recovery
        return False
    h = apc_block.keccak256(msg)
    for rec in range(2):                    # r is the abscissa itself but for one value in 2^128
        try:
            x, y = recover_public_key(h, r, s, rec)
        except ValueError:
            continue
        if bytes([2 + (y & 1)]) + x.to_bytes(32, "big") == pub:
            return True
    return False


def _signed_by(key, body, pairs, left):
    """Whether the signatures of one copy satisfy the key; `left`: a one-item list, the checks still allowed."""
    if key[0] == "threshold":
        return sum([_signed_by(k, body, pairs, left) for k in key[2]]) >= key[1]
    for prefix, sig in pairs:               # a signature of the other algorithm does not verify under the key
        if key[1].startswith(prefix):
            left[0] -= 1
            if left[0] < 0:
                raise Unsupported("payment_payload.payload.transaction: more than %d signature checks" % MAX_CHECKS)
            if sol.ed25519_verify(key[1], body, sig, "dalek_strict") if key[0] == "ed25519" else _ecdsa(key[1], body, sig):
                return True
    return False


# ------------------------------------------------------------------ the bundle
def _id(v, path):
    if not ENTITY.fullmatch(_str(v, path)):
        raise Refusal("%s: not shard.realm.number" % path)
    return v


def _tx_id(v, path):
    """0.0.N@seconds.nanos (the SDK) or 0.0.N-seconds-nanos (a mirror node) -> the first form."""
    m = TX_ID.fullmatch(_str(v, path))
    if not m:
        raise Refusal("%s: not a Hedera transaction id" % path)
    return "%s@%s" % (m.group(1), m.group(2) or m.group(3).replace("-", "."))


def parse_requirements(v, path):
    _obj(v, path, ("scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds", "extra"))
    if _str(v["scheme"], path + ".scheme") != "exact":
        raise Unsupported("%s.scheme %r (exact only)" % (path, v["scheme"]))
    if _str(v["network"], path + ".network") not in NETWORKS:
        raise Unsupported("%s.network %r (apc-0.26: %s)" % (path, v["network"], " or ".join(NETWORKS)))
    ex = v["extra"]
    if not isinstance(ex, dict) or "feePayer" not in ex:
        raise Refusal("%s.extra: not an object with feePayer" % path)
    no_splits(ex, path)
    if ex.get("assetTransferMethod") not in (None, "cryptoTransfer"):
        raise Unsupported("%s.extra.assetTransferMethod %r (cryptoTransfer only)" % (path, ex["assetTransferMethod"]))
    a = _str(v["amount"], path + ".amount")
    if not re.fullmatch(r"[1-9][0-9]{0,18}", a) or int(a) >> 63:
        raise Refusal("%s.amount: not a decimal int64 from 1 without leading zeros" % path)
    _int_json(v["maxTimeoutSeconds"], path + ".maxTimeoutSeconds")
    return {"network": v["network"], "amount": int(a), "asset": _id(v["asset"], path + ".asset"), "pay_to": _id(v["payTo"], path + ".payTo"),
            "fee_payer": _id(ex["feePayer"], path + ".extra.feePayer"),
            "notes": ["%s.extra.%s present (scheme-specific, not interpreted)" % (path, bare_name(k)) for k in sorted(set(ex) - {"feePayer", "assetTransferMethod"})]}


def _rows(v, path, keys):
    """[{account, amount[, token_id]}] of a mirror node -> {token or HBAR: {account: net}}."""
    if not isinstance(v, list):
        raise Refusal("%s: not an array" % path)
    out = {}
    for x in v:
        _obj(x, path, keys)
        net, who = out.setdefault(_id(x["token_id"], path + ".token_id") if "token_id" in keys else HBAR, {}), _id(x["account"], path + ".account")
        net[who] = net.get(who, 0) + _int_json(x["amount"], path + ".amount")
    return out


def _nonzero(d):
    return {k: v for k, v in d.items() if v}


def _record(ct, tx, acc, st_id, res):
    """C1-C3 on what a mirror node says of the transaction."""
    q = "chain_tx"
    _obj(ct, q, ("consensus_timestamp", "transaction_id", "name", "result", "memo_base64", "scheduled", "nonce", "charged_tx_fee", "transfers", "token_transfers", "staking_reward_transfers"))
    when = _str(ct["consensus_timestamp"], q + ".consensus_timestamp")
    if not re.fullmatch(r"[1-9][0-9]{0,11}\.[0-9]{9}", when) or not isinstance(ct["scheduled"], bool) or not isinstance(ct["memo_base64"], str) or min(_int_json(ct["nonce"], q + ".nonce"), _int_json(ct["charged_tx_fee"], q + ".charged_tx_fee")) < 0:
        raise Refusal("%s: consensus_timestamp, memo_base64, scheduled, nonce or charged_tx_fee outside the grammar" % q)
    name, result, ident = _str(ct["name"], q + ".name"), _str(ct["result"], q + ".result"), _tx_id(ct["transaction_id"], q + ".transaction_id")
    record = dict(_rows(ct["token_transfers"], q + ".token_transfers", ("token_id", "account", "amount")), **_rows(ct["transfers"], q + ".transfers", ("account", "amount")))
    rewards = _rows(ct["staking_reward_transfers"], q + ".staking_reward_transfers", ("account", "amount")).get(HBAR, {})
    sec = int(when.split(".")[0])
    start = tuple(int(x) for x in tx["id"].split("@")[1].split("."))
    res["C1"] = ("failed:chain_tx_not_the_payload" if ident != tx["id"] or name != "CRYPTOTRANSFER" or ct["scheduled"] or ct["nonce"] or
                 ct["memo_base64"] != base64.b64encode(tx["memo"].encode("utf-8")).decode() else
                 "failed:consensus_outside_the_signed_validity" if not start <= (sec, int(when.split(".")[1])) or sec > tx["window"][1] else "verified")
    res["C2"] = "failed:settlement_names_another_transaction" if st_id not in (None, ident) else "verified" if result == "SUCCESS" else "failed:transaction_result_%s" % bare_name(result)
    if result != "SUCCESS" and res["T1"] == "verified":
        res["T1"] = "failed:settlement_reported_success_but_failed"
    want, got = _nonzero(tx["moves"].get(acc["asset"], {})), dict(record.get(acc["asset"], {}))
    if acc["asset"] == HBAR:                # the fee, and rewards paid because the transaction touched an account, are not of the transfer
        got[tx["fee_payer"]] = got.get(tx["fee_payer"], 0) + ct["charged_tx_fee"]
        for who, n in rewards.items():
            got[who] = got.get(who, 0) - n
        got = {k: v for k, v in got.items() if k in want or k == acc["pay_to"]}
    res["C3"] = ("failed:credited_amount_mismatch" if got.get(acc["pay_to"], 0) != acc["amount"] else
                 "failed:the_record_moves_more_than_the_transaction" if _nonzero(got) != want or set(record) - {HBAR, acc["asset"]} else "verified")
    return sec


def verify(doc, http_keys=None, signer_trust=None):
    _obj(doc, "bundle", ("bundle_version", "payment_payload"), ("payer_keys", "payment_required", "settlement", "chain_tx", "provenance", "exchange", "exchange_mcp",
                                                                 "exchange_a2a", "mandate"))
    import apc_mandate
    import apc_payid
    import apc_transport
    mandate = None
    if "mandate" in doc:
        try:
            mandate = apc_mandate.parse_member(doc["mandate"])
        except ValueError as e:
            raise Refusal(str(e))
    p = "payment_payload"
    pp = _obj(doc[p], p, ("x402Version", "accepted", "payload"), ("resource", "extensions"))
    if _int_json(pp["x402Version"], p + ".x402Version") != 2:
        raise Unsupported("%s.x402Version %r (2 only)" % (p, pp["x402Version"]))
    if "extensions" in pp and not isinstance(pp["extensions"], dict):
        raise Refusal("%s.extensions: not an object" % p)
    url = _str(resource_info(pp["resource"], p + ".resource")["url"], p + ".resource.url") if "resource" in pp else None
    acc = parse_requirements(pp["accepted"], p + ".accepted")
    tx = parse(_obj(pp["payload"], p + ".payload", ("transaction",))["transaction"], p + ".payload.transaction")
    keys = payer_keys(doc["payer_keys"], "payer_keys") if "payer_keys" in doc else {}
    res, notes = {}, acc["notes"]
    net = tx["moves"].get(acc["asset"], {})
    debited = sorted(a for a, n in net.items() if n < 0)
    payer = debited[0] if len(debited) == 1 else None

    # H1: scheme rule 6, "the inferred payer actually signed the frozen transaction body", for every account debited
    own, left = READER_KEYS[0] or {}, [MAX_CHECKS]
    declared, keys = keys, {**keys, **own}
    if not debited:
        res["H1"] = "failed:no_payer"
    elif any(not all([_signed_by(keys[a], body, pairs, left) for body, pairs in tx["signed"]]) for a in debited if a in keys):
        res["H1"] = "failed:payer_signature_invalid"
    else:
        # an account number says nothing of its key: by a key that the bundle names, whoever wrote the bundle can sign (SPEC 32.49)
        res["H1"] = "verified" if set(debited) <= set(own) else "not_evaluated:payer_key_declared" if set(debited) <= set(keys) else "not_evaluated:payer_key_not_given"
    if set(declared) - set(own):
        notes.append("H1: that a key of payer_keys is the key of its account is the bundle's word: verified only with the reader's --payer-keys (SPEC 32.49)")
    if len(debited) > 1:
        notes.append("the transaction debits %d accounts (scheme rule 4 allows it): no single payer is reported" % len(debited))
    # H2: scheme rules 1 to 3
    res["H2"] = ("failed:fee_payer_mismatch" if tx["fee_payer"] != acc["fee_payer"] else
                 "failed:another_asset_moves" if set(tx["moves"]) - {acc["asset"]} else
                 "failed:transfers_do_not_sum_to_zero" if any(sum(m.values()) for m in tx["moves"].values()) else
                 "failed:fee_payer_debited" if tx["fee_payer"] in debited else "verified")
    # H3: scheme rules 4 and 5
    res["H3"] = ("failed:amount_mismatch" if net.get(acc["pay_to"], 0) != acc["amount"] else
                 "failed:another_receiver" if any(n > 0 for a, n in net.items() if a != acc["pay_to"]) else "verified")
    pr = None
    if "payment_required" in doc:
        q = "payment_required"
        pr, prn = payment_required_obj(doc["payment_required"], q, ("x402Version", "resource", "accepts"), ("error", "extensions"))
        notes += prn
        if _int_json(pr["x402Version"], q + ".x402Version") != 2:
            raise Unsupported("%s.x402Version %r (2 only)" % (q, pr["x402Version"]))
        if not isinstance(pr["accepts"], list) or not pr["accepts"] or not all(isinstance(a, dict) for a in pr["accepts"]) \
                or not isinstance(pr.get("error", ""), str) or not isinstance(pr.get("extensions", {}), dict):
            raise Refusal("%s: accepts, error or extensions outside the grammar" % q)
        asked = _str(resource_info(pr["resource"], q + ".resource")["url"], q + ".resource.url")
        res["K4"] = ("failed:accepted_not_offered" if not any(_json_eq(pp["accepted"], a) for a in pr["accepts"]) else
                     "failed:resource_url_mismatch" if url not in (None, asked) else "verified")
        url = asked if url is None else url
    else:
        res["K4"] = "not_evaluated:absent:no_payment_required"
    st, st_id = None, None
    if "settlement" in doc:
        q = "settlement"
        st = _obj(doc[q], q, ("success", "network"), ("transaction", "transactionId", "payer", "errorReason", "errorMessage", "amount", "extensions"))
        if not isinstance(st["success"], bool) or not isinstance(st.get("extensions", {}), dict) or any(not isinstance(st.get(k, ""), str) for k in ("errorReason", "errorMessage", "amount")) \
                or not {"transaction", "transactionId"} & set(st):
            raise Refusal("%s: outside the grammar" % q)
        named = {_tx_id(st[k], "%s.%s" % (q, k)) for k in ("transaction", "transactionId") if st.get(k, "") != ""}
        st_id = min(named, default=None)
        res["T1"] = ("not_evaluated:settlement_pending" if st["success"] is False and st.get("errorReason") == "settlement_pending" else
                     "failed:settlement_not_successful" if st["success"] is False else
                     "failed:settlement_network_not_accepted" if st["network"] != acc["network"] else
                     "failed:settlement_without_transaction" if not named else
                     "failed:settlement_names_another_transaction" if named != {tx["id"]} else
                     "failed:settlement_payer_mismatch" if "payer" in st and _id(st["payer"], q + ".payer") not in debited + [tx["fee_payer"]] else
                     "failed:settlement_amount_mismatch" if "amount" in st and st["amount"] != str(acc["amount"]) else "verified")
    else:
        res["T1"] = "not_evaluated:absent:no_settlement"
    sec = None
    if "chain_tx" in doc:
        sec = _record(doc["chain_tx"], tx, acc, st_id, res)
        notes.append("chain_tx is the record of a mirror node (declared): nothing here binds it to a block of the network (block_bound false)")
    else:
        res.update(dict.fromkeys(("C1", "C2", "C3"), "not_evaluated:absent:no_chain_tx"))
    xr, xn, xm = exchange_checks(doc, http_keys)
    tr, tn, tm = apc_transport.check(doc)
    pir, pin = apc_payid.check(doc)
    orr, orn, orm = offer_receipt_checks(doc, {
        "evm": False, "family": "hedera", "network": acc["network"], "scheme": "exact", "asset": acc["asset"], "pay_to": acc["pay_to"], "amount": str(acc["amount"]), "resource_url": url,
        "payer": payer, "transaction": st_id, "success": None if st is None else st["success"], "block_time": sec, "accepts": None if pr is None else pr["accepts"]}, signer_trust)
    bcr, bcn, bcm = builder_code_checks(doc, None, evm=False)
    for r, n in ((xr or {}, xn), (tr, tn), (pir, pin), (orr, orn), (bcr, bcn)):
        res.update(r)
        notes += n
    mandate_rep = None
    if mandate is not None:                 # SPEC 32.43 (d): the memo is the chain hash; the validity the payer signed bounds the time
        from apc_verify import AP2_TSA_CERT
        mr, mn, mandate_rep = apc_mandate.check(mandate, None, {"network": acc["network"], "asset": acc["asset"]}, None, AP2_TSA_CERT[0], svm={
            "memos": [tx["memo"].encode("utf-8")] if tx["memo"] else [], "seller_memo": None, "amount": acc["amount"], "sole": payer is not None and res["H2"] == res["H3"] == "verified",
            "pay_to": acc["pay_to"], "payer": payer, "clock": tx["window"] if res["C1"] == res["C2"] == "verified" else (None, None)})
        res.update(mr)
        notes += mn
    failed = sorted(k for k, x in res.items() if x.startswith("failed"))
    absent = sorted(k for k, x in res.items() if x.startswith("not_evaluated:absent:"))
    open_ = sorted(k for k, x in res.items() if x.startswith("not_evaluated") and k not in absent)
    pv, pn = provenance(doc)
    return {"verdict": "chain_failed" if failed else "chain_incomplete" if open_ else "chain_verified", "checks": res, "failed": failed, "not_evaluated": open_, "absent": absent,
            "notes": notes + [pn] * bool(pn), "payer": payer, "fee_payer": tx["fee_payer"], "transaction_id": tx["id"], "body_sha256": hashlib.sha256(tx["signed"][0][0]).hexdigest(),
            "block_bound": False, "provenance": pv, "exchange": xm, **({"offer_receipt": orm} if orm is not None else {}), **({"builder_code": bcm} if bcm is not None else {}),
            **tm, **({"mandate": mandate_rep} if mandate_rep is not None else {})}
