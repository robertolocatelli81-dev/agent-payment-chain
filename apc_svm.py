"""agent-payment-chain, SPEC 0.5 (SPEC.md section 7): the x402 `exact` scheme on Solana, bundle apc-0.5. Called by
apc_verify.verify_bundle; standard library only (the primitives are in apc_solana.py)."""
import base64
import binascii
import json
import re

import apc_solana as sol
from apc_siglib import bare_name  # noqa: E402  (SPEC 32.17 (c))
from apc_verify import (Refusal, Unsupported, _int_json, no_splits, _json_eq, _obj, _str, exchange_checks, payment_required_obj,
                        provenance, resource_info)

NETWORK = re.compile(r"solana:[1-9A-HJ-NP-Za-km-z]{32}\Z")
UINT = re.compile(r"(0|[1-9][0-9]*)\Z")
LIGHTHOUSE = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95"
KNOWN_TOP = {sol.COMPUTE_BUDGET, sol.SPL_TOKEN, sol.TOKEN_2022, sol.MEMO_PROGRAM, LIGHTHOUSE}
ZERO_SIG = bytes(64)


def _key(v, path):
    try:
        sol.b58decode(_str(v, path), 32)
    except sol.SolRefusal as e:
        raise Refusal("%s: not a canonical base58 address of 32 bytes (%s)" % (path, e))
    return v


def _u64(v, path):
    # the digit bound keeps int() under its own limit (4300 digits, CPython >= 3.9.14 / 3.11): refused, not a crash
    if not isinstance(v, str) or not UINT.match(v) or len(v) > 20 or int(v) >= 1 << 64:
        raise Refusal("%s: not a decimal u64 without leading zeros" % path)
    return int(v)


def _uint_json(v, path):
    if _int_json(v, path) < 0:
        raise Refusal("%s: negative" % path)
    return v


def _b64(v, path):
    s = _str(v, path)
    try:
        b = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise Refusal("%s: not base64 (RFC 4648, padded)" % path)
    if base64.b64encode(b).decode() != s:
        raise Refusal("%s: not canonical base64" % path)
    return b


def _parse(raw, path):
    try:
        tx = sol.parse_tx(raw)
    except sol.SolRefusal as e:
        raise Refusal("%s: not a Solana transaction (%s)" % (path, e))
    # runtime rules on the header: account 0 is a writable signer (the fee payer), the counts fit the keys
    nsig, ro_signed, ro_unsigned = tx["header"]
    # nsig 0 fails the first condition; nsig above the key count makes the right side of the second negative
    if ro_signed >= nsig or ro_unsigned > len(tx["keys"]) - nsig:
        raise Refusal("%s: header %s does not fit %d keys (account 0 must be a writable signer)"
                      % (path, list(tx["header"]), len(tx["keys"])))
    if len(set(tx["keys"])) != len(tx["keys"]):
        raise Refusal("%s: a key appears twice" % path)
    return tx


def parse_requirements(v, path):
    _obj(v, path, ("scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds", "extra"))
    if _str(v["scheme"], path + ".scheme") != "exact":
        raise Unsupported("%s.scheme %r (exact only)" % (path, v["scheme"]))
    if not NETWORK.match(_str(v["network"], path + ".network")):
        if v["network"].startswith("solana:"):
            raise Refusal("%s.network %r: not solana:<32 base58 characters>" % (path, v["network"]))
        raise Unsupported("%s.network %r (apc-0.5: solana only)" % (path, v["network"]))
    ex = v["extra"]
    if not isinstance(ex, dict):
        raise Refusal("%s.extra: not an object" % path)
    if "feePayer" not in ex:
        raise Refusal("%s.extra.feePayer missing (SVM: required)" % path)
    no_splits(ex, path)
    r = {"network": v["network"], "amount": _u64(v["amount"], path + ".amount"), "asset": _key(v["asset"], path + ".asset"),
         "pay_to": _key(v["payTo"], path + ".payTo"), "fee_payer": _key(ex["feePayer"], path + ".extra.feePayer"),
         "max_timeout": _int_json(v["maxTimeoutSeconds"], path + ".maxTimeoutSeconds"), "memo": None, "notes": [],
         "ata_creation": ex.get("ataCreationRequired", False), "versions": None}
    if not isinstance(r["ata_creation"], bool):          # SPEC 32.26 (d): SVM 5.4 at x402 737fae0, a boolean
        raise Refusal("%s.extra.ataCreationRequired: not a boolean" % path)
    if "transactionVersions" in ex:                      # SPEC 32.26 (d): SVM 1.5, "the JSON integers 0 and 1 only"
        tv = ex["transactionVersions"]
        if not isinstance(tv, list) or not all(type(x) is int and x in (0, 1) for x in tv):
            raise Refusal("%s.extra.transactionVersions: not an array of the integers 0 and 1 "
                          "(unsupported_transaction_version)" % path)
        r["versions"] = set(tv)
    if "memo" in ex:
        m = _str(ex["memo"], path + ".extra.memo")
        if len(m.encode("utf-8")) > 256:
            raise Refusal("%s.extra.memo: more than 256 UTF-8 bytes (SVM)" % path)
        r["memo"] = m
    if "recentBlockhash" in ex:
        _key(ex["recentBlockhash"], path + ".extra.recentBlockhash")
    if "lastValidBlockHeight" in ex:
        _u64(ex["lastValidBlockHeight"], path + ".extra.lastValidBlockHeight")
    for k in sorted(set(ex) - {"feePayer", "memo", "recentBlockhash", "lastValidBlockHeight", "ataCreationRequired",
                               "transactionVersions"}):
        r["notes"].append("%s.extra.%s present (scheme-specific, not interpreted)" % (path, bare_name(k)))
    return r


def _inner(meta, path):
    """meta.innerInstructions of an encoding=base64 getTransaction reply -> [(top index, {program, accounts, data})]."""
    out = []
    if not isinstance(meta["innerInstructions"], list):
        raise Refusal("%s.innerInstructions: not an array" % path)
    for i, g in enumerate(meta["innerInstructions"]):
        q = "%s.innerInstructions[%d]" % (path, i)
        _obj(g, q, ("index", "instructions"))
        _uint_json(g["index"], q + ".index")
        if not isinstance(g["instructions"], list):
            raise Refusal("%s.instructions: not an array" % q)
        for j, ix in enumerate(g["instructions"]):
            p = "%s.instructions[%d]" % (q, j)
            _obj(ix, p, ("programIdIndex", "accounts", "data"), ("stackHeight",))
            if not isinstance(ix["accounts"], list):
                raise Refusal("%s.accounts: not an array" % p)
            for a in [ix["programIdIndex"]] + ix["accounts"]:
                _uint_json(a, p)
            if "stackHeight" in ix and ix["stackHeight"] is not None:
                _uint_json(ix["stackHeight"], p + ".stackHeight")
            try:
                data = sol.b58decode(ix["data"]) if ix["data"] != "" else b""
            except sol.SolRefusal:
                raise Refusal("%s.data: not base58" % p)
            out.append((g["index"], {"program": ix["programIdIndex"], "accounts": list(ix["accounts"]), "data": data}))
    return out


def _balances(v, path, nkeys):
    if not isinstance(v, list):
        raise Refusal("%s: not an array" % path)
    out = {}
    for i, b in enumerate(v):
        p = "%s[%d]" % (path, i)
        _obj(b, p, ("accountIndex", "mint", "uiTokenAmount"), ("owner", "programId"))
        if _uint_json(b["accountIndex"], p + ".accountIndex") >= nkeys:
            raise Refusal("%s.accountIndex: out of range" % p)
        u = _obj(b["uiTokenAmount"], p + ".uiTokenAmount", ("amount", "decimals"), ("uiAmount", "uiAmountString"))
        if b["accountIndex"] in out:
            raise Refusal("%s.accountIndex: duplicate" % p)
        # SPEC 29.4: the members read for nothing are still checked to their type (a closed grammar types every member)
        for k in ("owner", "programId"):
            if k in b:
                _key(b[k], "%s.%s" % (p, k))
        if _uint_json(u["decimals"], p + ".uiTokenAmount.decimals") > 255:      # u8 in the SPL Mint account
            raise Refusal("%s.uiTokenAmount.decimals: above 255" % p)
        if "uiAmount" in u and u["uiAmount"] is not None and (isinstance(u["uiAmount"], bool)
                                                             or not isinstance(u["uiAmount"], (int, float))):
            raise Refusal("%s.uiTokenAmount.uiAmount: not a number or null" % p)
        if "uiAmountString" in u and not isinstance(u["uiAmountString"], str):
            raise Refusal("%s.uiTokenAmount.uiAmountString: not a string" % p)
        out[b["accountIndex"]] = (_key(b["mint"], p + ".mint"), _u64(u["amount"], p + ".uiTokenAmount.amount"),
                                  u["decimals"], b.get("owner"), b.get("programId"))
    return out


def clock_bounds(tx):
    """SPEC 32.30 (b): [low, high] of the Unix times at which the chain can execute `tx`, from its top-level Lighthouse
    AssertSysvarClock instructions on UnixTimestamp (data 15, log level 0..6, 4, i64 little endian, operator 0 = or
    2 > 3 < 4 >= 5 <=); None on a side without one. Any other assertion binds no time and is not read."""
    low = high = None
    for ix in tx["instructions"]:
        d = ix["data"]
        if tx["keys"][ix["program"]] != LIGHTHOUSE or len(d) != 12 or d[0] != 15 or d[1] > 6 or d[2] != 4:
            continue
        v, op = int.from_bytes(d[3:11], "little", signed=True), d[11]
        if op in (0, 2, 4):
            v_low = v + (op == 2)
            low = v_low if low is None else max(low, v_low)
        if op in (0, 3, 5):
            v_high = v - (op == 3)
            high = v_high if high is None else min(high, v_high)
    return [low, high]


def _balances_disagree(pre, post, tx, inner, transfers, pay_to, dest):
    """0.23.0: whether the declared balances are not those the transfers make. Read only where every change of a balance is
    a TransferChecked of the SPL Token program in the payload: top-level ComputeBudget, Memo, Lighthouse and those alone, no
    inner instruction (a token-2022 mint can withhold a fee; another program can move, open or close an account)."""
    plain = {sol.COMPUTE_BUDGET, sol.MEMO_PROGRAM, LIGHTHOUSE}
    if inner or sum(tx["keys"][ix["program"]] not in plain for ix in tx["instructions"]) != len(transfers) \
            or any(t["program"] != sol.SPL_TOKEN for t in transfers):
        return False
    delta, facts = {}, {}
    for t in transfers:
        for i, sign in ((t["accounts"][0], -1), (t["accounts"][2], 1)):
            delta[i] = delta.get(i, 0) + sign * t["amount"]
            facts[i] = (t["mint"], t["decimals"])
    if set(pre) != set(post):       # an account in neither list is not judged: a bundle may carry the destination's alone
        return True
    for i, b in pre.items():
        a = post[i]
        if (a[0], a[2:]) != (b[0], b[2:]) or a[1] - b[1] != delta.get(i, 0) or (i in facts and (
                b[4] not in (None, sol.SPL_TOKEN) or (b[0], b[2]) != facts[i])):
            return True
    return dest in pre and pre[dest][3] not in (None, pay_to)


def verify(doc, http_keys=None, signer_trust=None, exact=False):
    """exact: the transfer is the amount also through a wallet program, the rule of x402 version 1 (SPEC 32.42 (b))."""
    _obj(doc, "bundle", ("bundle_version", "payment_payload"), ("payment_required", "settlement", "chain_tx",
                                                                 "provenance", "exchange", "exchange_mcp",
                                                                 "exchange_a2a", "mandate"))
    import apc_mandate
    mandate = None
    if "mandate" in doc:                                 # SPEC 31.9: only the ap2-evidence-pack profile, closed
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
    resource_url = None
    if "resource" in pp:
        resource_url = _str(resource_info(pp["resource"], p + ".resource")["url"],
                            p + ".resource.url")
    acc = parse_requirements(pp["accepted"], p + ".accepted")
    raw = _b64(_obj(pp["payload"], p + ".payload", ("transaction",))["transaction"], p + ".payload.transaction")
    tx = _parse(raw, p + ".payload.transaction")
    res, notes = {}, list(acc["notes"])
    keys, hdr, ixs = tx["keys"], tx["header"], tx["instructions"]

    # chain_tx first: its lookup tables and inner instructions are read by S2/S3
    ct = ctx = None
    inner, loaded = [], None
    if "chain_tx" in doc:
        q = "chain_tx"
        ct = _obj(doc[q], q, ("slot", "blockTime", "transaction", "meta"))
        _uint_json(ct["slot"], q + ".slot")
        if ct["blockTime"] is not None:
            _uint_json(ct["blockTime"], q + ".blockTime")
        ctx = _parse(_b64(ct["transaction"], q + ".transaction"), q + ".transaction")
        meta = _obj(ct["meta"], q + ".meta", ("err", "fee", "preTokenBalances", "postTokenBalances", "innerInstructions",
                                              "loadedAddresses"))
        _uint_json(meta["fee"], q + ".meta.fee")
        la = _obj(meta["loadedAddresses"], q + ".meta.loadedAddresses", ("writable", "readonly"))
        for k in ("writable", "readonly"):
            if not isinstance(la[k], list):
                raise Refusal("%s.meta.loadedAddresses.%s: not an array" % (q, k))
            for a in la[k]:
                _key(a, "%s.meta.loadedAddresses.%s[]" % (q, k))
        if [len(la["writable"]), len(la["readonly"])] != [sum(len(x["writable"]) for x in ctx["lookups"]),
                                                            sum(len(x["readonly"]) for x in ctx["lookups"])]:
            raise Refusal("%s.meta.loadedAddresses: not the size of the transaction's lookups" % q)
        loaded = la["writable"] + la["readonly"]
        inner = _inner(meta, q + ".meta")
    all_keys = keys + (loaded or [])
    nall = len(keys) + sum(len(x["writable"]) + len(x["readonly"]) for x in tx["lookups"])
    for _, ix in inner:
        if ix["program"] >= nall or any(a >= nall for a in ix["accounts"]):
            raise Refusal("chain_tx.meta.innerInstructions: account index out of range")
    resolved = loaded is not None or not tx["lookups"]

    def name(i):
        return all_keys[i] if i < len(all_keys) else None

    # S1 fee payer and signatures
    s1 = []
    if keys[0] != acc["fee_payer"]:
        s1.append("failed:fee_payer_not_account_0")
    for i in range(hdr[0]):
        sig = tx["signatures"][i]
        if i == 0 and sig == ZERO_SIG:
            continue
        if not sol.ed25519_verify(sol.b58decode(keys[i], 32), tx["message"], sig, "dalek_strict"):      # SPEC 28.1
            s1.append("failed:signer_%d_signature_invalid" % i)
    res["S1"] = next(iter(s1), "verified")

    # S2 exactly one matching TransferChecked (top level from the payload, inner from chain_tx)
    def tc(ix):
        prog = name(ix["program"])
        if prog not in (sol.SPL_TOKEN, sol.TOKEN_2022) or len(ix["data"]) != 10 or ix["data"][0] != 12:
            return None
        if len(ix["accounts"]) < 4:
            raise Refusal("a TransferChecked with fewer than 4 accounts")
        a = [name(k) for k in ix["accounts"][:4]]
        return {"accounts": ix["accounts"], "program": prog, "mint": a[1], "destination": a[2], "authority": a[3],
                "amount": int.from_bytes(ix["data"][1:9], "little"), "decimals": ix["data"][9]}

    top = [t for t in map(tc, ixs) if t]
    transfers = top + [t for t in (tc(x) for _, x in inner) if t]
    atas = {prog: sol.ata(acc["pay_to"], acc["asset"], prog) for prog in (sol.SPL_TOKEN, sol.TOKEN_2022)}
    match = [t for t in transfers if t["mint"] == acc["asset"] and t["destination"] == atas[t["program"]]
             and t["amount"] >= acc["amount"]]
    unknown_top = sorted({keys[ix["program"]] for ix in ixs} - KNOWN_TOP)
    # SPEC 32.35: only a program outside these can be a wallet that wraps the transfer (SVM 3.2); without one the amount is exact (3.1)
    wrapped = bool(set(unknown_top) - {sol.ATA_PROGRAM})
    if len(match) == 1 and match[0]["amount"] > acc["amount"] and (exact or not wrapped):
        res["S2"] = "failed:the_transfer_is_more_than_the_amount"
        notes.append("S2: the transfer pays %d, not the %d required (%s)" % (match[0]["amount"], acc["amount"], "x402 v1 6.2: exactly equal" if exact else "SVM 1.4: equal without a wallet program"))
    elif len(match) == 1:
        res["S2"] = "verified"
        if match[0]["amount"] > acc["amount"]:
            notes.append("S2: the transfer pays %d, more than the %d required: tolerated only for a smart wallet the facilitator accepts (SVM "
                         "1.4, 3.2); that %s is one is not in the bundle"
                         % (match[0]["amount"], acc["amount"], ", ".join(sorted(set(unknown_top) - {sol.ATA_PROGRAM}))))
        if match[0]["accounts"][3] >= hdr[0]:
            # SPEC 32.49 (b): S1 verifies the signers, and this account is not at a place of theirs in the signed message (a place in a lookup
            # table never is, whatever chain_tx says is there). The token program runs such a transfer only for a
            # multisig account or a program's own address, and which of the two it is nothing here shows
            res["S2"] = "not_evaluated:transfer_authority_did_not_sign"
            notes.append("S2: %s, out of whose account the transfer goes, is not a signer of the transaction: that it agreed is not shown (SPEC 32.49)" % match[0]["authority"])
        elif match[0] not in top:
            # the signed message says which program is called, not what it moves: amount, mint and payee are chain_tx's
            res["S2"] = "not_evaluated:transfer_inside_a_program_call_declared"
            notes.append("S2: the transfer is read from the inner instructions that chain_tx declares: the payer signed the call of the program, "
                         "and what it moved is the bundle's word (SPEC 32.49)")
        elif max(match[0]["accounts"][1:3]) >= len(keys):
            # the signed message holds the address of the table and an index in it, not the account
            res["S2"] = "not_evaluated:transfer_accounts_in_a_declared_table"
            notes.append("S2: the transfer names its token or its payee through an address lookup table: the payer signed the place in the table, and which "
                         "account is there is the word of chain_tx.meta.loadedAddresses (SPEC 32.49)")
    elif match:
        res["S2"] = "failed:more_than_one_matching_transfer"
    elif unknown_top and ct is None:
        res["S2"] = "not_evaluated:transfer_may_be_inside_a_program_call"
        notes.append("S2: top-level program(s) %s outside the known set; the transfer may be inside their calls (a smart "
                     "wallet, SVM 3.2): the CPI trace of chain_tx would show it" % ", ".join(unknown_top))
    else:
        res["S2"] = "failed:no_matching_transfer"
    payer = match[0]["authority"] if len(match) == 1 else None

    # S3 fee payer isolation
    every = ixs + [x for _, x in inner]
    # SPEC 32.26 (d): SVM 2.1.1 and 5.4 at x402 737fae0, the one bounded exception: a top-level CreateIdempotent of the
    # ATA program and its CPI, for a recipient marked ataCreationRequired; its positions are not checked here
    ata = {i for i, ix in enumerate(ixs) if keys[ix["program"]] == sol.ATA_PROGRAM and ix["data"] == b"\x01"}
    outside = [ix for i, ix in enumerate(ixs) if i not in ata] + [x for i, x in inner if i not in ata]
    if any(ix["program"] == 0 or 0 in ix["accounts"] for ix in outside):     # an authority is one of the accounts
        res["S3"] = "failed:fee_payer_in_an_instruction"
    elif any(ix["program"] == 0 or 0 in ix["accounts"] for ix in every):
        res["S3"] = ("not_evaluated:fee_payer_funds_ata_creation" if acc["ata_creation"]
                     else "failed:fee_payer_in_an_instruction")
    elif not resolved:
        res["S3"] = "not_evaluated:lookup_tables_not_resolved"
    elif keys[0] in (loaded or []):
        res["S3"] = "failed:fee_payer_in_a_lookup_table"
    else:
        res["S3"] = "verified"

    # S4 signer set
    res["S4"] = "verified" if hdr[0] <= 2 else "failed:more_than_two_required_signers"

    # S5 memo
    memos = [ix for ix in ixs if keys[ix["program"]] == sol.MEMO_PROGRAM]
    if acc["memo"] is not None:
        if len(memos) != 1:
            res["S5"] = "failed:memo_count_%d" % len(memos)
        else:
            res["S5"] = "verified" if memos[0]["data"] == acc["memo"].encode("utf-8") else "failed:memo_mismatch"
    else:
        res["S5"] = "verified"
        if not memos:
            notes.append("S5: no Memo instruction (SVM 3.1: a client MUST add one, the facilitator checks it only "
                         "with extra.memo)")

    # S6 cost: notes only (SVM 2.2.1 is a SHOULD)
    limit = price = None
    for ix in ixs:
        if keys[ix["program"]] != sol.COMPUTE_BUDGET:
            continue
        d = ix["data"]
        if d[:1] == b"\x02" and len(d) == 5:
            limit = int.from_bytes(d[1:5], "little")
        elif d[:1] == b"\x03" and len(d) == 9:
            price = int.from_bytes(d[1:9], "little")
        else:
            notes.append("S6: a ComputeBudget instruction other than SetComputeUnitLimit/Price (SVM 2.2.1: SHOULD be "
                         "rejected by a sponsor)")
    if limit is not None and limit > 400000:
        notes.append("S6: compute unit limit %d above the reference 400 000" % limit)
    if price is not None and price > 50000:
        notes.append("S6: compute unit price %d micro-lamports above the reference 50 000" % price)
    if limit is not None:
        notes.append("S6: fee bound %d lamports (5 000 x %d signatures + ceil(price x limit / 10^6))"
                     % (5000 * hdr[0] + -(-(price or 0) * limit // 10 ** 6), hdr[0]))

    # K4 payment_required
    if "payment_required" in doc:
        pr, prn = payment_required_obj(doc["payment_required"], "payment_required", ("x402Version", "resource", "accepts"),
                                       ("error", "extensions"))
        notes += prn   # SPEC 32.14
        if _int_json(pr["x402Version"], "payment_required.x402Version") != 2:     # SPEC 0.5 grammar: 2
            raise Unsupported("payment_required.x402Version %r (2 only)" % (pr["x402Version"],))
        if "error" in pr and not isinstance(pr["error"], str):
            raise Refusal("payment_required.error: not a string")
        if not isinstance(pr["accepts"], list) or not pr["accepts"]:
            raise Refusal("payment_required.accepts: not a non-empty array")
        for i, a in enumerate(pr["accepts"]):
            if not isinstance(a, dict):
                raise Refusal("payment_required.accepts[%d]: not an object" % i)
            if a.get("scheme") == "exact" and str(a.get("network", "")).startswith("solana:"):
                parse_requirements(a, "payment_required.accepts[%d]" % i)
        resource_info(pr["resource"], "payment_required.resource")
        if "extensions" in pr and not isinstance(pr["extensions"], dict):
            raise Refusal("payment_required.extensions: not an object")
        res["K4"] = ("verified" if any(_json_eq(pp["accepted"], a) for a in pr["accepts"])
                     else "failed:accepted_not_offered")
        if resource_url is not None and resource_url != _str(pr["resource"]["url"], "payment_required.resource.url"):
            res["K4"] = "failed:resource_url_mismatch"
    else:
        res["K4"] = "not_evaluated:absent:no_payment_required"

    # S7 (SPEC 32.26 (d)): SVM 1.5 and 3.1 at x402 737fae0, only when the requirements name transactionVersions or the
    # payload carries a Lighthouse instruction
    guards = [ix for ix in ixs if keys[ix["program"]] == LIGHTHOUSE]
    if acc["versions"] is not None or guards:
        res["S7"] = "verified"
        if tx["version"] == "legacy":
            notes.append("S7: a legacy message (SVM 1.5: deprecated, never advertised; a facilitator MAY still accept it)")
        elif acc["versions"] is not None and tx["version"] not in acc["versions"]:
            res["S7"] = "failed:transaction_version_not_advertised"
        if any(not ix["data"] or not 2 <= ix["data"][0] <= 17 for ix in guards):
            res["S7"] = "failed:lighthouse_instruction_not_an_assertion"   # MemoryWrite, MemoryClose, empty, unknown

    # T1 settlement reply
    st_id = None
    if "settlement" in doc:
        st = _obj(doc["settlement"], "settlement", ("success", "transaction", "network"),
                  ("payer", "errorReason", "errorMessage", "amount", "extensions"))
        if not isinstance(st["success"], bool):
            raise Refusal("settlement.success: not a boolean")
        if "extensions" in st and not isinstance(st["extensions"], dict):
            raise Refusal("settlement.extensions: not an object")
        for k in ("errorReason", "errorMessage"):        # errorMessage: x402 v2 5.3.2 (b56fe0f), free text, not read
            if k in st and not isinstance(st[k], str):
                raise Refusal("settlement.%s: not a string" % k)
        st_payer = _key(st["payer"], "settlement.payer") if "payer" in st else None
        st_amount = _u64(st["amount"], "settlement.amount") if "amount" in st else None
        if st["transaction"] != "":
            try:
                sol.b58decode(_str(st["transaction"], "settlement.transaction"), 64)
            except sol.SolRefusal:
                raise Refusal("settlement.transaction: not base58 of a 64-byte signature")
            st_id = st["transaction"]
        if st["success"] is not True:
            if st.get("errorReason") == "settlement_pending":
                res["T1"] = "not_evaluated:settlement_pending"
            else:
                res["T1"] = "failed:settlement_not_successful"
        elif st["network"] != acc["network"]:
            res["T1"] = "failed:settlement_network_not_accepted"
        elif st_id is None:
            res["T1"] = "failed:settlement_without_transaction"
        else:
            res["T1"] = "verified"
        # payer: x402 v2 5.3.2 says the payer's wallet, the SVM SettlementResponse said the fee payer up to 4241d56 and
        # the payer's wallet from 737fae0; either is accepted (a note for the fee payer), anything else contradicts the
        # transaction. amount: "the actual amount settled" = the matching transfer's.
        if st_payer is not None and st_payer == keys[0] != payer:
            notes.append("T1: settlement.payer is the fee payer (SVM at x402 737fae0: the payer's wallet)")
        if res["T1"] == "verified" and st_payer is not None and st_payer not in (keys[0], payer):
            res["T1"] = "failed:settlement_payer_mismatch"
        elif res["T1"] == "verified" and st_amount is not None and len(match) == 1 and st_amount != match[0]["amount"]:
            res["T1"] = "failed:settlement_amount_mismatch"
        if st_amount is not None and len(match) != 1:
            notes.append("T1: settlement.amount not compared (no single matching transfer)")
    else:
        res["T1"] = "not_evaluated:absent:no_settlement"

    # C1-C3 the confirmed transaction (declared RPC data)
    tx_id = None
    if ct is None:
        for k in ("C1", "C2", "C3"):
            res[k] = "not_evaluated:absent:no_chain_tx"
    else:
        if ctx["message"] != tx["message"] or ctx["signatures"][1:] != tx["signatures"][1:]:
            res["C1"] = "failed:chain_tx_not_the_payload"
        elif not sol.ed25519_verify(sol.b58decode(keys[0], 32), ctx["message"], ctx["signatures"][0], "dalek_strict"):
            res["C1"] = "failed:fee_payer_signature_invalid"
        else:
            res["C1"] = "verified"
        tx_id = sol.b58encode(ctx["signatures"][0])
        if st_id is not None and st_id != tx_id:
            res["C2"] = "failed:settlement_names_another_transaction"
        elif meta["err"] is not None:
            res["C2"] = "failed:transaction_error"
            notes.append("C2: the transaction failed on chain (meta.err %s): the transfer did not happen"
                         % json.dumps(meta["err"], sort_keys=True))
            if res["T1"] == "verified":         # a verified T1 names a transaction, and this branch has st_id == tx_id
                res["T1"] = "failed:settlement_reported_success_but_failed"
        else:
            res["C2"] = "verified"
        pre = _balances(meta["preTokenBalances"], "chain_tx.meta.preTokenBalances", nall)
        post = _balances(meta["postTokenBalances"], "chain_tx.meta.postTokenBalances", nall)
        if len(match) != 1:
            res["C3"] = "not_evaluated:no_single_matching_transfer"
        else:
            dest = all_keys.index(match[0]["destination"])
            b0, b1 = pre.get(dest, (acc["asset"], 0)), post.get(dest)
            ok = b1 is not None and b0[0] == b1[0] == acc["asset"] and b1[1] - b0[1] >= acc["amount"]
            res["C3"] = "verified" if ok else "failed:balance_delta_short"
            if ok and _balances_disagree(pre, post, tx, inner, transfers, acc["pay_to"], dest):
                res["C3"] = "failed:balances_not_the_transfers"
        notes.append("chain_tx is the RPC's getTransaction reply (declared): no Solana block header binds a transaction, "
                     "so the execution it shows is not bound to a block (block_bound false); chain_tx.slot, .blockTime and "
                     ".meta.fee are compared with nothing")
    xr, xn, xm = exchange_checks(doc, http_keys)        # SPEC 0.8: the HTTP exchange (X1-X7)
    if xr:
        res.update(xr)
        notes += xn
    import apc_transport                                 # SPEC 0.11.3: the payment over MCP or A2A
    tr, tn, tm = apc_transport.check(doc)
    res.update(tr)
    notes += tn
    import apc_payid                                     # SPEC 0.11.2: payment-identifier
    pir, pin = apc_payid.check(doc)
    res.update(pir)
    notes += pin
    # SPEC 0.11: signed offers and receipts (OR1-OR3)
    from apc_verify import offer_receipt_checks
    pr_doc, st_doc = doc.get("payment_required"), doc.get("settlement")
    orr, orn, orm = offer_receipt_checks(doc, {
        "evm": False, "network": acc["network"], "scheme": "exact", "asset": acc["asset"], "pay_to": acc["pay_to"],
        "amount": str(acc["amount"]),
        "resource_url": resource_url if resource_url is not None else
        (pr_doc["resource"]["url"] if isinstance(pr_doc, dict) else None),
        "payer": payer, "transaction": st_id, "success": st_doc["success"] if isinstance(st_doc, dict) else None,
        "block_time": ct["blockTime"] if ct is not None else None,
        "accepts": pr_doc["accepts"] if isinstance(pr_doc, dict) else None}, signer_trust)
    res.update(orr)
    notes += orn
    from apc_verify import builder_code_checks          # SPEC 0.16.1: BC1 declarations (no ERC-8021 calldata here)
    bcr, bcn, bcm = builder_code_checks(doc, None, evm=False)
    res.update(bcr)
    notes += bcn
    mandate_rep = None
    if mandate is not None:                              # SPEC 31.9: MP1-MP7 with the Memo binding; no proven block time
        from apc_verify import AP2_TSA_CERT
        mr, mn, mandate_rep = apc_mandate.check(mandate, None, acc, None, AP2_TSA_CERT[0], svm={
            "memos": [ix["data"] for ix in memos], "seller_memo": acc["memo"],
            # SPEC 32.30 (e): the mandate is held to what the transaction moves, not to what the seller asked
            "amount": match[0]["amount"] if len(match) == 1 else acc["amount"],
            "sole": len(match) == 1 and not [x for i, x in inner if i not in ata] and 1 == sum(
                keys[ix["program"]] not in (sol.COMPUTE_BUDGET, sol.MEMO_PROGRAM, LIGHTHOUSE) for i, ix in enumerate(ixs)
                if i not in ata),
            "pay_to": acc["pay_to"], "payer": payer,
            "clock": clock_bounds(tx) if res["C1"] == res["C2"] == "verified" else [None, None]})
        res.update(mr)
        notes += mn
    failed = sorted(k for k, x in res.items() if x.startswith("failed"))
    absent = sorted(k for k, x in res.items() if x.startswith("not_evaluated:absent:"))
    open_ = sorted(k for k, x in res.items() if x.startswith("not_evaluated") and k not in absent)
    # S1-S5 are each verified, failed or not_evaluated, so failed and open_ decide (section 5)
    verdict = "chain_failed" if failed else ("chain_incomplete" if open_ else "chain_verified")
    pv, pn = provenance(doc)                             # SPEC 0.6 G6
    if pn:
        notes.append(pn)
    return {"verdict": verdict, "checks": res, "failed": failed, "not_evaluated": open_, "absent": absent,
            "notes": notes, "payer": payer, "transfer_amount": str(match[0]["amount"]) if len(match) == 1 else None, "fee_payer": keys[0], "transaction_id": tx_id, "block_bound": False,
            "provenance": pv, "exchange": xm, **({"offer_receipt": orm} if orm is not None else {}),
            **({"builder_code": bcm} if bcm is not None else {}), **tm,
            **({"mandate": mandate_rep} if mandate_rep is not None else {})}
