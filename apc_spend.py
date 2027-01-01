"""apc_spend.py: ALL the payments of one AP2 mandate, against the whole movement of the account that pays (SPEC 32.30 (f)).
One payment cannot show what was spent before it. The account can: the user's mandate names the account, or the accounts, it may be paid
from, the statement lists every movement of that account, and each payment out of it must be one of the bundles given. Two payments for one
purchase are named, and a bundle signed and never sent holds its amount until the statements show that it was not paid (SPEC 32.48).

  python3 apc_spend.py --user-key JWK.json --asked NODE --asked NODE --statement FILE --statement FILE [--budget-unit major|minor]
                       [--status-key JWK.json] [--status-max-age SECONDS] [--clock-tolerance SECONDS] [--stop-cancels-signed]
                       [--period-cap AMOUNT/SECONDS] [--payer-keys KEYS.json] BUNDLE.json ...

--statement: what one node says of one token of that account (apc_statement.py asks it); at least two nodes for each
token the mandate can be paid in; with none the answer is `not_established`, never a usage error (SPEC 32.47). Offline.
--asked: the name of each node you asked, also of one that did not answer or answered otherwise. A statement is tied to it by its `source`.
Without it, or with one of them silent, no answer is `mandate_respected` (SPEC 32.36).
--payer-keys: the keys of the Hedera accounts that pay, as in apc_verify.py; without it a payment on Hedera cannot be used (SPEC 32.49).
--period-cap: a limit of yours, which the mandate does not state: at most AMOUNT, in the unit of `total`, in any SECONDS that end with a payment. When it alone is
past the answer is `over_the_reader_s_cap`, exit 1, and never `mandate_exceeded` (SPEC 32.59).
--status-key, --status-max-age: as in apc_guard.py, at the time of each payment's block. A payment whose block is later than a list, signed by that key, that
says revoked, by more than --clock-tolerance (60 seconds unless given), and that its agent signed after that list too, is a breach: `paid_after_the_revocation`
(SPEC 32.46). One signed before the stop and settled after it is in its row, `stop`, and the answer is `not_established`: AP2 has no term that says what a stop
does to it. --stop-cancels-signed: the mandate, or the contract it stands on, says that a stop cancels what is already signed. It is your word, it is
printed, and such a payment is then a breach (SPEC 32.54). Exit 0: `mandate_respected`, up to `as_of`; `final` when the mandate had expired by
then. Exit 1: `mandate_exceeded`, by the payments shown that every node reports alike; what is missing or in dispute could only
add (SPEC 32.34), and a file that cannot be used is left out and named in `also` (SPEC 32.64). `also`: every other reason found. `by_payment`: one row for each payment, with the limits it is past and the total so far; the time that counts is
`settled_at`, the block's, not `signed_at`, the agent's word (SPEC 32.37). `total` is gross; `by_token` gives what came in and the net too, never compared with a limit. `does_not_show`: what the answer cannot say, for no one can see it from what is given. Exit 2: `not_established`, with the reason. Exit 64: usage. Exit 70: an error of this program,
nothing decided. The statements are the word of the nodes: two that lie together are believed. A statement carries no
signature: ask the nodes yourself, a file from whoever pays is that party's word."""
import hashlib
import json
import re
import sys

import apc_siglib
apc_siglib.guard("apc_spend", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_assets  # noqa: E402
import apc_guard  # noqa: E402
import apc_mandate  # noqa: E402
import apc_payid  # noqa: E402
import apc_verify  # noqa: E402
import apc_v1  # noqa: E402

FORMAT = "apc-spend-statement/1"
FORMAT2 = "apc-spend-statement/2"       # EVM: one movement for each Transfer event, with its log index and the other address (SPEC 32.55)
FORMAT3 = "apc-spend-statement/3"       # and the nonce of the authorization that made it (SPEC 32.68)
KEYS = {"format", "source", "network", "asset", "account", "from_time", "to_time", "accounts"}


# SPEC 32.36 (c): said in the answer itself; the second is of `mandate_respected` alone, a breach holds without the payment left out
DOES_NOT_SHOW = ("that no other node was asked, and answered otherwise: `nodes_asked` is the word of who asked",
                 "a payment left out here that none of these nodes reports")
NOT_DELIVERED = "what was asked for and what was delivered: only the payments are read"     # SPEC 32.45 (b)
STOP_NOT_SHOWN = ("a stop issued after the status list shown and not after the payment's block: `status` gives the age of that list in each row",
                  "a stop of the mandate: a row with an empty `status` is of a payment that names no status list")     # SPEC 32.37 (g)


STOPPED = "when a payment settled after a stop was signed: `signed_at` is the word of the agent that signs, and no clock but its own is behind it"     # SPEC 32.54 (d)
CLOCK_TOLERANCE = 60        # seconds
PURCHASES = "that payments of different purchases are not for one: the names of a purchase in `purchase` are the word of who pays"      # SPEC 32.48 (e)
SENT = {"settlement", "chain_tx", "inclusion", "canonical", "facilitator"}       # a bundle with none of them is an attempt
SAYS_VALID = (None, "mandate_status_later_than_the_payment")      # what apc_guard.status_unknown answers of a list that says valid


class Open(Exception):
    pass


def _int(v, what):
    if type(v) is not int or not 0 <= v < 1 << 256:
        raise ValueError("statement: %s is not a whole number from 0" % what)
    return v


def read_statement(d):
    """Closed at every level; the opening balance and the movements must give the closing one. {name: (time, change)}, or in formats 2 and 3
    {"TRANSACTION#INDEX": (time, change, the other address, the nonce or None)}."""
    if not isinstance(d, dict) or set(d) != KEYS or d["format"] not in (FORMAT, FORMAT2, FORMAT3) or not isinstance(d["accounts"], list) \
            or any(not isinstance(d[k], str) or not d[k] for k in ("source", "network", "asset", "account")):
        raise ValueError("statement: not %s" % FORMAT)
    if _int(d["from_time"], "from_time") > _int(d["to_time"], "to_time"):
        raise ValueError("statement: from_time after to_time")
    if d["format"] != FORMAT:
        return _events(d)
    moves, seen = {}, set()
    for a in d["accounts"]:
        if not isinstance(a, dict) or set(a) != {"address", "opening", "closing", "movements"} or not isinstance(a["address"], str) \
                or a["address"] in seen or not isinstance(a["movements"], list):
            raise ValueError("statement: an account is malformed or listed twice")
        seen.add(a["address"])
        total, txs = _int(a["opening"], "opening"), set()
        for m in a["movements"]:
            if not isinstance(m, dict) or set(m) != {"transaction", "time", "change"} or not isinstance(m["transaction"], str) \
                    or type(m["change"]) is not int or m["transaction"] in txs:
                raise ValueError("statement: a movement is malformed or listed twice")
            if not d["from_time"] <= _int(m["time"], "time") <= d["to_time"]:
                raise ValueError("statement: a movement is outside its time")
            txs.add(m["transaction"])
            total += m["change"]
            t, c = moves.get(m["transaction"], (m["time"], 0))
            if t != m["time"]:
                raise ValueError("statement: one transaction at two times")
            moves[m["transaction"]] = (t, c + m["change"])
        if total != _int(a["closing"], "closing"):
            raise Open("the_movements_do_not_give_the_balance:%s" % a["address"])
    if not d["network"].startswith("solana:") and len({t.lower() for t in moves}) != len(moves):
        raise ValueError("statement: one transaction under two spellings")
    return moves


HEX32, ADDRESS = re.compile("0x[0-9a-f]{64}").fullmatch, re.compile("0x[0-9a-f]{40}").fullmatch


def _events(d):
    """Formats 2 and 3: a movement is a Transfer event, named by its transaction and its log index."""
    if not re.fullmatch("eip155:[1-9][0-9]{0,31}", d["network"]) or len(d["accounts"]) != 1:
        raise ValueError("statement: formats 2 and 3 are of one account on an EVM network")
    a, moves, times, nonces = d["accounts"][0], {}, {}, set()
    if not isinstance(a, dict) or set(a) != {"address", "opening", "closing", "movements"} or not isinstance(a["address"], str) or a["address"] != d["account"].lower() or not isinstance(a["movements"], list):
        raise ValueError("statement: an account is malformed or is not the statement's")
    total = _int(a["opening"], "opening")
    for m in a["movements"]:
        if not isinstance(m, dict) or set(m) != {"transaction", "index", "counterparty", "time", "change"} | ({"nonce"} if d["format"] == FORMAT3 else set()) or type(m["change"]) is not int or m["change"] == 0 \
                or any(not isinstance(m[k], str) or not good(m[k]) for k, good in (("transaction", HEX32), ("counterparty", ADDRESS))):
            raise ValueError("statement: a movement is malformed")
        name, t = "%s#%d" % (m["transaction"], _int(m["index"], "index")), _int(m["time"], "time")
        if name in moves:
            raise ValueError("statement: one event is listed twice")
        nonce = m.get("nonce")
        if nonce is not None:
            if not isinstance(nonce, str) or not HEX32(nonce) or m["change"] > 0 or nonce in nonces:
                raise ValueError("statement: a nonce is malformed, of a movement that comes in, or listed twice")
            nonces.add(nonce)
        if not d["from_time"] <= t <= d["to_time"]:
            raise ValueError("statement: a movement is outside its time")
        if times.setdefault(m["transaction"], t) != t:
            raise ValueError("statement: one transaction at two times")
        moves[name] = (t, m["change"], m["counterparty"], nonce)
        total += m["change"]
    if total != _int(a["closing"], "closing"):
        raise Open("the_movements_do_not_give_the_balance:%s" % a["address"])
    return moves


def _index(doc):
    """The log index of the payment's Transfer event, as its bundle carries it, None without one."""
    log = (doc.get("chain_tx") if isinstance(doc.get("chain_tx"), dict) else {}).get("log_transfer")
    i = log.get("logIndex") if isinstance(log, dict) else None
    return int(i, 16) if isinstance(i, str) and re.fullmatch("0x[0-9a-fA-F]{1,16}", i) else None


def _known(d, name):
    """What `d` holds of a movement: under its own name, or under its transaction alone, which stands for all its events."""
    return d.get(name) or d.get(name.split("#")[0])


def _hides_an_instrument(mod, member, name):
    """An element nobody disclosed in an `allowed` list of payment instruments: it can name another account (SPEC 32.30 (f))."""
    a = next(x for x in member["pack"]["artifacts"] if x["name"] == name)
    p, census = mod.parse_sd_jwt(a["sd_jwt_compact"]), {}
    oc = apc_mandate._content(mod.resolve_disclosures(p["payload"], p["disclosures"], census))
    return any(h is x.get("allowed") for h in census["hidden"] for x in oc["constraints"] if x["type"] == "payment.allowed_payment_instruments")


BROKEN = {"failed:amount_out_of_range": "amount_over_the_mandate", "failed:payee_not_allowed": "another_payee", "failed:preset_changed:payee": "another_payee",
          "failed:preset_changed:payment_amount": "amount_over_the_mandate", "failed:amount_exceeds_budget": "budget"}      # SPEC 32.53 (c)


def _past(rep):
    """The limits that the closed mandate itself is past, None when what fails is not one of them."""
    m = rep.get("mandate") or {}
    fails = [r for _, r in m.get("constraints") or () if r.startswith("failed")]
    if any(r not in BROKEN or (BROKEN[r] == "amount_over_the_mandate" and m["stated"]["amount"] != "over") for r in fails):
        return None
    return {BROKEN[r] for r in fails}


def _verify(doc, apart=False):
    """The verifier's report; `apart`: with the status of the mandate left to the caller (SPEC 32.46 (a))."""
    was, apc_mandate.STATUS_APART[0] = apc_mandate.STATUS_APART[0], apart
    try:
        rep = apc_verify.verify_bundle(doc)
    finally:
        apc_mandate.STATUS_APART[0] = was
    if rep["failed"] and (rep["failed"] != ["MP3"] or not SENT & set(doc) or not _past(rep)):
        raise Open("check_failed:" + ",".join("%s=%s" % (k, rep["checks"][k]) for k in rep["failed"]))
    return rep


def _usable(doc, user_key, status_key, status_max_age):
    """One payment as its own bundle proves it under its mandate, or Open with the reason why it cannot be used (SPEC 32.34 (b))."""
    if not isinstance(doc, dict) or doc.get("bundle_version") not in ("apc-0.1", "apc-0.2", "apc-0.3", "apc-0.5", "apc-0.13", "apc-0.26") or "mandate" not in doc:
        raise Open("not_a_payment_with_a_mandate")
    sent = bool(SENT & set(doc))
    rep, given, doc, stopped = _verify(doc, not sent), doc, apc_v1.read(doc), False      # SPEC 32.42 (c); a revoked attempt can be paid like any other
    c, m = rep["checks"], rep.get("mandate") or {}
    shown, mod = sent and all(c.get(k) == "verified" for k in ("T1", "C1", "C2", "C3")), apc_mandate._load()[0]
    if shown and c.get("MP2", "").startswith("not_evaluated:mandate_status_"):      # any status but `valid`, by the token in the pack
        why, not_that_key = c["MP2"].split(":", 1)[1], "mandate_status_not_signed_by_the_status_key"
        said = [apc_guard.status_unknown(mod, doc["mandate"], (n,), 0, status_key, status_max_age) for n in (m["open"], m["closed"])]
        stopped = "mandate_status_invalid" in said          # by the reader's key: whether it was so at the block is judged there (SPEC 32.46)
        if not stopped:
            # the pack's own key is whoever built it: the guard's answer on the same pack
            raise Open("%s:%s" % (not_that_key if next((x for x in said if x), None) == not_that_key else why, doc["settlement"]["transaction"]))
        rep = _verify(given, True)
        c, m = rep["checks"], rep["mandate"]
    inside = c.get("C1") == "not_applicable:indirect_call" and all(c.get(k) == "verified" for k in ("T1", "C2", "C3"))
    if inside and any(c.get(k) != "verified" for k in ("L2.sig", "MP4")):
        raise Open(INSIDE + doc["settlement"]["transaction"])
    if (sent and not shown and not inside) or c.get("MP4") != "verified":
        raise Open("payment_not_shown_executed_under_the_mandate")
    others, past = [k for k in rep["not_evaluated"] if k not in ("MP3", "MP6")], _past(rep)
    unread = any(r != "verified" and r not in apc_guard.NEEDS_STATE and r not in BROKEN for _, r in m["constraints"])
    if others or (unread and not past):         # a term not read hides no limit already past
        raise Open("check_open:" + ",".join(others or ["MP3"]))
    oc, okey, ident = apc_guard._hop(mod, doc["mandate"], m["open"])
    cc, _, use = apc_guard._hop(mod, doc["mandate"], m["closed"])
    if not apc_mandate._jwk_eq(okey, user_key):
        raise Open("open_mandate_not_signed_by_the_user_key")
    svm, acc = doc["bundle_version"] in ("apc-0.5", "apc-0.26"), doc["payment_payload"]["accepted"]
    low = str if svm else str.lower
    payer, signed = rep["payer"] if svm else doc["payment_payload"]["payload"]["authorization"]["from"].lower(), (m.get("closed_hop") or {}).get("iat")
    amount, currency = apc_mandate._amount(cc["payment_amount"])
    return {"inside": inside, "nonce": None if svm else doc["payment_payload"]["payload"]["authorization"]["nonce"].lower(), "tx": low(doc["settlement"]["transaction"]) if sent else None, "index": None if svm else _index(doc), "to": None if svm else doc["payment_payload"]["payload"]["authorization"]["to"].lower(), "until": apc_guard._window(doc),
            "purchase": cc["transaction_id"], "payee": cc["payee"], "operation": (apc_payid.operation(doc) or (None,))[0], "use": use, "mandate": ident, "terms": oc, "time": m["time"], "amount": amount, "currency": currency,
            "place": (acc["network"], payer, low(acc["asset"])), "signed_at": signed if type(signed) is int else None, "stopped": stopped,
            "stated": m["stated"], "past": past, "unread": unread,
            "status": [(mod, doc["mandate"], ((m["open"], ident), (m["closed"], use)))], "hides": _hides_an_instrument(mod, doc["mandate"], m["open"])}


def _account(instrument):
    """(network, account) of an instrument whose `id` is an account in CAIP-10 form, None of any other."""
    if apc_mandate.names_account(instrument, "eip155:0", "") is None:
        return None
    kind, ref, who = instrument["id"].split(":")
    return (kind.lower() + ":" + ref, who.lower() if kind.lower() == "eip155" else who)


def _named(terms):
    """The accounts an open mandate names, None for an instrument that is not an account."""
    return [_account(a) for x in terms["constraints"] if x["type"] == "payment.allowed_payment_instruments" for a in x["allowed"]]


def _tokens(accounts, currency):
    """{(network, account, token): its decimals} of the tokens of this currency known on the network of each account."""
    return {(n, who, a): s[1] for t in (apc_assets.ASSETS, apc_mandate.SVM_ASSETS) for (net, a), s in t.items() for n, who in accounts if n == net and apc_mandate.TOKEN_CURRENCY.get(s[0]) == currency}


def plainer(d):
    """A statement of format 3 that was read, as format 2 says it: without the nonces."""
    return dict(d, format=FORMAT2, accounts=[dict(a, movements=[{k: v for k, v in m.items() if k != "nonce"} for m in a["movements"]]) for a in d["accounts"]])


def _read(d, places):
    """((network, account, token), its movements) of a statement, or (None, why it cannot be used)."""
    try:
        moves, low = read_statement(d), str if d["network"].startswith("solana:") else str.lower
    except Open as e:
        return None, str(e)
    place = (d["network"], low(d["account"]), low(d["asset"]))
    return (place, moves) if place in places else (None, OTHER)


INSIDE = "payment_inside_another_call:"      # SPEC 32.34 (d)
OTHER = "a_statement_is_of_another_account_or_token"
ROW = ("transaction", "index", "network", "account", "asset", "units", "amount", "signed_at", "settled_at", "state", "over", "reasons", "total_so_far", "status", "purchase", "against_the_mandate", "stop")
LIMITS = ("paid_after_the_revocation", "another_payee", "amount_over_the_mandate", "used_more_than_once", "max_occurrences", "too_soon_for_the_frequency", "budget")


def _row(state, tx=None, place=(None, None, None), over=(), reasons=(), **known):
    tx, _, index = (tx or "").partition("#")
    return dict(dict.fromkeys(ROW), state=state, transaction=tx or None, index=int(index) if index else None, network=place[0], account=place[1], asset=place[2], over=list(over), reasons=list(reasons), **known)


def _bought(u):
    """What names the purchase in the bundle: the first and the last are signed, the x402 identifier is not (SPEC 32.48 (a))."""
    return {"transaction_id": u["purchase"], "payment_identifier": u["operation"] and u["operation"][0], "closed_mandate_sha256": u["use"]}


def _status(u, t, key, max_age, tolerance):
    """(what each hop that names a status list showed of it and how old that was at the payment's block (SPEC 32.37 (g)), the time of the first list that shows
    one of them revoked by then, beyond the tolerance of the clocks (SPEC 32.46), None without one, what is not shown valid)."""
    out, revoked, valid, why = [], [], [], []
    for mod, member, names in u["status"]:
        for n, hop in names:    # one at a time: the first one that does not hold would end the reading. `hop`: the bytes signed, for its name in a pack is nobody's word
            seen = []
            r = apc_guard.status_unknown(mod, member, (n,), t, key, max_age, seen)
            out += [{"artifact": s["artifact"], "status_as_of": s["status_as_of"], "age": None if s["status_as_of"] is None else t - s["status_as_of"]} for s in seen]
            if r in SAYS_VALID and seen and out[-1]["status_as_of"] is not None:
                valid.append((hop, out[-1]["status_as_of"]))
            if r == "mandate_status_invalid" and tolerance < out[-1]["age"] <= max_age:
                revoked.append((hop, out[-1]["status_as_of"]))
            elif r:
                why.append("mandate_status_too_old" if r == "mandate_status_invalid" and out[-1]["age"] > max_age else r)
    proven = [(hop, at) for hop, at in revoked if not any(hop == other and since >= at for other, since in valid)]       # a list as late or later says valid: no proof (SPEC 32.46 (c))
    return out, min((at for _, at in proven), default=None), list(dict.fromkeys(why + ["mandate_status_invalid"] * (len(proven) < len(revoked))))


def _stop(u, t, at, tolerance):
    """SPEC 32.54: a payment settled at `t`, after the stop `at`, beside the time its agent wrote when it signed."""
    s = u["signed_at"]
    signed = "not_stated" if s is None else "before_the_stop" if s < at - tolerance else "after_the_stop" if s > at + tolerance else "the_clocks_can_differ"
    return {"stopped_at": at, "signed_at": s, "settled_at": t, "settled_after": t - at, "signed": signed, "executable_until": u["until"], "clock_tolerance": tolerance}


def spend(docs, user_key, statements, budget_unit=None, status_key=None, status_max_age=apc_guard.STATUS_MAX_AGE, asked=(), tolerance=CLOCK_TOLERANCE, stop_cancels_signed=False, period=None):
    window = 0, None
    unusable, gaps, rows, uses, refused, doubted = [], [], [], {}, {}, {}     # what cannot be used, and what is missing or in dispute: SPEC 32.34 (b)

    def answer(verdict, reason, also, **more):
        rows.sort(key=lambda r: (r["settled_at"] is None, r["settled_at"] or 0, r["transaction"] or "", r["index"] or 0, r["asset"] or "", r["account"] or ""))
        cap = None if period is None else dict(zip(("amount", "seconds", "highest", "reached_at"), (*period, *window)), outcome={"mandate_respected": "within"}.get(verdict, "not_established"))
        if cap and cap["highest"] > cap["amount"]:
            cap["outcome"] = "over"
        return dict(more, period_cap=cap, budget_unit=budget_unit or "not_given", stop_cancels_signed=stop_cancels_signed or "not_stated", verdict=verdict, also=[x for x in dict.fromkeys(also) if x != reason], by_payment=rows, **({} if reason is None else {"reason": reason}))
    head, read = None, []
    for doc in docs:
        try:
            read.append((doc, _usable(doc, user_key, status_key, status_max_age), None))
        except Open as e:
            read.append((doc, None, e))
    read.sort(key=lambda x: 0 if x[1] is None else 2 if x[1]["tx"] is None else x[1]["inside"])       # the attempts last: what they are is told by the payments
    good = [u for _, u, _ in read if u]
    sheets, netted = [], set()
    if good:
        mine = _tokens({u["place"][:2] for u in good if u["mandate"] == good[0]["mandate"]} | {a for a in _named(good[0]["terms"]) if a}, good[0]["currency"])
        for d in statements:
            place, moves = _read(d, mine)
            sheets.append((d, place, moves))
            if place and d["format"] == FORMAT:
                netted.add(d["network"])        # there a movement is a whole transaction; one that cannot be used does not say how the others are read (SPEC 32.64 (a))
    plain = {place for d, place, _ in sheets if place and d["format"] == FORMAT2}       # a node there names no nonce: its account is read without them (SPEC 32.68 (a))
    called = {}         # what the statements call the movement that an authorization made (SPEC 32.68 (b))
    for _, place, moves in sheets:
        for name, m in moves.items() if place and place not in plain else ():
            if m[3:] and m[3]:
                key = place, name.split("#")[0], m[3]
                called[key] = min(name, called.get(key, name))
    for n, (doc, u, _) in enumerate(read):
        name = u and called.get((u["place"], u["tx"], u["nonce"]))
        if name:
            u["tx"] = name
        elif u and u["inside"]:
            read[n] = doc, None, Open(INSIDE + doc["settlement"]["transaction"])
        elif u and u["tx"] and u["index"] is not None and u["place"][0] not in netted:
            u["tx"] += "#%d" % u["index"]
    stopped, tries = {(u["place"][0], u["tx"]) for u in good if u["stopped"]}, {}
    for doc, u, bad in read:
        try:
            if bad:
                raise bad
            key = (u["place"][0], u["tx"])
            if head and u["mandate"] != head["mandate"]:
                raise Open("two_mandates")
            if key in stopped and key in uses and u["use"] == uses[key]["use"]:       # one payment, and another list that speaks of it (SPEC 32.46 (c))
                uses[key]["status"] += u["status"]
                continue
            if key in uses and u["use"] != uses[key]["use"]:
                raise Open("two_payments_claim_one_movement" if "#" in key[1] else "two_payments_in_one_transaction_and_no_index")
            if key in uses or u["use"] in tries or any(u["use"] == x["use"] for x in uses.values()):
                raise Open("a_payment_is_given_twice")
            if head and u["currency"] != head["currency"]:
                raise Open("two_currencies")
        except Open as e:
            tx = (doc.get("settlement") or {}).get("transaction") if isinstance(doc, dict) and isinstance(doc.get("settlement"), dict) else None
            unusable.append(str(e))
            rows.append(_row("cannot_be_used", tx if isinstance(tx, str) else None, reasons=[str(e)]))
            if isinstance(tx, str):
                tx = tx.lower() if tx[:2] in ("0x", "0X") else tx        # base58 has no 0
                net = (doc.get("chain_tx") if isinstance(doc.get("chain_tx"), dict) else {}).get("network")
                if tx[:2] == "0x" and _index(doc) is not None and not (isinstance(net, str) and net in netted):
                    rows[-1]["index"], tx = _index(doc), "%s#%d" % (tx, _index(doc))
                refused.setdefault(tx, rows[-1])
                doubted.setdefault(tx, []).append(str(e))
            continue
        head = head or u
        if u["tx"] is None:
            tries[u["use"]] = u
        else:
            uses[key] = u
    if head is None:
        return answer("not_established", unusable[0], unusable[1:])
    oc, currency = head["terms"], head["currency"]
    cons = {t: [x for x in oc["constraints"] if x["type"] == "payment." + t] for t in ("allowed_payment_instruments", "amount_range", "budget", "agent_recurrence")}
    named = _named(oc)
    given = [*uses.values(), *tries.values()]
    accounts = sorted({u["place"][:2] for u in given} | {a for a in named if a})
    if any(u["hides"] for u in given):
        gaps.append("the_mandate_can_name_an_account_not_shown")
    if not named or None in named:
        gaps.append("the_mandate_does_not_name_one_account")
    if "payment_amount" not in oc and not cons["amount_range"] and not cons["budget"]:
        gaps.append("mandate_without_an_amount_limit")      # nothing binds its currency: a use in another one is not looked at
    if cons["agent_recurrence"] and not cons["budget"]:
        gaps.append("mandate_without_a_total")
    exp, nbf = head["time"]["exp"], head["time"]["nbf"]
    start = max([t for t in (oc.get("iat"), nbf) if type(t) is int], default=0)
    decimals = _tokens(accounts, currency)
    gaps += ["no_token_of_the_currency_known_on:" + n for n in sorted({n for n, _ in accounts} - {n for n, _, _ in decimals})]
    found, used = {p: [] for p in sorted(decimals)}, []
    for d, place, moves in sheets:
        if place not in found:
            unusable.append(moves if place is None else OTHER)
            continue
        low = str if d["network"].startswith("solana:") else str.lower
        used.append(d)
        if place in plain and d["format"] == FORMAT3:         # as format 2 says it: without the nonces
            moves, d = {t: (*x[:3], None) for t, x in moves.items()}, plainer(d)
        found[place].append((d["source"], {low(t): x for t, x in moves.items() if x[1]}, d))
    if any(d["from_time"] > start for d in used):
        gaps.append("a_statement_starts_after_the_mandate")
    label = (lambda p: p[2]) if len(accounts) == 1 else ":".join
    moved, late, received, agreed, doubt = {}, set(), [], {}, {}
    for p, got in found.items():
        few = len({s for s, _, _ in got}) < 2
        if few:
            doubt[p] = "needs_the_statements_of_two_nodes:" + label(p)
        elif any({k: v for k, v in d.items() if k != "source"} != {k: v for k, v in got[0][2].items() if k != "source"} for _, _, d in got):
            doubt[p] = "the_nodes_disagree:" + label(p)
        for tx in sorted({tx for _, m, _ in got for tx in m}):
            told, key = [m.get(tx) for _, m, _ in got], (p[0], tx)
            mine = key in uses and uses[key]["place"] == p
            if few or any(x != told[0] for x in told):      # one node's word, or two that differ: nothing to count (SPEC 32.34 (a))
                if not mine and not _known(refused, tx) and any(x and x[1] < 0 and x[0] >= start for x in told):
                    rows.append(_row("not_agreed", tx, p, reasons=[doubt[p]]))
                continue
            agreed[p, tx] = told[0]
            t, change = told[0][:2]
            if change > 0 and t >= start:
                received.append({**dict(zip(("transaction", "index", "from"), (tx.split("#")[0], int(tx.split("#")[1]), told[0][2]) if "#" in tx else (tx, None, None))), "time": t, "network": p[0], "account": p[1], "asset": p[2], "units": change})
            elif change < 0 and t >= start and key not in uses and _known(refused, tx):      # shown, so not `payments_not_shown`: its row says what it moved
                here = dict(network=p[0], account=p[1], asset=p[2], units=-change, settled_at=t)
                row = _known(refused, tx)
                if row["settled_at"] is None:
                    row.update(here)
                else:
                    rows.append(dict(row, **here))
            elif change < 0 and t >= start and not mine:
                after = exp is not None and t > exp
                if after:
                    late.add(tx)
                else:
                    moved.setdefault(key, []).append(p)
                if after or key not in uses:
                    rows.append(_row("after_the_mandate" if after else "not_shown", tx, p, units=-change, settled_at=t,
                                     reasons=["the_account_paid_after_the_mandate" if after else "payments_not_shown"]))
    gaps += [doubt[p] for p in found if p in doubt]
    counted, left = [], {}
    for key, u in uses.items():
        p, tx = u["place"], u["tx"]
        units = u["amount"] * 10 ** (decimals[p] - apc_mandate.ISO4217_EXPONENT[currency])
        t, change, *to = agreed.get((p, tx), (None, None))
        if (p, tx) in agreed:
            why = "a_payment_is_not_in_the_statement_within_the_mandate" if change > 0 or t < start else "a_payment_settled_after_the_mandate" if exp is not None and t > exp \
                else "the_statement_moves_another_amount" if -change != units else "the_statement_pays_another_address" if to and to[0] != u["to"] \
                else "the_statement_names_another_authorization" if to[1:] and to[1] not in (None, u["nonce"]) else None
        else:                   # with two nodes or more that all lack it nobody is in dispute on it, whatever else they differ on
            why = "no_node_reports_a_payment_shown" if len({s for s, _, _ in found[p]}) > 1 and not any(tx in m for _, m, _ in found[p]) else doubt[p]
        if why is None:
            counted.append((t, tx, units, u))
        else:
            left.setdefault(why, []).append(tx)
            rows.append(_row("not_counted", tx, p, reasons=[why], units=units, amount=u["amount"], signed_at=u["signed_at"], settled_at=t, purchase=_bought(u), against_the_mandate=u["stated"]))
    other = {(tx, p[:2] == uses[n, tx]["place"][:2]) for (n, tx), ps in moved.items() if (n, tx) in uses for p in ps}
    for why, txs in (("payments_not_shown", {tx for n, tx in moved if (n, tx) not in uses}),
                     ("no_node_reports_a_payment_shown", left.get("no_node_reports_a_payment_shown")),
                     ("a_payment_is_not_in_the_statement_within_the_mandate", left.get("a_payment_is_not_in_the_statement_within_the_mandate")),
                     ("a_payment_settled_after_the_mandate", left.get("a_payment_settled_after_the_mandate")),
                     ("the_account_paid_after_the_mandate", late),      # signed in time and settled after, or another use of the account: a statement cannot say which
                     ("one_transaction_pays_in_two_tokens", {tx for tx, same in other if same}),
                     ("one_transaction_pays_from_two_accounts", {tx for tx, same in other if not same}),
                     ("the_statement_moves_another_amount", left.get("the_statement_moves_another_amount")),
                     ("the_statement_pays_another_address", left.get("the_statement_pays_another_address")),
                     ("the_statement_names_another_authorization", left.get("the_statement_names_another_authorization"))):
        if txs:
            gaps.append(why + ":" + ",".join(sorted(txs)))
    budgets, last = [apc_mandate._budget_readings(b["max"], b["currency"]) for b in cons["budget"]], []
    total, before, paid, bought = 0, None, {}, []
    for n, (t, tx, units, u) in enumerate(sorted(counted, key=lambda x: x[:2]), 1):
        total, over, why = total + u["amount"], set(u["past"]), []
        paid[u["place"]] = paid.get(u["place"], 0) + units
        if n > 1 and not cons["agent_recurrence"]:
            over.add("used_more_than_once")
        for r in cons["agent_recurrence"]:
            if r.get("max_occurrences") is not None and n > r["max_occurrences"]:
                over.add("max_occurrences")
            if n > 1 and r["frequency"] in apc_guard.PERIOD and t < apc_guard.next_use(before, r["frequency"]):
                over.add("too_soon_for_the_frequency")
        for b, _ in budgets:
            if b is not None and (total > b[-1] or (budget_unit == "minor" and total > b[0])):
                over.add("budget")
            elif b is not None and budget_unit is None and total > b[0]:
                why.append("budget_unit_ambiguous")
        for v in bought if u["purchase"] else ():
            if u["purchase"] == v["purchase"]:      # a gap, not a limit: AP2 lets an agent sign again after a rejection receipt, and none is read (SPEC 32.48 (b))
                same = "one_purchase_paid_twice" if apc_mandate._merchant_matches(u["payee"], v["payee"]) else "one_purchase_with_two_payees"
            else:
                same = "one_payment_identifier_on_two_payments" if u["operation"] is not None and u["operation"] == v["operation"] else None
            if same and same not in why:
                why.append(same)
                gaps.append(same + ":" + tx)
        if not u["purchase"] and len(counted) > 1:
            why.append("a_payment_names_no_purchase")
            gaps.append(why[-1] + ":" + tx)
        if u["unread"]:
            why.append("a_term_of_the_mandate_is_not_read")
            gaps.append(why[-1] + ":" + tx)
        bought.append(u)
        (lists, at, stale), before = _status(u, t, status_key, status_max_age, tolerance), t
        stop = None if at is None else _stop(u, t, at, tolerance)
        if stop and (stop_cancels_signed or stop["signed"] == "after_the_stop"):
            over.add("paid_after_the_revocation")
        elif stop:          # the mandate does not say what a stop does to a payment already signed: neither way (SPEC 32.54 (b))
            why.append("signed_before_stop_settled_after" if stop["signed"] == "before_the_stop" else "settled_after_the_stop_and_not_shown_when_signed")
            gaps.append(why[-1] + ":" + tx)
        gaps += ["%s:%s" % (x, tx) for x in stale]
        why = stale + why
        why += [x for x in _known(doubted, tx) or () if x != "a_payment_is_given_twice"]      # another bundle of it shows, for one, a stop
        last = why
        rows.append(_row("counted", tx, u["place"], [x for x in LIMITS if x in over], why, units=units, amount=u["amount"], signed_at=u["signed_at"], settled_at=t, total_so_far=total,
                         status=lists, stop=stop, purchase=_bought(u), against_the_mandate=u["stated"]))
    as_of, held = min((d["to_time"] for d in used), default=None), 0
    explained = {(u["place"], u["tx"]) for _, _, _, u in counted}
    moves_unexplained = {p for (p, tx), (t, change, *_) in agreed.items() if change < 0 and t >= start and (p, tx) not in explained}
    for use, u in sorted(tries.items()):
        p, open_ = u["place"], None
        if p in doubt or p in moves_unexplained or u["until"] is None or as_of <= u["until"]:      # it was paid, or can still be, for all that is shown (SPEC 32.48 (c))
            open_, held = "an_attempt_can_still_be_paid", held + u["amount"]
            gaps.append(open_ + ":" + use)
        rows.append(_row("held" if open_ else "not_paid", None, p, reasons=[open_] if open_ else [], units=u["amount"] * 10 ** (decimals[p] - apc_mandate.ISO4217_EXPONENT[currency]),
                         amount=u["amount"], signed_at=u["signed_at"], purchase=_bought(u), against_the_mandate=u["stated"]))
    if any(r["frequency"] not in apc_guard.PERIOD for r in cons["agent_recurrence"]):
        gaps.append("recurrence_frequency_unknown")
    gaps += [why for b, why in budgets if b is None] + ["budget_unit_ambiguous"] * ("budget_unit_ambiguous" in last)
    nodes = sorted({d["source"] for d in used})
    if not asked:
        gaps.append("the_nodes_asked_are_not_declared")
    else:
        gaps += ["a_statement_of_a_node_not_declared:" + s for s in nodes if s not in asked]
        gaps += ["a_node_asked_gives_no_statement:%s:%s" % (s, label(p)) for p in found for s in sorted(asked) if s not in {x for x, _, _ in found[p]}]
    if period:          # the payments counted in the seconds that end with each one, and the largest of those sums
        window = max(((sum(u["amount"] for t, _, _, u in counted if end - period[1] < t <= end), -end) for end, *_ in counted), default=(0, None))
        window = window[0], window[1] and -window[1]
    breaches = [x for x in LIMITS if any(x in r["over"] for r in rows)]
    payees = {(u["place"], u["to"]) for _, _, _, u in counted}
    for r in received:          # SPEC 32.58 (a): who sent it, when the statement says so; never why
        r["from_a_payee"] = "not_stated" if r["from"] is None else ((r["network"], r["account"], r["asset"]), r["from"]) in payees
    back = {p: [r for r in received if (r["network"], r["account"], r["asset"]) == p] for p in found}
    came = {p: sum(r["units"] for r in received if (r["network"], r["account"], r["asset"]) == p) for p in found}
    told = {"mandate_sha256": head["mandate"], "payments": len(counted), "total": total, "held": held, "clock_tolerance": tolerance, "currency": currency, "as_of": as_of,
            "network": accounts[0][0] if len({n for n, _ in accounts}) == 1 else None, "accounts": [":".join(a) for a in accounts],
            "by_token": [{"network": p[0], "account": p[1], "asset": p[2], "paid": paid.get(p, 0), "received": came[p],
                          "returned_by_payees": "not_stated" if any(r["from"] is None for r in back[p]) else sum(r["units"] for r in back[p] if r["from_a_payee"]), "net": paid.get(p, 0) - came[p]} for p in found],
            "received": sorted(received, key=lambda r: (r["time"], r["transaction"], r["index"] or 0, r["network"], r["account"], r["asset"])),
            "not_counted": sorted(tx for txs in left.values() for tx in txs), "nodes": nodes, "nodes_asked": sorted(asked),
            "statements": sorted([d["source"], d["asset"], hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()] for d in used)}
    after = [r for r in rows if r["stop"]]
    stop = [s for s, there in zip(STOP_NOT_SHOWN, (True, False)) if any(r["state"] == "counted" and r not in after and bool(r["status"]) is there for r in rows)] + [STOPPED] * bool(after) + [PURCHASES] * (len(counted) > 1)
    past, also = bool(breaches) or window[0] > (period or window)[0], unusable + breaches[1:] + gaps
    told["does_not_show"] = [*DOES_NOT_SHOW[:1 if past else 2], NOT_DELIVERED] + stop
    if past:            # what is proven, by what can be used alone, comes before what cannot (SPEC 32.64)
        return answer("mandate_exceeded" if breaches else "over_the_reader_s_cap", breaches[0] if breaches else "period_cap", also, **told)
    if also:
        return answer("not_established", also[0], also[1:], **told)
    return answer("mandate_respected", None, [], final=exp is not None and as_of > exp, **told)


def period_cap(text):
    if not re.fullmatch("[1-9][0-9]{0,14}/[1-9][0-9]{0,8}", text):
        raise ValueError(text)
    return tuple(map(int, text.split("/")))


def main(argv):
    if apc_arguments.refused("apc_spend", argv[1:]):
        return 64
    import argparse
    p = argparse.ArgumentParser(prog="apc_spend.py", allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("bundles", nargs="+")
    p.add_argument("--user-key", required=True, action="append")
    p.add_argument("--statement", action="append", default=[])
    p.add_argument("--asked", action="append", default=[])
    p.add_argument("--budget-unit", choices=("major", "minor"), action="append")
    p.add_argument("--status-key", action="append")
    p.add_argument("--payer-keys", action="append")
    p.add_argument("--status-max-age", type=apc_guard.seconds, action="append")
    p.add_argument("--clock-tolerance", type=apc_guard.seconds, action="append")
    p.add_argument("--period-cap", type=period_cap, action="append")
    p.add_argument("--stop-cancels-signed", action="append_const", const=True)
    try:
        a = p.parse_args(argv[1:])
    except SystemExit as e:
        return 64 if e.code else 0
    import apc_hedera
    try:
        if any(len(x or []) > 1 for x in (a.user_key, a.budget_unit, a.status_key, a.payer_keys, a.status_max_age, a.clock_tolerance, a.stop_cancels_signed, a.period_cap)):
            raise ValueError("an option is given twice")
        if "" in a.asked or len(set(a.asked)) != len(a.asked):
            raise ValueError("--asked: an empty name, or the same node twice")
        docs, sts, (key,), status = ([apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8")) for f in x] for x in (a.bundles, a.statement, a.user_key, a.status_key or []))
        if not apc_mandate._p256(key):
            raise ValueError("--user-key: not a P-256 public key in JWK form")
        if status and not apc_mandate._p256(status[0]):
            raise ValueError("--status-key: not a P-256 public key in JWK form")
        apc_hedera.READER_KEYS[0] = apc_hedera.read_payer_keys((a.payer_keys or [None])[0])
        out = spend(docs, key, sts, (a.budget_unit or [None])[0], (status or [None])[0], (a.status_max_age or [apc_guard.STATUS_MAX_AGE])[0], a.asked, (a.clock_tolerance or [CLOCK_TOLERANCE])[0],
                    bool(a.stop_cancels_signed), (a.period_cap or [None])[0])
    except (OSError, ValueError, apc_verify.Refusal) as e:
        print("apc_spend: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `mandate_exceeded`
        print("apc_spend: nothing decided, an error of this program: %r" % e, file=sys.stderr)
        return 70
    finally:
        apc_hedera.READER_KEYS[0] = None        # the keys of one run are not those of the next
    print(json.dumps(out, sort_keys=True))
    return {"mandate_respected": 0, "mandate_exceeded": 1, "over_the_reader_s_cap": 1}.get(out["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
