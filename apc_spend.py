"""apc_spend.py: ALL the payments of one AP2 mandate, against the whole movement of the account that pays (SPEC 32.30 (f)).
One payment cannot show what was spent before it. The account can: the user's mandate names the only account it may be paid
from, the statement lists every movement of that account, and each payment out of it must be one of the bundles given.

  python3 apc_spend.py --user-key JWK.json --asked NODE --asked NODE --statement FILE --statement FILE [--budget-unit major|minor]
                       [--status-key JWK.json] [--status-max-age SECONDS] BUNDLE.json ...

--statement: what one node says of one token of that account (apc_statement.py asks it); at least two nodes for each
token the mandate can be paid in. Offline.
--asked: the name of each node you asked, also of one that did not answer or answered otherwise. A statement is tied to it by its `source`.
Without it, or with one of them silent, no answer is `mandate_respected` (SPEC 32.36).
--status-key, --status-max-age: as in apc_guard.py, at the time of each payment's block. Exit 0: `mandate_respected`, up to `as_of`; `final` when the mandate had expired by
then. Exit 1: `mandate_exceeded`, by the payments shown that every node reports alike; what is missing or in dispute is named in `also`: it
could only add (SPEC 32.34). `not_counted`: the payments shown that are left out of the total for that. `received`: what came into the account,
not subtracted. `does_not_show`: what the answer cannot say, for no one can see it from what is given. Exit 2: `not_established`, with the reason. Exit 64: usage. Exit 70: an error of this program,
nothing decided. The statements are the word of the nodes: two that lie together are believed. A statement carries no
signature: ask the nodes yourself, a file from whoever pays is that party's word."""
import hashlib
import json
import sys

import apc_siglib
apc_siglib.guard("apc_spend", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_assets  # noqa: E402
import apc_guard  # noqa: E402
import apc_mandate  # noqa: E402
import apc_verify  # noqa: E402

FORMAT = "apc-spend-statement/1"
KEYS = {"format", "source", "network", "asset", "account", "from_time", "to_time", "accounts"}


# SPEC 32.36 (c): said in the answer itself; the second is of `mandate_respected` alone, a breach holds without the payment left out
DOES_NOT_SHOW = ("that no other node was asked, and answered otherwise: `nodes_asked` is the word of who asked",
                 "a payment left out here that none of these nodes reports")


class Open(Exception):
    pass


def _int(v, what):
    if type(v) is not int or not 0 <= v < 1 << 256:
        raise ValueError("statement: %s is not a whole number from 0" % what)
    return v


def read_statement(d):
    """Closed at every level; the opening balance and the movements must give the closing one."""
    if not isinstance(d, dict) or set(d) != KEYS or d["format"] != FORMAT or not isinstance(d["accounts"], list) \
            or any(not isinstance(d[k], str) or not d[k] for k in ("source", "network", "asset", "account")):
        raise ValueError("statement: not %s" % FORMAT)
    if _int(d["from_time"], "from_time") > _int(d["to_time"], "to_time"):
        raise ValueError("statement: from_time after to_time")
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


def _hides_an_instrument(mod, member, name):
    """An element nobody disclosed in an `allowed` list of payment instruments: it can name another account (SPEC 32.30 (f))."""
    a = next(x for x in member["pack"]["artifacts"] if x["name"] == name)
    p, census = mod.parse_sd_jwt(a["sd_jwt_compact"]), {}
    oc = apc_mandate._content(mod.resolve_disclosures(p["payload"], p["disclosures"], census))
    return any(h is x.get("allowed") for h in census["hidden"] for x in oc["constraints"] if x["type"] == "payment.allowed_payment_instruments")


def spend(docs, user_key, statements, budget_unit=None, status_key=None, status_max_age=apc_guard.STATUS_MAX_AGE, asked=()):
    gaps, breaches = [], []     # what is missing or in dispute, and what is over: SPEC 32.34 (b)
    try:
        uses, mandate, terms = {}, None, None
        for doc in docs:
            if not isinstance(doc, dict) or doc.get("bundle_version") not in ("apc-0.1", "apc-0.2", "apc-0.3", "apc-0.5") or "mandate" not in doc:
                raise Open("not_a_payment_with_a_mandate")
            rep = apc_verify.verify_bundle(doc)
            c, m = rep["checks"], rep.get("mandate") or {}
            if rep["failed"]:
                raise Open("check_failed:" + ",".join("%s=%s" % (k, c[k]) for k in rep["failed"]))
            shown = all(c.get(k) == "verified" for k in ("T1", "C1", "C2", "C3"))
            if shown and c.get("MP2", "").startswith("not_evaluated:mandate_status_"):      # any status but `valid`, by the token in the pack
                why, not_that_key = c["MP2"].split(":", 1)[1], "mandate_status_not_signed_by_the_status_key"
                if apc_guard.status_unknown(apc_mandate._load()[0], doc["mandate"], (m["open"], m["closed"]), 0, status_key, status_max_age) == not_that_key:
                    why = not_that_key      # the pack's own key is whoever built it: the guard's answer on the same pack
                raise Open("%s:%s" % (why, doc["settlement"]["transaction"]))
            if c.get("C1") == "not_applicable:indirect_call" and all(c.get(k) == "verified" for k in ("T1", "C2", "C3")):
                raise Open("payment_inside_another_call:" + doc["settlement"]["transaction"])      # SPEC 32.34 (d)
            if not shown or c.get("MP4") != "verified":
                raise Open("payment_not_shown_executed_under_the_mandate")
            others = [k for k in rep["not_evaluated"] if k not in ("MP3", "MP6")]
            if others or any(r != "verified" and r not in apc_guard.NEEDS_STATE for _, r in m["constraints"]):
                raise Open("check_open:" + ",".join(others or ["MP3"]))
            mod = apc_mandate._load()[0]
            oc, okey, ident = apc_guard._hop(mod, doc["mandate"], m["open"])
            cc, _, use = apc_guard._hop(mod, doc["mandate"], m["closed"])
            if not apc_mandate._jwk_eq(okey, user_key):
                raise Open("open_mandate_not_signed_by_the_user_key")
            if _hides_an_instrument(mod, doc["mandate"], m["open"]):
                gaps.append("the_mandate_can_name_an_account_not_shown")
            if mandate not in (None, ident):
                raise Open("two_mandates")
            acc = doc["payment_payload"]["accepted"]
            payer = rep["payer"] if doc["bundle_version"] == "apc-0.5" else doc["payment_payload"]["payload"]["authorization"]["from"].lower()
            low = str if doc["bundle_version"] == "apc-0.5" else str.lower
            tx, where = low(doc["settlement"]["transaction"]), (acc["network"], payer)
            if tx in uses or any(use == u["use"] for u in uses.values()):
                raise Open("a_payment_is_given_twice")
            if terms not in (None, where):
                raise Open("two_accounts")
            mandate, terms = ident, where
            uses[tx] = {"use": use, "cents": apc_mandate._amount(cc["payment_amount"]), "asset": low(acc["asset"]),
                        "status": (mod, doc["mandate"], (m["open"], m["closed"]))}
            time = m["time"]
        network, payer = terms
        named = [a for x in oc["constraints"] if x["type"] == "payment.allowed_payment_instruments" for a in x["allowed"]]
        if not named or not all(apc_mandate.names_account(a, network, payer) for a in named):
            gaps.append("the_mandate_does_not_name_one_account")
        if "payment_amount" not in oc and not any(x["type"] in ("payment.amount_range", "payment.budget") for x in oc["constraints"]):
            gaps.append("mandate_without_an_amount_limit")  # nothing binds its currency: a use in another one is not looked at
        if not any(x["type"] == "payment.budget" for x in oc["constraints"]) and any(
                x["type"] == "payment.agent_recurrence" for x in oc["constraints"]):
            gaps.append("mandate_without_a_total")
        exp, nbf = time["exp"], time["nbf"]
        starts = [t for t in (oc.get("iat"), nbf) if type(t) is int]
        start = max(starts) if starts else 0
        if len({u["cents"][1] for u in uses.values()}) > 1:
            raise Open("two_currencies")
        currency = next(iter(uses.values()))["cents"][1]
        tables = [(k[1], v[0]) for t in (apc_assets.ASSETS, apc_mandate.SVM_ASSETS) for k, v in t.items() if k[0] == network]
        assets = {a for a, s in tables if apc_mandate.TOKEN_CURRENCY.get(s) == currency}
        found, as_of = {}, None
        for d in statements:
            moves, low = read_statement(d), str if d["network"].startswith("solana:") else str.lower
            if d["network"] != network or low(d["account"]) != payer or low(d["asset"]) not in assets:
                raise Open("a_statement_is_of_another_account_or_token")
            if d["from_time"] > start:
                gaps.append("a_statement_starts_after_the_mandate")
            found.setdefault(low(d["asset"]), []).append((d["source"], {low(t): x for t, x in moves.items() if x[1]}, d))
            as_of = d["to_time"] if as_of is None else min(as_of, d["to_time"])
        moved, late, received = {}, set(), []
        for a in sorted(assets):
            got = found.get(a, [])
            if len({s for s, _, _ in got}) < 2:
                gaps.append("needs_the_statements_of_two_nodes:%s" % a)
                continue
            if any({k: v for k, v in d.items() if k != "source"} != {k: v for k, v in got[0][2].items() if k != "source"} for _, _, d in got):
                gaps.append("the_nodes_disagree:%s" % a)
            for tx, (t, change) in got[0][1].items():
                if any(m.get(tx) != (t, change) for _, m, _ in got):
                    continue                            # one node's word, or two that differ: no debit to count (SPEC 32.34 (a))
                if change < 0 and t >= start and (exp is None or t <= exp):
                    moved.setdefault(tx, {})[a] = (t, -change)
                elif change < 0 and exp is not None and t > exp:
                    late.add(tx)
                elif change > 0 and t >= start:
                    received.append({"transaction": tx, "time": t, "asset": a, "units": change})
        table = apc_mandate.SVM_ASSETS if network.startswith("solana:") else apc_assets.ASSETS
        mine = {tx: moved[tx][u["asset"]] for tx, u in uses.items() if u["asset"] in moved.get(tx, {})}
        times = {tx: t for tx, (t, units) in mine.items()       # the payments counted
                 if units == uses[tx]["cents"][0] * 10 ** (table[network, uses[tx]["asset"]][1] - apc_mandate.ISO4217_EXPONENT[currency])}
        order = sorted(times, key=lambda tx: (times[tx], tx))
        unknown = {tx for tx, u in uses.items() if len({s for s, _, _ in found.get(u["asset"], [])}) > 1 and not any(tx in m for _, m, _ in found[u["asset"]])}
        for why, txs in (("payments_not_shown", set(moved) - set(uses)),
                         ("no_node_reports_a_payment_shown", unknown),
                         ("a_payment_is_not_in_the_statement_within_the_mandate", set(uses) - set(mine) - unknown),
                         ("the_account_paid_after_the_mandate", late),      # signed in time and settled after, or another use of the account: a statement cannot say which
                         ("one_transaction_pays_in_two_tokens", {tx for tx in uses if set(moved.get(tx, ())) - {uses[tx]["asset"]}}),
                         ("the_statement_moves_another_amount", set(mine) - set(times))):
            if txs:
                gaps.append(why + ":" + ",".join(sorted(txs)))
        for tx in order:
            stale = apc_guard.status_unknown(*uses[tx]["status"], times[tx], status_key, status_max_age)
            if stale:
                gaps.append("%s:%s" % (stale, tx))
        total = sum(uses[tx]["cents"][0] for tx in order)
        told = {"mandate_sha256": mandate, "payments": len(order), "total": total, "currency": currency, "network": network, "as_of": as_of,
                "received": sorted(received, key=lambda r: (r["time"], r["transaction"], r["asset"])), "nodes": sorted({d["source"] for d in statements}),
                "nodes_asked": sorted(asked), "does_not_show": list(DOES_NOT_SHOW),
                "statements": sorted([d["source"], d["asset"], hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()] for d in statements)}
        if set(uses) - set(order):
            told["not_counted"] = sorted(set(uses) - set(order))
        again = [x for x in oc["constraints"] if x["type"] == "payment.agent_recurrence"]
        if len(order) > 1 and not again:
            breaches.append("used_more_than_once")
        for r in again:
            if r.get("max_occurrences") is not None and len(order) > r["max_occurrences"]:
                breaches.append("max_occurrences")
            if r["frequency"] not in apc_guard.PERIOD:
                gaps.append("recurrence_frequency_unknown")
            elif any(times[b] < apc_guard.next_use(times[a], r["frequency"]) for a, b in zip(order, order[1:])):
                breaches.append("too_soon_for_the_frequency")
        for b in (x for x in oc["constraints"] if x["type"] == "payment.budget"):
            units, why = apc_mandate._budget_readings(b["max"], b["currency"])
            if units is None:
                gaps.append(why)
            elif total > units[-1] or (budget_unit == "minor" and total > units[0]):
                breaches.append("budget")
            elif budget_unit is None and total > units[0]:
                gaps.append("budget_unit_ambiguous")
        if not asked:
            gaps.append("the_nodes_asked_are_not_declared")
        else:
            gaps += ["a_statement_of_a_node_not_declared:" + s for s in told["nodes"] if s not in asked]
            gaps += ["a_node_asked_gives_no_statement:%s:%s" % (s, a) for a in sorted(assets) for s in sorted(asked) if s not in {x for x, _, _ in found.get(a, [])}]
    except Open as e:
        return {"verdict": "not_established", "reason": str(e)}
    if breaches:
        return dict(told, verdict="mandate_exceeded", reason=breaches[0], does_not_show=[DOES_NOT_SHOW[0]], **({"also": gaps[0]} if gaps else {}))
    if gaps:
        return {"verdict": "not_established", "reason": gaps[0]}
    return dict(told, verdict="mandate_respected", final=exp is not None and as_of > exp)


def main(argv):
    import argparse
    p = argparse.ArgumentParser(prog="apc_spend.py", allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("bundles", nargs="+")
    p.add_argument("--user-key", required=True, action="append")
    p.add_argument("--statement", required=True, action="append")
    p.add_argument("--asked", action="append", default=[])
    p.add_argument("--budget-unit", choices=("major", "minor"), action="append")
    p.add_argument("--status-key", action="append")
    p.add_argument("--status-max-age", type=apc_guard.seconds, action="append")
    try:
        a = p.parse_args(argv[1:])
    except SystemExit as e:
        return 64 if e.code else 0
    try:
        if any(len(x or []) > 1 for x in (a.user_key, a.budget_unit, a.status_key, a.status_max_age)):
            raise ValueError("an option is given twice")
        if "" in a.asked or len(set(a.asked)) != len(a.asked):
            raise ValueError("--asked: an empty name, or the same node twice")
        docs, sts, (key,), status = ([apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8")) for f in x] for x in (a.bundles, a.statement, a.user_key, a.status_key or []))
        if not apc_mandate._p256(key):
            raise ValueError("--user-key: not a P-256 public key in JWK form")
        if status and not apc_mandate._p256(status[0]):
            raise ValueError("--status-key: not a P-256 public key in JWK form")
        out = spend(docs, key, sts, (a.budget_unit or [None])[0], (status or [None])[0], (a.status_max_age or [apc_guard.STATUS_MAX_AGE])[0], a.asked)
    except (OSError, ValueError, apc_verify.Refusal) as e:
        print("apc_spend: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `mandate_exceeded`
        print("apc_spend: nothing decided, an error of this program: %r" % e, file=sys.stderr)
        return 70
    print(json.dumps(out, sort_keys=True))
    return {"mandate_respected": 0, "mandate_exceeded": 1}.get(out["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
