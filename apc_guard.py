"""apc_guard.py: the check BEFORE a payment is sent (SPEC 32.30 (c)). The same engine as apc_verify.py reads the signed
payment and its AP2 mandate; then what only the payer's side can know: the time now, and what the mandate has already spent.

  python3 apc_guard.py BUNDLE.json --user-key JWK.json --state FILE [--new-state] [--budget-unit major|minor]
                       [--status-key JWK.json] [--status-max-age SECONDS] [--sign SEED_FILE [--sign-ml-dsa SEED_FILE]]
                       [--gap-loss no_rule_found|rule:NAME] [--evidence FILE] [--payer-keys KEYS.json]
  python3 apc_guard.py BUNDLE.json --state FILE --release PROOF.json --final-block HASH [--cancelled CANCEL.json --cancel-block HASH]

BUNDLE: a bundle with `mandate` and no settlement (apc-0.1 or apc-0.2 with an EIP-3009 authorization, or apc-0.5 on Solana).
--user-key: the P-256 public key (JWK) that must have signed the open mandate: without it an agent could sign its own.
--state: the record of the payments approved so far; it must exist, unless --new-state creates it (a wrong path would
forget what was spent).
--status-key: whose Token Status Lists say if the mandate is revoked. A mandate that names one needs its token in the pack, signed by
this key and at most --status-max-age seconds old (300 unless given).
--payer-keys: the keys of the Hedera accounts that pay, as in apc_verify.py; without it a payment on Hedera is a "stop" (SPEC 32.49).
--sign: print the decision, "stop" too, as a record signed by this Ed25519 seed, numbered and holding the hash of the one before
(SPEC 32.31); apc_decisions.py checks them. The decision and its record are stored together or not at all.
--sign-ml-dsa: a second signature, ML-DSA-65, by another seed (SPEC 32.39; the package cryptography).
--gap-loss: who bears the loss when the mandate is revoked after the status shown and before the payment: the law or scheme rule that says
it, by name, or `no_rule_found` if you looked and found none. It is written beside the decision and never changes it; without the option it
is `not_stated` (SPEC 32.33).
--evidence: what was available at the signature, for whoever reads the decision later: a list of records, each with its hash, source, method,
verifier, outcome and time, `not_found` for one looked for and not there, `source_not_reached` where the source did not answer; or the JSON text "not_looked" (SPEC 32.57). It is your word, written beside the decision, and never changes it; without the option it is `not_stated`.
--release: BUNDLE was approved here and never paid; PROOF, CANCEL and HASH as in apc_unpaid.py. Shown expired and not executed, or cancelled, it no longer counts and its
purchase can be tried again: exit 0, `released`. Otherwise it is still held: exit 1. Nothing is approved by it. EIP-3009 only: an approval on Solana, on Hedera or of another token is held for good (SPEC 32.48 (d)).
Exit 0: approved AND recorded, send it. Exit 1: do not send. Exit 64: usage or a failure, nothing decided and nothing stored.
Every "stop" is recorded there too. Moving the file away stops every payment. An approved payment counts even if it is never sent. It binds only a payer that asks before sending: a payment sent without asking, or
against a "stop", is not counted, so a "pay" does not show that the payment was within the mandate's total (apc_spend.py checks that)."""
import calendar
import contextlib
import datetime
import hashlib
import json
import os
import re
import sqlite3
import sys
import time

import apc_siglib
apc_siglib.guard("apc_guard", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_mandate  # noqa: E402
import apc_payid  # noqa: E402
import apc_risk  # noqa: E402
import apc_block  # noqa: E402
import apc_svm  # noqa: E402
import apc_verify  # noqa: E402
import apc_v1  # noqa: E402
from nucleo.files import create_private  # noqa: E402  (omega-nucleo-comune, NOTICE; apc_verify puts this folder on sys.path)

PERIOD = {"ON_DEMAND": None, "DAILY": ("days", 1), "WEEKLY": ("days", 7), "BIWEEKLY": ("days", 14), "MONTHLY": ("months", 1),
          "QUARTERLY": ("months", 3), "ANNUALLY": ("months", 12)}
NEEDS_STATE = ("not_evaluated:budget_needs_past_spend", "not_evaluated:budget_unit_ambiguous",
               "not_evaluated:recurrence_needs_past_uses")


STATUS_MAX_AGE = 300        # seconds
RECORD = "apc-guard-decision/3"
PAY_DOES_NOT_SHOW = "that the payment was within the mandate's total: only what this guard allowed is counted"     # SPEC 32.34 (f)


def gap_loss(text):
    """SPEC 32.33 (b), for the option and for a record: one of the two words, or a rule by its name."""
    if text in ("not_stated", "no_rule_found") or (isinstance(text, str) and 5 < len(text) <= 300 and text.startswith("rule:")
                                                   and text.isprintable() and text[5:] == text[5:].strip()):
        return text
    raise ValueError(text)


ENTRY = {"record", "record_sha256", "source", "method", "verifier", "outcome", "observed_at", "time_token_sha256", "payment_sha256"}
NOTHING_READ = ("not_found", "source_not_reached")          # the outcomes of a record that has no hash
OUTCOMES = ("verified", "failed", "not_checked", "incomplete_or_conflicting", *NOTHING_READ)


def entry(e):
    """SPEC 32.57 (b): one entry, closed, whatever the decision it stands in."""
    digest = lambda x: isinstance(x, str) and re.fullmatch("[0-9a-f]{64}", x)       # noqa: E731
    if not isinstance(e, dict) or set(e) != ENTRY or not all(apc_risk._text(e[k]) for k in ("record", "source", "method", "verifier")) or e["outcome"] not in OUTCOMES \
            or not all(e[k] == "none" or digest(e[k]) for k in ("record_sha256", "time_token_sha256", "payment_sha256")) or (e["record_sha256"] == "none") != (e["outcome"] in NOTHING_READ) \
            or type(e["observed_at"]) is not int or e["observed_at"] < 0:
        raise ValueError("evidence: a record is not in the form of SPEC 32.57")
    return e


def evidence(v, payment, now):
    """SPEC 32.57 (b): the entries, or one of the two words; closed, about this payment, and not later than the decision."""
    if v in ("not_stated", "not_looked"):
        return v
    if not isinstance(v, list) or not 1 <= len(v) <= 16:
        raise ValueError("evidence: not \"not_looked\", nor a list of 1 to 16 records")
    for e in v:
        if entry(e)["observed_at"] > now:
            raise ValueError("evidence: a record was observed after the decision")
        if e["payment_sha256"] not in ("none", payment):
            raise ValueError("evidence: a record names another payment")
    if len({(e["record"], e["record_sha256"], e["source"]) for e in v}) != len(v):
        raise ValueError("evidence: a record is given twice")
    return v


def _payment(doc):
    """(the SHA-256 of the signed payment, its EIP-3009 nonce), each None when there is none to name."""
    p = doc.get("payment_payload") if isinstance(doc, dict) else None
    p = p.get("payload") if isinstance(p, dict) else None
    if not isinstance(p, dict):
        return None, None
    a = p.get("authorization")
    n = a.get("nonce") if isinstance(a, dict) else None
    return hashlib.sha256(json.dumps(p, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(), n.lower() if isinstance(n, str) and re.fullmatch("0[xX][0-9a-fA-F]{64}", n) else None


def seconds(text):
    """--status-max-age: ASCII digits only; int() alone also takes " 300", "+300", "1_0" and digits of other scripts."""
    if not re.fullmatch("[0-9]{1,9}", text):
        raise ValueError(text)
    return int(text)


class Stop(Exception):
    pass


def next_use(last, frequency):
    """The first Unix time at which `frequency` admits a use after `last`: AP2's "sufficiently separated in time"."""
    if PERIOD[frequency] is None:
        return last
    unit, n = PERIOD[frequency]
    t = datetime.datetime.fromtimestamp(last, datetime.timezone.utc)
    if unit == "days":
        return int((t + datetime.timedelta(days=n)).timestamp())
    y, m = divmod(t.year * 12 + t.month - 1 + n, 12)
    return int(t.replace(year=y, month=m + 1, day=min(t.day, calendar.monthrange(y, m + 1)[1])).timestamp())


def _hop(mod, member, name):
    a = next(x for x in member["pack"]["artifacts"] if x["name"] == name)
    p = mod.parse_sd_jwt(a["sd_jwt_compact"])
    content = apc_mandate._content(mod.resolve_disclosures(p["payload"], p["disclosures"]))
    # the signed bytes name the mandate: neither its disclosures nor its (malleable) ECDSA signature do
    return content, a["key"]["jwk"], hashlib.sha256(p["signing_input"]).hexdigest()


def status_unknown(mod, member, names, at, key, max_age, seen=None):
    """SPEC 32.30 (c): None when no hop names a Token Status List, or each one that does was `valid` at most `max_age` seconds
    before the Unix time `at`, by a token `key` signed (the pack's own key is whoever built it); otherwise the reason. `seen`, a list, gets what each such hop showed."""
    for a in member["pack"]["artifacts"]:
        if a["name"] not in names:
            continue
        p = mod.parse_sd_jwt(a["sd_jwt_compact"])
        claims = mod.resolve_disclosures(p["payload"], p["disclosures"])
        ref = mod.status_reference(claims)
        if ref is None:
            if "status" in apc_mandate._content(claims):     # named where the pack does not look for it
                return "mandate_status_not_beside_the_mandate"
            continue
        if not isinstance(ref, tuple):
            return "mandate_status_" + {"other": "mechanism_not_supported"}.get(ref, "claim_malformed")
        shown = {"artifact": a["name"], "status_as_of": None, "status_snapshot_sha256": None}
        if seen is not None:
            seen.append(shown)
        snap = next((s for s in member["pack"].get("status_snapshots", []) if s["artifact"] == a["name"]), None)
        if snap is None:
            return "mandate_status_not_captured"
        shown["status_snapshot_sha256"] = hashlib.sha256(snap["token"].encode("utf-8")).hexdigest()
        if key is None:
            return "mandate_status_key_not_given"
        if not apc_mandate._jwk_eq(snap["key"]["jwk"], key):
            return "mandate_status_not_signed_by_the_status_key"
        try:
            s = mod.check_status_snapshot(snap, ref, at)
        except mod.Ap2EvidenceError as e:
            return "mandate_" + str(e).split(":")[0]
        shown["status_as_of"] = s["iat"]
        if s["state"] != "valid":
            return "mandate_status_" + s["state"]
        if s["iat"] > at:
            return "mandate_status_later_than_the_payment"
        if at - s["iat"] > max_age:
            return "mandate_status_too_old"
    return None


def _window(doc):
    """The last Unix time at which the signed payment can still execute, None when nothing on chain bounds it."""
    pay = doc["payment_payload"]["payload"]
    if doc["bundle_version"] == "apc-0.5":
        import base64
        return apc_svm.clock_bounds(apc_svm.sol.parse_tx(base64.b64decode(pay["transaction"])))[1]
    if doc["bundle_version"] == "apc-0.26":
        import apc_hedera
        return apc_hedera.parse(pay["transaction"], "transaction")["window"][1]
    return int(pay["authorization"]["validBefore"]) - 1          # EIP-3009: block.timestamp < validBefore


def _rollback(db):
    if db.in_transaction:           # a full disk or an I/O error has already rolled back: a second ROLLBACK would hide the cause
        db.execute("ROLLBACK")


def decide(doc, user_key, db, now, budget_unit=None, status_key=None, status_max_age=STATUS_MAX_AGE, record=None, gap="not_stated", had="not_stated"):
    """{"decision": "pay" | "stop", ...}; "pay" is returned only after the payment is in `db` (an open sqlite3 connection).
    `record`, when given, is called with the decision inside the transaction that stores it: both are stored, or neither (SPEC 32.31 (b))."""
    bundle = hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    ident, seen, (payment, nonce) = None, [], _payment(doc)
    had = evidence(had, payment, now)
    had = had if isinstance(had, str) else {"authorization_nonce": nonce, "records": had}
    facts = lambda: {"budget_unit": budget_unit or "not_given", "evidence": had, "payment_sha256": payment, "bundle_sha256": bundle, "evaluated_at": now, "mandate_sha256": ident, "status": seen, "status_max_age": status_max_age, "gap_loss": gap}  # noqa: E731
    try:
        if not isinstance(doc, dict) or doc.get("bundle_version") not in ("apc-0.1", "apc-0.2", "apc-0.5", "apc-0.13", "apc-0.26") or "mandate" not in doc \
                or {"settlement", "chain_tx"} & set(doc):
            raise Stop("not_an_unsent_payment_with_a_mandate")
        rep, doc = apc_verify.verify_bundle(doc), apc_v1.read(doc)          # SPEC 32.42 (c)
        c, m = rep["checks"], rep.get("mandate") or {}
        if rep["failed"]:
            raise Stop("check_failed:" + ",".join("%s=%s" % (k, c[k]) for k in rep["failed"]))
        if c.get("MP1") == "verified" and m.get("open") and m.get("closed"):
            mod = apc_mandate._load()[0]
            oc, okey, ident = _hop(mod, doc["mandate"], m["open"])
            unknown = status_unknown(mod, doc["mandate"], (m["open"], m["closed"]), now, status_key, status_max_age, seen)
            if unknown:
                raise Stop(unknown)
        if "MP4" not in c:                              # a mandate of a profile apc does not judge
            raise Stop("mandate_not_judged")
        others = [k for k in rep["not_evaluated"] if k not in ("MP3", "MP6")]
        if others:
            raise Stop("check_open:" + ",".join("%s=%s" % (k, c[k]) for k in others))
        for at, r in m["constraints"]:
            if r != "verified" and r not in NEEDS_STATE:
                raise Stop("constraint_open:%s=%s" % (at, r))
        if ident is None:                               # closed by construction: no payment under a mandate that was not read
            raise Stop("mandate_not_read")
        cc, _, use = _hop(mod, doc["mandate"], m["closed"])
        if not apc_mandate._jwk_eq(okey, user_key):
            raise Stop("open_mandate_not_signed_by_the_user_key")
        exp, nbf = m["time"]["exp"], m["time"]["nbf"]
        if exp is not None and now > exp:
            raise Stop("mandate_expired")
        if nbf is not None and now < nbf:
            raise Stop("mandate_not_yet_valid")
        last = _window(doc)
        if last is not None and now > last:              # an approval of it would only use the mandate up
            raise Stop("payment_can_no_longer_execute")
        if exp is not None and (last is None or last > exp):
            raise Stop("payment_can_execute_after_the_mandate_expires")
        if "payment_amount" not in oc and not any(x["type"] in ("payment.amount_range", "payment.budget") for x in oc["constraints"]):
            raise Stop("mandate_without_an_amount_limit")
        if not cc["transaction_id"]:
            raise Stop("mandate_names_no_purchase")
        operation = apc_payid.operation(doc)
        names = cc["transaction_id"], operation and json.dumps(operation[0])        # one purchase by the signed name, or by x402's (SPEC 32.48 (d))
        amount, currency = apc_mandate._amount(cc["payment_amount"])
        cons = {t: [x for x in oc["constraints"] if x["type"] == t] for t in ("payment.budget", "payment.agent_recurrence")}
        db.execute("BEGIN IMMEDIATE")                   # two agents asking together: one at a time
        try:
            past = db.execute("SELECT use, amount, currency, at FROM uses WHERE mandate = ? AND use NOT IN (SELECT use FROM attempts WHERE released_at IS NOT NULL)",
                              (ident,)).fetchall()
            if db.execute("SELECT 1 FROM uses WHERE use = ?", (use,)).fetchone():
                raise Stop("already_approved")
            if db.execute("SELECT 1 FROM attempts WHERE released_at IS NULL AND (purchase = ? OR identifier = ?)", names).fetchone():
                raise Stop("this_purchase_has_an_earlier_attempt")
            if past and not cons["payment.agent_recurrence"]:
                raise Stop("mandate_already_used")      # reuse is what agent_recurrence grants
            for r in cons["payment.agent_recurrence"]:
                if r["frequency"] not in PERIOD:
                    raise Stop("recurrence_frequency_unknown")
                if r.get("max_occurrences") is not None and len(past) >= r["max_occurrences"]:
                    raise Stop("max_occurrences_reached")
                if past and now < next_use(max(x[3] for x in past), r["frequency"]):
                    raise Stop("too_soon_for_the_frequency")
            total = amount + sum(int(x[1]) for x in past if x[2] == currency)
            if any(x[2] != currency for x in past):
                raise Stop("mandate_used_in_another_currency")
            for b in cons["payment.budget"]:
                units, why = apc_mandate._budget_readings(b["max"], b["currency"])
                if units is None:
                    raise Stop(why)
                limit = {"major": units[-1], "minor": units[0], None: units[0]}[budget_unit]
                if total > limit:
                    raise Stop("budget_exceeded" if budget_unit or total > units[-1] else "budget_unit_ambiguous")
            db.execute("INSERT INTO uses VALUES (?, ?, ?, ?, ?, ?)", (use, ident, str(amount), currency, now, last))
            db.execute("INSERT INTO attempts VALUES (?, ?, ?, ?, NULL)", (use, *names, bundle))
            out = {"decision": "pay", **facts(), "amount": amount, "currency": currency, "total": total,
                   "uses": len(past) + 1, "executable_until": last}
            if record is not None:
                record(out)
            db.execute("COMMIT")
        except BaseException:
            _rollback(db)
            raise
        return out
    except Stop as e:
        out = {"decision": "stop", "reason": str(e), **facts()}
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("INSERT INTO stops VALUES (?, ?, ?)", (now, str(e), bundle))
            if record is not None:
                record(out)
            db.execute("COMMIT")
        except BaseException:
            _rollback(db)
            raise
        return out


def release(doc, proof, final_block, db, now, *cancel):
    """SPEC 32.48 (d): an approved payment that the token's own state shows not executed, and too late to be, is not an attempt any more."""
    import apc_unpaid
    bundle = hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    if not db.execute("SELECT 1 FROM attempts WHERE bundle_sha256 = ?", (bundle,)).fetchone():
        raise ValueError("--release: this payment was not approved here")
    out = apc_unpaid.unpaid(apc_v1.read(doc)["payment_payload"], proof, final_block, *cancel)
    done = out["outcome"] in ("expired_unsettled", "cancelled")
    if done:
        db.execute("UPDATE attempts SET released_at = ? WHERE bundle_sha256 = ? AND released_at IS NULL", (now, bundle))
    return {"decision": "released" if done else "still_held", "bundle_sha256": bundle, "evaluated_at": now, "unpaid": out}


def _shown(reason):
    """A reason as a record shows it: of the checks that failed or stayed open the names, not what each found (a signature that
    recovers another address names that address). The state file keeps the whole reason."""
    head, colon, rest = reason.partition(":")
    if head in ("check_failed", "check_open", "constraint_open"):
        return head + colon + ",".join(re.findall(r"(?:^|,)([^=,]+)=", rest))
    return reason


def sign_next(db, seed, out, ml_seed=None):
    """The decision as the next signed record of this state file (SPEC 32.31): its number and the SHA-256 of the one before.
    Inside the caller's transaction when one is open (decide's `record`), otherwise in its own."""
    import apc_report
    own = not db.in_transaction
    if own:
        db.execute("BEGIN IMMEDIATE")
    try:
        n, last = db.execute("SELECT n, record FROM decisions ORDER BY n DESC LIMIT 1").fetchone() or (0, None)
        # what was spent in all stays with the payer: the record is made to be shown
        record = dict({k: _shown(v) if k == "reason" else v for k, v in out.items() if k not in ("total", "uses")}, format=RECORD, n=n + 1, previous_sha256=None if last is None else hashlib.sha256(last.encode("utf-8")).hexdigest())
        text = apc_report.canonical(apc_report.sign_two(record, seed, ml_seed)).decode("utf-8")
        db.execute("INSERT INTO decisions VALUES (?, ?)", (n + 1, text))
        if own:
            db.execute("COMMIT")
    except BaseException as e:
        if own:
            _rollback(db)
        if isinstance(e, apc_report.Bad):
            raise ValueError("the decision cannot be written as a record: %s" % e)
        raise
    # in ASCII, one line whatever a name holds (U+2028, or a character that a Windows pipe cannot write)
    return json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))


def open_state(path, new):
    if new == os.path.exists(path):
        raise OSError("%s %s" % (path, "already exists" if new else "does not exist (--new-state creates it)"))
    if new and os.name == "nt":     # for this user alone: there a mode does not say it, an access list does (SPEC 32.29 (e))
        fd, made = create_private(os.path.dirname(path) or ".", "apc-guard-")
        os.close(fd)
        try:
            os.rename(made, path)   # refuses a name already taken
        except OSError:
            os.unlink(made)
            raise
    elif new:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        if new:
            db.execute("CREATE TABLE uses (use TEXT PRIMARY KEY, mandate TEXT NOT NULL, amount TEXT NOT NULL, "
                       "currency TEXT NOT NULL, at INTEGER NOT NULL, executable_until INTEGER)")
            db.execute("CREATE TABLE stops (at INTEGER NOT NULL, reason TEXT NOT NULL, bundle_sha256 TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")     # a file of 0.23.0 has none
        db.execute("CREATE TABLE IF NOT EXISTS attempts (use TEXT PRIMARY KEY, purchase TEXT NOT NULL, identifier TEXT, bundle_sha256 TEXT NOT NULL, "
                   "released_at INTEGER)")         # a file of 0.25.0 has none: what it approved is not compared by purchase (SPEC 32.48 (d))
        db.execute("SELECT use, mandate, amount, currency, at, executable_until FROM uses LIMIT 1")
        db.execute("SELECT at, reason, bundle_sha256 FROM stops LIMIT 1")
    except BaseException:
        db.close()
        raise
    return db


def main(argv):
    if apc_arguments.refused("apc_guard", argv[1:]):
        return 64
    import argparse
    p = argparse.ArgumentParser(prog="apc_guard.py", allow_abbrev=False, description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("bundle")
    p.add_argument("--user-key")
    p.add_argument("--state", required=True)
    p.add_argument("--new-state", action="store_true")
    p.add_argument("--budget-unit", choices=("major", "minor"))
    p.add_argument("--status-key")
    p.add_argument("--payer-keys")
    p.add_argument("--status-max-age", type=seconds, default=STATUS_MAX_AGE)
    p.add_argument("--sign")
    p.add_argument("--sign-ml-dsa")
    p.add_argument("--gap-loss", default="not_stated")
    p.add_argument("--evidence")
    p.add_argument("--release")
    p.add_argument("--final-block")
    p.add_argument("--cancelled")
    p.add_argument("--cancel-block")
    opts = [a.split("=", 1)[0] for a in argv[1:] if a.startswith("--")]
    try:
        a = p.parse_args(argv[1:])
        try:
            gap_loss(a.gap_loss)
        except ValueError:
            p.error("argument --gap-loss: not_stated, no_rule_found or rule:NAME")      # not the value: SPEC 32.70
    except SystemExit as e:
        return 64 if e.code else 0
    import apc_hedera
    try:
        if len(opts) != len(set(opts)):
            raise ValueError("an option is given twice")
        if any(x is not None for x in (a.release, a.final_block, a.cancelled, a.cancel_block)):
            import apc_unpaid
            if set(opts) - {"--cancelled", "--cancel-block"} != {"--state", "--release", "--final-block"}:
                raise ValueError("--release: with --state and --final-block, the two of a cancellation if there was one, and nothing else")
            cancel = apc_unpaid.read_cancel(a.cancelled, a.cancel_block)
            final = "0x" + apc_block._hexbytes(a.final_block, "--final-block", 32).hex()
            doc, proof = (apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8")) for f in (a.bundle, a.release))
            with contextlib.closing(open_state(a.state, False)) as db:
                out = release(doc, proof, final, db, int(time.time()), *cancel)
            print(json.dumps(out, sort_keys=True))
            return 0 if out["decision"] == "released" else 1
        if a.user_key is None:
            raise ValueError("--user-key: not given")
        doc, key, status, had = (None if f is None else apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8"))
                            for f in (a.bundle, a.user_key, a.status_key, a.evidence))
        if not apc_mandate._p256(key):
            raise ValueError("--user-key: not a P-256 public key in JWK form")
        if a.evidence is not None and had != "not_looked" and not isinstance(had, list):
            raise ValueError("--evidence: not \"not_looked\", nor a list of records")
        if a.status_key is not None and not apc_mandate._p256(status):
            raise ValueError("--status-key: not a P-256 public key in JWK form")
        apc_hedera.READER_KEYS[0] = apc_hedera.read_payer_keys(a.payer_keys)
        if a.sign_ml_dsa is not None and a.sign is None:
            raise ValueError("--sign-ml-dsa: only beside --sign")
        if a.sign is not None:
            import apc_report
            try:
                seed, ml_seed = apc_report.read_seed(a.sign), None if a.sign_ml_dsa is None else apc_report.read_seed(a.sign_ml_dsa)
                if ml_seed is not None:
                    apc_report.sign_two({}, seed, ml_seed)      # what cannot be signed is said before anything is decided
            except apc_report.Bad as e:
                raise ValueError("--sign: %s" % e)
        with contextlib.closing(open_state(a.state, a.new_state)) as db:
            lines = []
            out = decide(doc, key, db, int(time.time()), a.budget_unit, status, a.status_max_age,
                         None if a.sign is None else lambda o: lines.append(sign_next(db, seed, o, ml_seed)), a.gap_loss, "not_stated" if a.evidence is None else had)
            more = {"pay_does_not_show": PAY_DOES_NOT_SHOW} if out["decision"] == "pay" else {}
            text = json.dumps(dict(out, **more), sort_keys=True) if a.sign is None else lines[0]
    except (OSError, ValueError, sqlite3.Error, apc_verify.Refusal, apc_block.BlockRefusal) as e:
        print("apc_guard: nothing decided, do not send: %s" % e, file=sys.stderr)
        return 64
    finally:
        apc_hedera.READER_KEYS[0] = None        # the keys of one run are not those of the next
    print(text)
    return 0 if out["decision"] == "pay" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
