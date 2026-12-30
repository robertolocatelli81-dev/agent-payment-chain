"""SPEC 32.30 (b) and (c): the check before a payment (apc_guard.py), and MP6 from the clock a Solana payment asserts."""
import contextlib
import copy
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib
from unittest import mock

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tests.svm_built import Key as SolKey, built
import apc_guard as g
import apc_mandate as am
import apc_svm
import apc_verify as av

NOW, NET = T.NOW, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
INST = dict(T.INSTRUMENT, payee_address=T.PAYEE)
RANGE = {"type": "payment.amount_range", "currency": "USD", "max": 5000}


def budget(v):
    return {"type": "payment.budget", "currency": "USD", "max": v}


def again(f="ON_DEMAND", n=None):
    return dict({"type": "payment.agent_recurrence", "frequency": f}, **({} if n is None else {"max_occurrences": n}))


def state():
    db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    unittest.addModuleCleanup(db.close)     # one left open is told by Python 3.13 on standard error, in the middle of whatever test runs then
    db.execute("CREATE TABLE uses (use TEXT PRIMARY KEY, mandate TEXT, amount TEXT, currency TEXT, at INTEGER, executable_until INTEGER)")
    db.execute("CREATE TABLE stops (at INTEGER, reason TEXT, bundle_sha256 TEXT)")
    db.execute("CREATE TABLE attempts (use TEXT PRIMARY KEY, purchase TEXT NOT NULL, identifier TEXT, bundle_sha256 TEXT NOT NULL, released_at INTEGER)")
    return db


def closed(cents, purchase=None):
    return T.closed_content(cents, payment_instrument=INST, **({} if purchase is None else {"transaction_id": purchase}))


def pay(o, cents=1250, user=T.USER, before=None, purchase=None, pid=None, **kw):
    """One more payment under the open mandate `o` (as issued)."""
    hop, chain = T.present(o, closed(cents, purchase), **kw)
    p = T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": user.jwk, "closed_payment": T.AGENT.jwk}, None)
    payload = T.payload(chain, cents * 10000, before=before)
    if pid is not None:
        payload["extensions"] = {"payment-identifier": {"info": {"required": False, "id": pid}}}
    return {"bundle_version": "apc-0.1", "payment_payload": payload,
            "mandate": {"profile": am.PROFILE, "pack": p, "chain": chain}}


def opened(cons, **kw):
    return T.issue(T.open_content(cons, **kw))


def ask(doc, db=None, now=NOW, key=T.USER.jwk, unit=None):
    r = g.decide(copy.deepcopy(doc), key, db or state(), now, unit)
    return r.get("reason", r["decision"])


LIST = "https://status.example/lists/1"


def names_a_list(content):
    """The open mandate, whose status is entry 3 of a Token Status List."""
    return T.issue(content, top={"status": {"status_list": {"idx": 3, "uri": LIST}}})


def sealed_pack(o, hop, iat, value=0, signer=T.OTHER, **claims):
    """The pack with the list's token: `value` is entry 3, `iat` the list's own time."""
    body = dict({"sub": LIST, "iat": iat, "status_list": {"bits": 1, "lst": T.b64u(zlib.compress(bytes([value << 3])))}}, **claims)
    with tempfile.TemporaryDirectory() as t:
        f = os.path.join(t, "p.json")
        T.AP2.build_evidence([{"name": "open_payment", "sd_jwt": o}, {"name": "closed_payment", "sd_jwt": hop}], f,
                             keys={"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, status_keys={"open_payment": signer.jwk},
                             status_tokens={"open_payment": signer.jws({"alg": "ES256", "typ": "statuslist+jwt"}, body)})
        with open(f, encoding="utf-8") as fh:
            return json.load(fh)


def listed(iat=NOW - 10, sealed=True, **kw):
    o = names_a_list(T.open_content([RANGE]))
    doc = pay(o)
    if sealed:
        doc["mandate"]["pack"] = sealed_pack(o, doc["mandate"]["chain"].split("~~")[1], iat, **kw)
    return doc


class Guard(unittest.TestCase):
    def test_limits_of_one_payment(self):
        o = opened([RANGE])
        self.assertEqual(ask(pay(o, 5000)), "pay")
        self.assertEqual(ask(pay(o, 5001)), "check_failed:MP3=failed:amount_out_of_range")
        d = pay(o)
        self.assertEqual(ask(d, key=T.OTHER.jwk), "open_mandate_not_signed_by_the_user_key")
        self.assertEqual([ask(d, now=NOW + t) for t in (3599, 3600, 3601)], ["pay", "payment_can_no_longer_execute", "mandate_expired"])
        self.assertEqual(ask(pay(o, before=NOW + 3601), now=NOW + 3600), "pay")        # the mandate's last second
        self.assertEqual(ask(pay(opened([RANGE], nbf=NOW + 10))), "mandate_not_yet_valid")
        self.assertEqual(ask(pay(opened([RANGE], exp=NOW + 3598))), "payment_can_execute_after_the_mandate_expires")
        self.assertEqual(ask(pay(opened([RANGE], exp=NOW + 3599))), "pay")
        self.assertEqual(ask(dict(d, settlement={})), "not_an_unsent_payment_with_a_mandate")
        self.assertEqual(ask(dict(d, chain_tx={})), "not_an_unsent_payment_with_a_mandate")
        self.assertEqual(ask(pay(opened([RANGE], nbf=NOW))), "pay")
        self.assertEqual(ask(pay(opened([RANGE], nbf=NOW + 1))), "mandate_not_yet_valid")
        e = copy.deepcopy(d)
        e["payment_payload"]["payload"]["authorization"]["value"] = "1"
        self.assertTrue(ask(e).startswith("check_failed:"))
        self.assertTrue(ask(pay(opened([RANGE, {"type": "x.unknown"}]))).startswith("constraint_open:"))
        self.assertEqual(ask(dict(d, mandate={"profile": "something/else"})), "mandate_not_judged")
        db = state()
        ask(d, db)
        self.assertEqual([x[5] for x in db.execute("SELECT * FROM uses")], [NOW + 3599])

    def test_a_mandate_that_names_a_status_list_needs_a_fresh_answer(self):
        """SPEC 32.30 (c): the four rows of ITU-T FG-TIDA use case 92 (300 s exactly, 301 s, no stamp, no snapshot), and the keys."""
        def st(doc, key=T.OTHER.jwk, now=NOW, **kw):
            r = g.decide(copy.deepcopy(doc), T.USER.jwk, state(), now, status_key=key, **kw)
            return r.get("reason", r["decision"])
        self.assertEqual(ask(pay(opened([RANGE]))), "pay")                                  # no list named: nothing to ask
        self.assertEqual(st(listed(NOW - 300)), "pay")
        self.assertEqual(st(listed(NOW - 301)), "mandate_status_too_old")
        self.assertEqual(st(listed(NOW - 301), status_max_age=301), "pay")
        self.assertEqual(st(listed(NOW + 1)), "mandate_status_later_than_the_payment")
        self.assertEqual(st(listed(sealed=False)), "mandate_status_not_captured")
        self.assertEqual(st(listed(), key=None), "mandate_status_key_not_given")
        self.assertEqual(st(listed(signer=T.AGENT)), "mandate_status_not_signed_by_the_status_key")
        self.assertIn("mandate_status_invalid", st(listed(value=1)))
        doc = listed(NOW - 10, exp=NOW + 3000)          # the pack is built by the real clock, which must still be before it
        self.assertEqual(st(doc, now=NOW + 2999, status_max_age=3600), "pay")
        self.assertEqual(st(doc, now=NOW + 3000, status_max_age=3600), "mandate_status_token_expired_at_capture")

    def test_a_status_token_without_its_time_is_never_a_pay(self):
        doc = listed()
        sn = doc["mandate"]["pack"]["status_snapshots"][0]
        uri = sn["uri"]
        sn["token"] = T.OTHER.jws({"alg": "ES256", "typ": "statuslist+jwt"}, {"sub": uri, "status_list": {"bits": 1, "lst": T.b64u(zlib.compress(b"\0"))}})
        r = g.decide(doc, T.USER.jwk, state(), NOW, status_key=T.OTHER.jwk)
        self.assertEqual(r["decision"], "stop", r)

    def test_the_status_of_either_hop_and_each_state(self):
        self.assertEqual(ask(pay(T.issue(dict(T.open_content([RANGE]), status={"status_list": {"idx": 3, "uri": LIST}})))),
                         "mandate_status_not_beside_the_mandate")
        doc, mod = listed(NOW), am._load()[0]
        self.assertIsNone(g.status_unknown(mod, doc["mandate"], ("open_payment", "closed_payment"), NOW, T.OTHER.jwk, 0))
        for names in (("open_payment", "closed_payment"), ("closed_payment", "open_payment")):
            self.assertEqual(g.status_unknown(mod, listed(value=1)["mandate"], names, NOW, T.OTHER.jwk, 300), "mandate_status_invalid")

    def test_the_status_claim_cannot_be_hidden(self):
        """An agent that leaves out the disclosure of `status` is not paid as if the mandate named no list."""
        o = T.issue(T.open_content([RANGE]), top={"_sd": [T.digest(T.b64u(b'["s","status",{"status_list":{"idx":3,"uri":"u"}}]'))]})
        self.assertEqual(ask(pay(o)), "constraint_open:(undisclosed)=not_evaluated:undisclosed_terms")

    def test_the_status_on_the_command_line(self):
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                with open(os.path.join(t, name), "w", encoding="utf-8") as fh:
                    json.dump(v, fh)
                return os.path.join(t, name)
            doc, user, key = f("d.json", listed()), f("u.json", T.USER.jwk), f("k.json", T.OTHER.jwk)

            def run(*a):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(g.time, "time", return_value=NOW), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = g.main(["apc_guard.py", doc, "--user-key", user, "--state", os.path.join(t, "s%d.db" % len(os.listdir(t))), "--new-state", *a])
                return rc, out.getvalue()
            self.assertEqual(run("--status-key", key)[0], 0)
            self.assertEqual(run("--status-key", key, "--status-max-age", "010")[0], 0)        # the token is 10 s old
            for a, why in ((("--status-key", key, "--status-max-age", "9"), "mandate_status_too_old"), ((), "mandate_status_key_not_given"),
                           (("--status-key", key, "--status-max-age", "0"), "mandate_status_too_old")):
                rc, out = run(*a)
                self.assertEqual((rc, json.loads(out)["reason"]), (1, why))
            bad = f("bad.json", {"kty": "x"})
            for a in (("--status-key", bad), ("--status-key", ""), ("--status-key", key, "--status-max-age", "-1"), ("--status-key", key, "--status-key", key),
                      ("--status-key", key, "--status-max-age", "x"), ("--status-key", key, "--status-max-age", " 300"),
                      ("--status-key", key, "--status-max-age", "+300"), ("--status-key", key, "--status-max-age", "3_0_0"),
                      ("--status-key", key, "--status-max-age", "\u0663\u0660\u0660"), ("--status-key", key, "--status-max-age", "1" * 10)):
                self.assertEqual(run(*a), (64, ""), a)

    def test_a_restriction_whose_terms_are_not_judged(self):
        o = opened([RANGE])
        d = pay(o)
        hop = d["mandate"]["chain"].split("~~")[1]
        names = ("open_payment", "closed_payment", "restriction")
        for term in ({"type": "x.unknown"}, {"...": T.digest("z")},
                     {"type": "payment.allowed_payees", "allowed": [T.MERCHANT, {"...": T.digest("z")}]}):
            d["mandate"]["pack"] = T.pack(list(zip(names, (o, hop, T.restriction(o, [dict(RANGE), term])))),
                                          dict(zip(names, (T.USER.jwk, T.AGENT.jwk, T.USER.jwk))), None)
            self.assertTrue(ask(d).startswith("check_open:MP5="), ask(d))

    def test_a_mandate_without_a_limit_and_the_record_of_stops(self):
        db = state()
        payees = {"type": "payment.allowed_payees", "allowed": [T.MERCHANT]}
        self.assertEqual(ask(pay(opened([payees])), db), "mandate_without_an_amount_limit")
        self.assertEqual(ask(pay(opened([payees], payment_amount={"amount": 1250, "currency": "USD"})), db), "pay")
        self.assertEqual([x[1] for x in db.execute("SELECT * FROM stops")], ["mandate_without_an_amount_limit"])

    def test_a_mandate_the_agent_signed_itself(self):
        d = pay(T.issue(T.open_content([RANGE]), key=T.AGENT), user=T.AGENT)
        self.assertEqual(ask(d), "open_mandate_not_signed_by_the_user_key")

    def test_one_use_without_recurrence_and_the_same_payment_twice(self):
        o, db = opened([RANGE]), state()
        d = pay(o)
        self.assertEqual(ask(d, db), "pay")
        self.assertEqual(ask(d, db), "already_approved")
        self.assertEqual(ask(pay(o), db), "mandate_already_used")
        self.assertEqual(ask(pay(opened([RANGE], iat=NOW - 1)), db), "pay")     # another mandate

    def test_budget_is_cumulative(self):
        o, db = opened([RANGE, budget(3000), again()]), state()
        self.assertEqual([ask(pay(o, c), db, unit="minor") for c in (1000, 1500, 501, 500, 1)],
                         ["pay", "pay", "budget_exceeded", "pay", "budget_exceeded"])
        o, db = opened([RANGE, budget(30), again()]), state()
        self.assertEqual([ask(pay(o, c), db, unit="major") for c in (1000, 1500, 501, 500)],
                         ["pay", "pay", "budget_exceeded", "pay"])
        self.assertEqual(ask(pay(o, 31)), "budget_unit_ambiguous")               # 30: 30 cents or 30 dollars?
        self.assertEqual(ask(pay(o, 30)), "pay")

    def test_a_total_in_another_currency_is_not_added(self):
        o, db = opened([RANGE, budget(5000), again()]), state()
        self.assertEqual(ask(pay(o, 10), db), "pay")
        db.execute("UPDATE uses SET currency = 'EUR'")
        self.assertEqual(ask(pay(o, 11), db), "mandate_used_in_another_currency")

    def test_recurrence(self):
        o, db = opened([RANGE, budget(5000), again(n=2)]), state()
        self.assertEqual([ask(pay(o, 10), db) for _ in range(3)], ["pay", "pay", "max_occurrences_reached"])
        o, db = opened([RANGE, budget(5000), again("DAILY")], exp=NOW + 10 ** 6), state()
        self.assertEqual([ask(pay(o, 10, before=NOW + t + 3600), db, now=NOW + t) for t in (0, 86399, 86400)], ["pay", "too_soon_for_the_frequency", "pay"])
        jan31 = 1801396800      # 2027-01-31T12:00:00Z
        for f, t in (("ON_DEMAND", 0), ("WEEKLY", 7 * 86400), ("BIWEEKLY", 14 * 86400), ("MONTHLY", 28 * 86400),
                     ("QUARTERLY", 89 * 86400), ("ANNUALLY", 365 * 86400)):
            self.assertEqual(g.next_use(jan31, f) - jan31, t, f)

    def test_the_uses_are_counted_by_what_the_user_signed(self):
        """another disclosure salt, or the twin (r, n - s) of the signature, is the same mandate"""
        o, db = opened([RANGE]), state()
        self.assertEqual(ask(pay(o), db), "pay")
        jwt, rest = o.split("~", 1)
        h, sig = jwt.rsplit(".", 1)
        raw = T.AP2._b64url_decode(sig)
        n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        twin = h + "." + T.b64u(raw[:32] + (n - int.from_bytes(raw[32:], "big")).to_bytes(32, "big")) + "~" + rest
        self.assertNotEqual(twin, o)
        self.assertEqual(ask(pay(twin), db), "mandate_already_used")

    def test_terms_not_shown(self):
        hidden = T.disc(dict(RANGE, max=1))
        d = pay(opened([RANGE, {"...": T.digest(hidden)}]))
        self.assertEqual(ask(d), "constraint_open:(undisclosed)=not_evaluated:undisclosed_terms")
        r = T.run(d)["checks"]
        self.assertEqual((r["MP3"], r["MP6"]), ("not_evaluated:undisclosed_terms", "not_evaluated:no_block_time"))
        d = pay(T.issue(dict(T.open_content([RANGE]), _sd=[T.digest(T.b64u(b'["s","exp",1]'))])))
        r = T.run(d)["checks"]
        self.assertEqual((r["MP3"], r["MP6"]), ("not_evaluated:undisclosed_terms",) * 2)
        r = T.run(pay(T.issue(T.open_content([RANGE]), top={"_sd": [T.digest("q")]})))["checks"]    # beside a top-level exp
        self.assertEqual((r["MP3"], r["MP6"]), ("not_evaluated:undisclosed_terms",) * 2)
        o = opened([RANGE, {"type": "payment.budget", "currency": "USD", "_sd": [T.digest("x")]}])
        self.assertNotEqual(T.run(pay(o))["checks"]["MP3"], "verified")
        # one merchant of the list not shown: the list shown is narrower, never wider
        for shown, want in ((T.MERCHANT, "verified"), (dict(T.MERCHANT, id="other", name="o", website="https://o.example"),
                                                       "not_evaluated:allowed_undisclosed")):
            o = opened([RANGE, {"type": "payment.allowed_payees", "allowed": [shown, {"...": T.digest("y")}]}])
            self.assertEqual(T.run(pay(o))["checks"]["MP3"], want)

    def test_the_state_is_for_this_user_alone(self):
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "s.db")
            g.open_state(f, True).close()
            if os.name != "nt":
                self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
            made = []

            def private(folder, prefix):        # Windows: the access list is set by create_private, then the file renamed
                fd, name = tempfile.mkstemp(dir=folder, prefix=prefix)
                made.append(name)
                return fd, name
            f2 = os.path.join(t, "w.db")
            with mock.patch.object(g.os, "name", "nt"), mock.patch.object(g, "create_private", private):
                g.open_state(f2, True).close()
                self.assertRaises(OSError, g.open_state, f2, True)
            self.assertEqual((len(made), os.path.exists(made[0]), os.path.exists(f2)), (1, False, True))
            self.assertEqual(os.path.dirname(made[0]), t)

    def test_a_state_that_is_not_one_is_closed(self):
        with tempfile.TemporaryDirectory() as t:
            for name, data in (("text", b"not a database, and longer than its header" * 40), ("empty", b"")):
                f = os.path.join(t, name)
                with open(f, "wb") as fh:
                    fh.write(data)
                opened_, real = [], sqlite3.connect
                with mock.patch.object(g.sqlite3, "connect", lambda *a, **k: opened_.append(real(*a, **k)) or opened_[-1]):
                    self.assertRaises(sqlite3.Error, g.open_state, f, False)
                with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                    opened_[0].execute("SELECT 1")

    def test_two_agents_at_once(self):
        with tempfile.TemporaryDirectory() as t:
            f, o, out = os.path.join(t, "s.db"), opened([RANGE, budget(3000), again()]), []
            g.open_state(f, True).close()
            docs = [pay(o, 1000) for _ in range(6)]

            def one(d):
                db = g.open_state(f, False)
                out.append(ask(d, db, unit="minor"))
                db.close()
            ts = [threading.Thread(target=one, args=(d,)) for d in docs]
            [x.start() for x in ts], [x.join() for x in ts]
            self.assertEqual(sorted(out), ["budget_exceeded"] * 3 + ["pay"] * 3)

    def test_one_purchase_one_attempt(self):
        """SPEC 32.48 (d): the same name of a purchase, signed or x402's, is approved once, whatever the mandate, the amount and the nonce."""
        o, db, stop = opened([RANGE, budget(5000), again()]), state(), "this_purchase_has_an_earlier_attempt"
        first = pay(o, 10, purchase="a", pid="x" * 16)
        self.assertEqual(ask(first, db), "pay")
        self.assertEqual(ask(first, db), "already_approved")
        for doc, want in ((pay(o, 10, purchase="a"), stop), (pay(o, 11, purchase="a"), stop), (pay(opened([RANGE], iat=NOW - 1), 10, purchase="a"), stop),
                          (pay(o, 12, purchase="b", pid="x" * 16), stop), (pay(o, 10, purchase="b", pid="y" * 16), "pay"), (pay(o, 10, purchase="c"), "pay"), (pay(o, 10, purchase="d"), "pay"),
                          (pay(o, 10, purchase=""), "mandate_names_no_purchase")):
            self.assertEqual(ask(doc, db), want)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM uses").fetchone(), (4,))
        self.assertEqual([x[1:] for x in db.execute("SELECT * FROM attempts")][0][::2], ("a", hashlib.sha256(json.dumps(first, sort_keys=True, separators=(",", ":")).encode()).hexdigest()))

    def test_two_agents_at_once_on_one_purchase(self):
        with tempfile.TemporaryDirectory() as t:
            f, o, out = os.path.join(t, "s.db"), opened([RANGE, budget(5000), again()]), []
            g.open_state(f, True).close()
            docs = [pay(o, 10 + i, purchase="a") for i in range(6)]

            def one(d):
                db = g.open_state(f, False)
                out.append(ask(d, db, unit="minor"))
                db.close()
            ts = [threading.Thread(target=one, args=(d,)) for d in docs]
            [x.start() for x in ts], [x.join() for x in ts]
            self.assertEqual(sorted(out), ["pay"] + ["this_purchase_has_an_earlier_attempt"] * 5)

    def test_an_attempt_known_to_have_failed_is_released(self):
        """SPEC 32.48 (d). What the proof shows is apc_unpaid.py's (tests/test_unpaid.py): here only what each outcome does."""
        import apc_unpaid
        o, db = opened([RANGE, budget(15), again(n=2)]), state()
        first, second = pay(o, 10, purchase="a"), pay(o, 10, purchase="a")

        def release(doc, outcome):
            with mock.patch.object(apc_unpaid, "unpaid", lambda payment, proof, final, *cancel: {"outcome": outcome, "nonce": payment["payload"]["authorization"]["nonce"]}):
                r = g.release(copy.deepcopy(doc), {}, "0x", db, NOW + 9)
            self.assertEqual(r["unpaid"]["nonce"], doc["payment_payload"]["payload"]["authorization"]["nonce"])
            return r["decision"]
        self.assertEqual(ask(first, db, unit="minor"), "pay")
        for outcome in ("open", "used_or_cancelled", "could_not_be_checked"):
            self.assertEqual(release(first, outcome), "still_held")
            self.assertEqual(ask(second, db, unit="minor"), "this_purchase_has_an_earlier_attempt")
            self.assertEqual(ask(pay(o, 10, purchase="b"), db, unit="minor"), "budget_exceeded")             # the amount is held
        with self.assertRaisesRegex(ValueError, "not approved here"):
            release(second, "expired_unsettled")
        self.assertEqual([release(first, x) for x in ("cancelled", "expired_unsettled")], ["released"] * 2)
        self.assertEqual(ask(first, db, unit="minor"), "already_approved")                                    # the same payment never again
        self.assertEqual(ask(second, db, unit="minor"), "pay")
        self.assertEqual(ask(pay(o, 10, purchase="a"), db, unit="minor"), "this_purchase_has_an_earlier_attempt")
        self.assertEqual(ask(pay(o, 5, purchase="c"), db, unit="minor"), "pay")                              # 10 and 5 of 15, two uses: the first counts no more
        self.assertEqual(ask(pay(o, 1, purchase="d"), db, unit="minor"), "max_occurrences_reached")
        db = state()                                                                                           # a mandate for one use has it again
        o = opened([RANGE])
        first = pay(o, 10, purchase="a")
        self.assertEqual((ask(first, db), ask(pay(o, 10, purchase="b"), db), release(first, "expired_unsettled"), ask(pay(o, 10, purchase="b"), db)),
                         ("pay", "mandate_already_used", "released", "pay"))

    def test_a_release_by_the_real_proofs(self):
        """tests/fixtures_unpaid: one payment never sent and one paid, on Base Sepolia. No mandate is with them, so their approval is written here by hand."""
        from tests import test_unpaid as U
        for payment, proof, want in ((U.NEVER, U.NEVER_PROOF, ("released", "expired_unsettled")), (U.PAID, U.PAID_PROOF, ("still_held", "used_or_cancelled")), (U.PAID, U.NEVER_PROOF, ("still_held", "could_not_be_checked"))):
            doc, db = {"bundle_version": "apc-0.1", "payment_payload": payment}, state()
            db.execute("INSERT INTO attempts VALUES ('u', 'p', NULL, ?, NULL)", (hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),))
            r = g.release(doc, proof, U.final(proof), db, NOW)
            self.assertEqual((r["decision"], r["unpaid"]["outcome"]), want)
            self.assertEqual(db.execute("SELECT released_at FROM attempts").fetchone(), (NOW if want[0] == "released" else None,))
            g.release(doc, proof, U.final(proof), db, NOW + 5)                                                 # shown again later: the time of the release is the first
            self.assertEqual(db.execute("SELECT released_at FROM attempts").fetchone(), (NOW if want[0] == "released" else None,))

    def test_a_release_by_a_cancellation(self):
        """SPEC 32.58 (d): before its validBefore, on the command line; the same proof without the event leaves it held."""
        from tests import test_unpaid as U
        proof, c = U.built(1, time=U.UNTIL - 100), U.cancel()
        doc = {"bundle_version": "apc-0.1", "payment_payload": U.NEVER}
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                with open(os.path.join(t, name), "w", encoding="utf-8") as fh:
                    json.dump(v, fh)
                return os.path.join(t, name)
            s = os.path.join(t, "s.db")
            with contextlib.closing(g.open_state(s, True)) as db:
                db.execute("INSERT INTO attempts VALUES ('u', 'p', NULL, ?, NULL)", (hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),))
            give, event = (f("d", doc), "--state", s, "--release", f("p", proof), "--final-block", U.final(proof)), ("--cancelled", f("c", c), "--cancel-block", U.final(c))
            for a, want in ((give, 1), (give + event[:2], 64), (give + event[2:], 64), (give[:3] + event, 64), (give + event[:3] + (U.final(proof),), 1), (give + event, 0)):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(g.main(["apc_guard.py", *a]), want, a[7:])

    def test_the_release_on_the_command_line(self):
        import apc_unpaid
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                with open(os.path.join(t, name), "w", encoding="utf-8") as fh:
                    json.dump(v, fh)
                return os.path.join(t, name)
            doc, other, user, proof, s = f("d.json", pay(opened([RANGE]))), f("o.json", pay(opened([RANGE]))), f("u.json", T.USER.jwk), f("p.json", {}), os.path.join(t, "s.db")

            def run(*a, outcome="expired_unsettled"):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(g.time, "time", return_value=NOW), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                        mock.patch.object(apc_unpaid, "unpaid", lambda *a: {"outcome": outcome}):
                    rc = g.main(["apc_guard.py", *a])
                return rc, json.loads(out.getvalue())["decision"] if out.getvalue() else ""
            give = (doc, "--state", s, "--release", proof, "--final-block", "0x" + "ab" * 32)
            self.assertEqual(run(*give), (64, ""))                                       # no state file: none is made
            self.assertFalse(os.path.exists(s))
            self.assertEqual(run(doc, "--state", s, "--new-state"), (64, ""))            # --user-key is still asked for
            self.assertFalse(os.path.exists(s))
            self.assertEqual(run(doc, "--state", s, "--new-state", "--user-key", user), (0, "pay"))
            for bad in ((other, "--state", s, "--user-key", user, "--final-block", give[-1]), (other, "--state", s, "--user-key", user, "--release", proof), give[:5], give[:3] + give[5:], give + ("--user-key", user), give + ("--new-state",), give + ("--final-block", give[-1]), give[:-1] + ("0xab",), give[:-1] + ("x",), (other,) + give[1:]):
                self.assertEqual(run(*bad), (64, ""), bad[1:])
            self.assertEqual(run(*give, outcome="open"), (1, "still_held"))
            self.assertEqual(run(*give), (0, "released"))
            r = subprocess.run([sys.executable, os.path.join(T.ROOT, "apc_guard.py"), *give], capture_output=True, text=True)       # the real reader: {} is no proof
            self.assertEqual((r.returncode, r.stdout, "not apc-nonce-proof/1" in r.stderr), (64, "", True))

    def test_a_state_file_of_before(self):
        """A file of 0.25.0 has no table of attempts: it is opened, its uses count, and its purchases are not known (SPEC 32.48 (d))."""
        with tempfile.TemporaryDirectory() as t:
            f, o = os.path.join(t, "s.db"), opened([RANGE, budget(20), again()])
            with contextlib.closing(g.open_state(f, True)) as db:
                self.assertEqual(ask(pay(o, 10, purchase="a"), db, unit="minor"), "pay")
                db.execute("DROP TABLE attempts")
            with contextlib.closing(g.open_state(f, False)) as db:
                self.assertEqual([ask(pay(o, c, purchase=p), db, unit="minor") for p, c in (("b", 11), ("a", 5), ("a", 5))], ["budget_exceeded", "pay", "this_purchase_has_an_earlier_attempt"])

    def test_command(self):
        with tempfile.TemporaryDirectory() as t:
            b, k, s = (os.path.join(t, n) for n in ("b.json", "k.json", "s.db"))
            for p, v in ((b, pay(opened([RANGE]))), (k, T.USER.jwk)):
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(v, fh)

            def cmd(*a):
                r = subprocess.run([sys.executable, os.path.join(T.ROOT, "apc_guard.py"), *a], capture_output=True, text=True)
                return r.returncode, r.stdout
            base = (b, "--user-key", k, "--state", s)
            self.assertEqual(cmd(*base), (64, ""))                       # no state: what was spent is not known
            self.assertEqual(cmd(*base, "--new-state", "--new-state"), (64, ""))
            self.assertFalse(os.path.exists(s))
            rc, out = cmd(*base, "--new-state")
            self.assertEqual((rc, json.loads(out)["decision"], json.loads(out)["pay_does_not_show"]), (0, "pay", g.PAY_DOES_NOT_SHOW))
            self.assertEqual(cmd(*base, "--new-state"), (64, ""))        # never over an existing one
            rc, out = cmd(*base)
            self.assertEqual((rc, json.loads(out)["reason"], "pay_does_not_show" in json.loads(out)), (1, "already_approved", False))
            self.assertEqual(cmd(b, "--user-key", b, "--state", s), (64, ""))
            self.assertEqual(cmd(b, "--state", s), (64, ""))
            with open(s, "w") as fh:
                fh.write("not a database, longer than its header" * 40)
            self.assertEqual(cmd(*base), (64, ""))


def clock(v, op, kind=4, log=0):
    return bytes([15, log, kind]) + v.to_bytes(8, "little", signed=True) + bytes([op])


class SolanaClock(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(am.SVM_ASSETS, {(NET, SolKey(4).addr): ("USDC", 6)})
        p.start()
        self.addCleanup(p.stop)

    def bundle(self, guards, chain=True, **kw):
        inst = dict(T.INSTRUMENT, payee_address=SolKey(3).addr)
        d, parts = T.scenario([RANGE], closed_kw={"payment_instrument": inst}, open_kw=kw)
        b = built(chain=chain, amount=12500000, guards=guards, memo=hashlib.sha256(parts["chain"].encode()).hexdigest().encode())
        return dict(b, mandate=d["mandate"])

    def mp6(self, guards, **kw):
        r = av.verify_bundle(self.bundle(guards, **kw))
        return r["checks"]["MP6"], r["verdict"]

    def test_mp6(self):
        exp = NOW + 3600
        no = ("not_evaluated:no_block_time", "chain_incomplete")
        yes = ("verified", "chain_verified")
        for guards, want in (((), no), ((clock(exp, 5),), yes), ((clock(exp + 1, 5),), no), ((clock(exp + 1, 3),), yes),
                             ((clock(exp, 4),), no), ((clock(exp, 0),), yes), ((clock(exp, 1),), no), ((clock(exp, 5, kind=0),), no),
                             ((clock(exp, 5, log=7),), no), ((clock(exp, 5) + b"\0",), no),
                             ((clock(exp + 9, 5), clock(exp, 5)), yes),
                             ((clock(exp, 2),), ("failed:paid_after_mandate_expiry", "chain_failed"))):
            self.assertEqual(self.mp6(guards), want, guards)
        self.assertEqual(self.mp6((clock(exp, 5),), nbf=NOW), no)
        self.assertEqual(self.mp6((clock(NOW, 5),), nbf=NOW), no)               # it can have run at nbf itself
        self.assertEqual(self.mp6((clock(exp, 5), clock(NOW, 4)), nbf=NOW), yes)
        self.assertEqual(self.mp6((clock(exp, 5), clock(NOW - 1, 4)), nbf=NOW), no)
        self.assertEqual(self.mp6((clock(NOW - 1, 5),), nbf=NOW)[0], "failed:paid_before_mandate_validity")

    def test_only_when_the_transaction_executed(self):
        b = self.bundle((clock(NOW + 3600, 5),))
        self.assertEqual(av.verify_bundle(b)["checks"]["MP6"], "verified")
        other = self.bundle(())                 # the transaction that ran is not the one of the payload
        r = av.verify_bundle(dict(b, chain_tx=other["chain_tx"], settlement=other["settlement"]))["checks"]
        self.assertEqual((r["C1"], r["C2"], r["MP6"]), ("failed:chain_tx_not_the_payload", "verified", "not_evaluated:no_block_time"))
        b["chain_tx"]["meta"]["err"] = {"InstructionError": [1, {"Custom": 6001}]}
        self.assertEqual(av.verify_bundle(b)["checks"]["MP6"], "not_evaluated:no_block_time")
        b = self.bundle((clock(NOW + 3600, 5),), chain=False)
        self.assertEqual(av.verify_bundle(b)["checks"]["MP6"], "not_evaluated:no_block_time")

    def test_guard(self):
        self.assertEqual(ask(self.bundle((clock(NOW + 3600, 5),), chain=False)), "pay")
        for guards in ((), (clock(NOW + 3601, 5),)):
            self.assertEqual(ask(self.bundle(guards, chain=False)), "payment_can_execute_after_the_mandate_expires")

    def test_clock_bounds(self):
        def bounds(*data, program=apc_svm.LIGHTHOUSE):
            return apc_svm.clock_bounds({"keys": [program], "instructions": [{"program": 0, "accounts": [], "data": d} for d in data]})
        for op, want in enumerate(([7, 7], [None, None], [8, None], [None, 6], [7, None], [None, 7], [None, None])):
            self.assertEqual(bounds(clock(7, op)), want, op)
        self.assertEqual(bounds(clock(7, 4), clock(5, 4), clock(9, 5), clock(20, 5)), [7, 9])
        self.assertEqual(bounds(clock(7, 0), program=apc_svm.sol.MEMO_PROGRAM), [None, None])
        self.assertEqual(bounds(bytes([14]) + clock(7, 5)[1:]), [None, None])     # another instruction of Lighthouse
        self.assertEqual(bounds(clock(-5, 5)), [None, -5])

    def test_what_the_transaction_moves_is_what_the_mandate_is_held_to(self):
        """SPEC 32.30 (e): a transfer larger than the seller asked, or another token instruction beside it"""
        from tests import svm_built
        tok, orig = apc_svm.sol.b58decode(apc_svm.sol.SPL_TOKEN, 32), svm_built.message

        def more(data, accounts):
            def message(h, keys, ixs, v="legacy", lk=()):
                return orig(h, keys, ixs + [(keys.index(tok), accounts(keys), data)], v, lk)
            return mock.patch.object(svm_built, "message", message)
        ok = self.bundle((clock(NOW + 3600, 5),))
        self.assertEqual(av.verify_bundle(ok)["mandate"]["x402"]["amount"], "verified")
        inst = dict(T.INSTRUMENT, payee_address=SolKey(3).addr)
        d, parts = T.scenario([RANGE], closed_kw={"payment_instrument": inst})
        memo = hashlib.sha256(parts["chain"].encode()).hexdigest().encode()
        for chain in (True, False):
            b = built(chain=chain, amount=99000000, guards=(clock(NOW + 3600, 5),), memo=memo)
            b["payment_payload"]["accepted"]["amount"] = "12500000"         # the seller asked 12.50, the transfer is 99
            b["mandate"] = d["mandate"]
            self.assertEqual(av.verify_bundle(copy.deepcopy(b))["mandate"]["x402"]["amount"], "failed:value_not_the_mandate_amount")
        self.assertTrue(ask(b).startswith("check_failed:"), ask(b))
        for data, accounts in ((b"\x0c" + (5 * 10 ** 8).to_bytes(8, "little") + b"\x06", lambda k: [2, k.index(SolKey(4).pub), 4, 1]),
                               (b"\x03" + (10 ** 9).to_bytes(8, "little"), lambda k: [2, 4, 1]),      # Transfer
                               (b"\x04" + (2 ** 64 - 1).to_bytes(8, "little"), lambda k: [2, 4, 1])):  # Approve
            for chain in (True, False):
                with more(data, accounts):
                    b = dict(built(chain=chain, amount=12500000, guards=(clock(NOW + 3600, 5),), extra_accounts=1, memo=memo),
                             mandate=d["mandate"])
                r = av.verify_bundle(copy.deepcopy(b))
                self.assertEqual(r["mandate"]["x402"]["amount"], "not_evaluated:transaction_has_other_instructions", data)
                self.assertNotEqual(r["verdict"], "chain_verified")
            self.assertEqual(ask(b), "check_open:MP4=not_evaluated:transaction_has_other_instructions")
        b = dict(built(chain=True, inner=True, amount=12500000, memo=memo), mandate=d["mandate"])      # inside a wallet's call
        self.assertEqual(av.verify_bundle(b)["mandate"]["x402"]["amount"], "not_evaluated:transaction_has_other_instructions")

    def test_clock_bounds_never_raises(self):
        import random
        r = random.Random(1)
        for _ in range(3000):
            d = bytes([15, r.randrange(8), r.randrange(6)]) + bytes(r.randrange(256) for _ in range(r.randrange(12)))
            apc_svm.clock_bounds({"keys": [apc_svm.LIGHTHOUSE], "instructions": [{"program": 0, "accounts": [], "data": d}]})


if __name__ == "__main__":
    unittest.main()
