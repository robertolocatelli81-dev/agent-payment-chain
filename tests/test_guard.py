"""SPEC 32.30 (b) and (c): the check before a payment (apc_guard.py), and MP6 from the clock a Solana payment asserts."""
import copy
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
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
    db.execute("CREATE TABLE uses (use TEXT PRIMARY KEY, mandate TEXT, amount TEXT, currency TEXT, at INTEGER, executable_until INTEGER)")
    db.execute("CREATE TABLE stops (at INTEGER, reason TEXT, bundle_sha256 TEXT)")
    return db


def closed(cents):
    return T.closed_content(cents, payment_instrument=INST)


def pay(o, cents=1250, user=T.USER, **kw):
    """One more payment under the open mandate `o` (as issued)."""
    hop, chain = T.present(o, closed(cents), **kw)
    p = T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": user.jwk, "closed_payment": T.AGENT.jwk}, None)
    return {"bundle_version": "apc-0.1", "payment_payload": T.payload(chain, cents * 10000),
            "mandate": {"profile": am.PROFILE, "pack": p, "chain": chain}}


def opened(cons, **kw):
    return T.issue(T.open_content(cons, **kw))


def ask(doc, db=None, now=NOW, key=T.USER.jwk, unit=None):
    r = g.decide(copy.deepcopy(doc), key, db or state(), now, unit)
    return r.get("reason", r["decision"])


class Guard(unittest.TestCase):
    def test_limits_of_one_payment(self):
        o = opened([RANGE])
        self.assertEqual(ask(pay(o, 5000)), "pay")
        self.assertEqual(ask(pay(o, 5001)), "check_failed:MP3=failed:amount_out_of_range")
        d = pay(o)
        self.assertEqual(ask(d, key=T.OTHER.jwk), "open_mandate_not_signed_by_the_user_key")
        self.assertEqual(ask(d, now=NOW + 3600), "pay")
        self.assertEqual(ask(d, now=NOW + 3601), "mandate_expired")
        self.assertEqual(ask(pay(opened([RANGE], nbf=NOW + 10))), "mandate_not_yet_valid")
        self.assertEqual(ask(pay(opened([RANGE], exp=NOW + 3598))), "payment_can_execute_after_the_mandate_expires")
        self.assertEqual(ask(pay(opened([RANGE], exp=NOW + 3599))), "pay")
        self.assertEqual(ask(dict(d, settlement={})), "not_an_unsent_payment_with_a_mandate")
        e = copy.deepcopy(d)
        e["payment_payload"]["payload"]["authorization"]["value"] = "1"
        self.assertTrue(ask(e).startswith("check_failed:"))
        self.assertTrue(ask(pay(opened([RANGE, {"type": "x.unknown"}]))).startswith("constraint_open:"))
        self.assertEqual(ask(dict(d, mandate={"profile": "something/else"})), "mandate_not_judged")
        db = state()
        ask(d, db)
        self.assertEqual([x[5] for x in db.execute("SELECT * FROM uses")], [NOW + 3599])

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
        self.assertEqual([ask(pay(o, 10), db, now=NOW + t) for t in (0, 86399, 86400)], ["pay", "too_soon_for_the_frequency", "pay"])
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
        o = opened([RANGE, {"type": "payment.budget", "currency": "USD", "_sd": [T.digest("x")]}])
        self.assertNotEqual(T.run(pay(o))["checks"]["MP3"], "verified")
        # one merchant of the list not shown: the list shown is narrower, never wider
        for shown, want in ((T.MERCHANT, "verified"), (dict(T.MERCHANT, id="other", name="o", website="https://o.example"),
                                                       "not_evaluated:allowed_undisclosed")):
            o = opened([RANGE, {"type": "payment.allowed_payees", "allowed": [shown, {"...": T.digest("y")}]}])
            self.assertEqual(T.run(pay(o))["checks"]["MP3"], want)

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
            self.assertEqual((rc, json.loads(out)["decision"]), (0, "pay"))
            self.assertEqual(cmd(*base, "--new-state"), (64, ""))        # never over an existing one
            rc, out = cmd(*base)
            self.assertEqual((rc, json.loads(out)["reason"]), (1, "already_approved"))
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
        self.assertEqual(self.mp6((clock(exp, 5), clock(NOW, 4)), nbf=NOW), yes)
        self.assertEqual(self.mp6((clock(exp, 5), clock(NOW - 1, 4)), nbf=NOW), no)
        self.assertEqual(self.mp6((clock(NOW - 1, 5),), nbf=NOW)[0], "failed:paid_before_mandate_validity")

    def test_only_when_the_transaction_executed(self):
        b = self.bundle((clock(NOW + 3600, 5),))
        self.assertEqual(av.verify_bundle(b)["checks"]["MP6"], "verified")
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

    def test_clock_bounds_never_raises(self):
        import random
        r = random.Random(1)
        for _ in range(3000):
            d = bytes([15, r.randrange(8), r.randrange(6)]) + bytes(r.randrange(256) for _ in range(r.randrange(12)))
            apc_svm.clock_bounds({"keys": [apc_svm.LIGHTHOUSE], "instructions": [{"program": 0, "accounts": [], "data": d}]})


if __name__ == "__main__":
    unittest.main()
