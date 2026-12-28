"""SPEC 32.31: the guard's decisions, "stop" too, as signed records (apc_guard.py --sign, apc_decisions.py)."""
import contextlib
import copy
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
import apc_decisions as ad
import apc_guard as g
import apc_report as rep

SEED, OTHER = bytes(range(32)), bytes(range(1, 33))
KEY, NOW = rep.sol.ed25519_public(SEED).hex(), G.NOW


def signed(record, seed=SEED):
    return rep.canonical(rep.sign(record, seed)).decode("utf-8")


class Decisions(unittest.TestCase):
    def records(self, docs, now=NOW):
        db = G.state()
        db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        return [g.sign_next(db, SEED, g.decide(copy.deepcopy(d), T.USER.jwk, db, now, status_key=T.OTHER.jwk)) for d in docs]

    def test_the_four_rows_and_a_revocation(self):
        """ITU-T FG-TIDA use case 92: 300 s exactly, 301 s, no snapshot; then a revoked mandate and one that names no list."""
        lines = self.records([G.listed(NOW - 300), G.listed(NOW - 301), G.listed(sealed=False), G.listed(value=1), G.pay(G.opened([G.RANGE]))])
        out, good = ad.check(lines, KEY)
        self.assertTrue(good)
        self.assertEqual([(x["n"], x["verdict"], x["reason"], x["status_named"]) for x in out],
                         [(1, "allowed", None, True), (2, "refused", "mandate_status_too_old", True), (3, "refused", "mandate_status_not_captured", True),
                          (4, "refused", "mandate_status_invalid", True), (5, "allowed", None, False)])
        r = json.loads(lines[0])["report"]
        self.assertEqual((r["evaluated_at"] - r["status"][0]["status_as_of"], r["status_max_age"]), (300, 300))
        self.assertFalse({"total", "uses"} & set(r))        # what was spent in all is not shown

    def test_a_pay_its_own_record_does_not_support(self):
        """The same four rows written by a guard that says "pay" whatever it saw: the reader computes the age again."""
        r = json.loads(self.records([G.listed(NOW - 300)])[0])["report"]
        h = r["status"][0]
        for change, want in (({}, ("allowed", None)), ({"status_as_of": NOW - 301}, ("unresolved", "status_too_old")),
                             ({"status_as_of": NOW + 1}, ("unresolved", "status_later_than_the_decision")),
                             ({"status_as_of": NOW}, ("allowed", None)), ({"status_as_of": None}, ("unresolved", "status_time_missing")),
                             ({"status_snapshot_sha256": None}, ("unresolved", "status_snapshot_missing"))):
            out, good = ad.check([signed(dict(r, status=[dict(h, **change)]))], KEY)
            self.assertEqual(((out[0]["verdict"], out[0]["reason"]), good), (want, want[0] == "allowed"), change)

    def test_a_record_taken_away_or_changed(self):
        lines = self.records([G.listed(value=1), G.listed(NOW - 400), G.listed()])
        self.assertTrue(ad.check(lines, KEY)[1])
        self.assertTrue(ad.check(lines[1:], KEY)[1])        # a part of the list holds: the answer shows that it starts at 2
        gap = "a_record_is_missing_or_changed_before_this_one"
        for bad in ([lines[0], lines[2]], [lines[1], lines[0]], [lines[0], lines[0]]):
            out, good = ad.check(bad, KEY)
            self.assertEqual((out[1]["verdict"], good), (gap, False))
        other = signed(dict(json.loads(lines[0])["report"], reason="another"))      # rewritten by the guard itself, later
        self.assertEqual([x["verdict"] for x in ad.check([other] + lines[1:], KEY)[0]], ["refused", gap, "allowed"])
        d = json.loads(lines[0])
        d["report"]["reason"] = "x"
        self.assertEqual(ad.check([json.dumps(d)], KEY)[0][0]["verdict"], "not_the_guard_s")
        self.assertFalse(ad.check([signed(json.loads(lines[0])["report"], OTHER)] + self.records([G.listed()]), KEY)[1])
        renumbered = signed(dict(json.loads(lines[1])["report"], n=5))
        self.assertEqual([x["verdict"] for x in ad.check([lines[0], renumbered], KEY)[0]], ["refused", gap])
        self.assertFalse(ad.check([lines[0], renumbered, signed(dict(json.loads(lines[2])["report"], n=6, previous_sha256=ad.hashlib.sha256(renumbered.encode()).hexdigest()))], KEY)[1])
        first = json.loads(lines[0])["report"]
        for wrong in (dict(first, n=2), dict(first, previous_sha256="0" * 64)):
            self.assertRaises(ValueError, ad.read, wrong)
        self.assertRaises(ValueError, self.unwritable)

    def test_a_record_is_one_ascii_line(self):
        db = G.state()
        db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        out = {k: v for k, v in json.loads(self.records([G.listed(value=1)])[0])["report"].items() if k not in ("format", "n", "previous_sha256")}
        lines = [g.sign_next(db, SEED, dict(out, reason="a\u2028\u00e9")) for _ in range(2)]
        self.assertTrue(all(x.isascii() and len(x.splitlines()) == 1 for x in lines))
        self.assertEqual(([x["reason"] for x in ad.check(lines, KEY)[0]], ad.check(lines, KEY)[1]), (["a\u2028\u00e9"] * 2, True))

    def unwritable(self):
        db = G.state()
        db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        g.sign_next(db, SEED, {"decision": "pay", "amount": 2 ** 53})

    def test_a_record_is_closed(self):
        pay, stop = (json.loads(x)["report"] for x in self.records([G.listed(), G.listed(value=1)]))
        for good in (pay, stop):
            ad.read(good)
            for k in good:
                self.assertRaises(ValueError, ad.read, {x: v for x, v in good.items() if x != k})
                for v in (None, True, 1.5, -1, "", "x", [], {}, [1]):
                    if v == good[k] or (k in ("mandate_sha256", "executable_until") and v is None) or (k, v) in (
                            ("status", []), ("reason", "x"), ("currency", ""), ("currency", "x")) or (
                            v == -1 and k in ("evaluated_at", "amount", "executable_until")):
                        continue
                    if k == "previous_sha256" and v is None:
                        continue
                    self.assertRaises(ValueError, ad.read, dict(good, **{k: v}))
            self.assertRaises(ValueError, ad.read, dict(good, extra=1))
            self.assertRaises(ValueError, ad.read, dict(good, status=[dict(pay["status"][0], extra=1)]))
        for bad in (None, 1, "x", [], {}):
            self.assertRaises(ValueError, ad.read, bad)

    def test_the_command_lines(self):
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                p = os.path.join(t, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(v if isinstance(v, str) else json.dumps(v))
                return p

            def run(main, *a):
                out = io.StringIO()
                with mock.patch.object(g.time, "time", return_value=NOW), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    return main(list(a)), out.getvalue()
            user, key, seed, db = f("u", T.USER.jwk), f("k", T.OTHER.jwk), f("seed", SEED.hex()), os.path.join(t, "db")
            lines = ""
            for i, (doc, want) in enumerate(((G.listed(), 0), (G.listed(value=1), 1))):
                rc, out = run(g.main, "g", f("d%d" % i, doc), "--user-key", user, "--status-key", key, "--state", db, "--sign", seed, *(["--new-state"] if i == 0 else []))
                self.assertEqual(rc, want)
                self.assertNotIn(SEED.hex(), out)
                lines += out
            self.assertEqual(run(ad.main, "d", KEY, f("r", lines))[0], 0)
            self.assertEqual(run(ad.main, "d", KEY, f("r", lines.replace('"n":2', '"n":3')))[0], 1)
            for a in ((KEY,), ("x", f("r1", lines)), (KEY, f("r2", "")), (KEY, f("r3", "{}")), (KEY, os.path.join(t, "none")), (KEY, f("r4", lines), "more")):
                self.assertEqual(run(ad.main, "d", *a)[0], 64, a)
            self.assertEqual(run(g.main, "g", f("d", G.listed()), "--user-key", user, "--state", db, "--sign", f("bad", "zz")), (64, ""))


if __name__ == "__main__":
    unittest.main()
