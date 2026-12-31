"""SPEC 32.31: the guard's decisions, "stop" too, as signed records (apc_guard.py --sign, apc_decisions.py)."""
import contextlib
import copy
import io
import itertools
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
import apc_decisions as ad
import apc_guard as g
import apc_report as rep
import apc_spend as sp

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
        """ITU-T FG-TIDA use case 92: 300 s exactly, 301 s, no snapshot (the row without a stamp is in the next test, as tests/test_guard.py
        has it from the guard); then a revoked mandate and one that names no list."""
        lines = self.records([G.listed(NOW - 300), G.listed(NOW - 301), G.listed(sealed=False), G.listed(value=1), G.pay(G.opened([G.RANGE]))])
        out, good = ad.check(lines, KEY)
        self.assertTrue(good)
        self.assertEqual([(x["n"], x["verdict"], x["reason"], x["status_named"]) for x in out],
                         [(1, "allowed", None, True), (2, "refused", "mandate_status_too_old", True), (3, "refused", "mandate_status_not_captured", True),
                          (4, "refused", "mandate_status_invalid", True), (5, "allowed", None, False)])
        r = json.loads(lines[0])["report"]
        self.assertEqual((r["evaluated_at"] - r["status"][0]["status_as_of"], r["status_max_age"]), (300, 300))
        self.assertFalse({"total", "uses"} & set(r))        # what was spent in all is not shown

    def test_every_pair_of_defects(self):
        """SPEC 32.33 (e): up to three hops, each sound or wrong in one of five ways, and the window of the payment."""
        hops = {"ok": ("a" * 64, 95), "old": ("a" * 64, 10), "no_snapshot": (None, 95), "no_time": ("a" * 64, None), "later": ("a" * 64, 200), "old_no_snapshot": (None, 10)}
        for names in (c for k in (1, 2, 3) for c in itertools.product(hops, repeat=k)):
            for until in (None, 50, 500):
                want = "stale" if "old" in names else "allowed" if set(names) == {"ok"} and until != 50 else "unresolved"
                got = ad.judge({"decision": "pay", "executable_until": until, "evaluated_at": 100, "status_max_age": 30,
                                "status": [{"artifact": str(i), "status_snapshot_sha256": hops[x][0], "status_as_of": hops[x][1]} for i, x in enumerate(names)]})
                self.assertEqual(got[0], want, (names, until))

    def test_a_pay_its_own_record_does_not_support(self):
        """The rows written by a guard that says "pay" whatever it saw (300 s, 301 s, a status later than the decision, no stamp, no snapshot):
        the reader computes the age again."""
        r = json.loads(self.records([G.listed(NOW - 300)])[0])["report"]
        h = r["status"][0]
        for change, want in (({}, ("allowed", None)), ({"status_as_of": NOW - 301}, ("stale", "status_too_old")),
                             ({"status_as_of": NOW + 1}, ("unresolved", "status_later_than_the_decision")),
                             ({"status_as_of": NOW}, ("allowed", None)), ({"status_as_of": None}, ("unresolved", "status_time_missing")),
                             ({"status_snapshot_sha256": None}, ("unresolved", "status_snapshot_missing"))):
            out, good = ad.check([signed(dict(r, status=[dict(h, **change)]))], KEY)
            self.assertEqual(((out[0]["verdict"], out[0]["reason"]), good), (want, want[0] == "allowed"), change)
            seen = dict(h, **change)        # SPEC 32.33 (d): the age and the snapshot apart from the verdict, also where one of the two is missing
            age = None if seen["status_as_of"] is None else NOW - seen["status_as_of"]
            self.assertEqual(out[0]["status"], [{"artifact": h["artifact"], "age": age, "snapshot_named": seen["status_snapshot_sha256"] is not None}], change)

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
                            ("status", []), ("reason", "x"), ("currency", "x"), ("executable_until", -1)):
                        continue
                    if v is None and (k == "previous_sha256" or k == "payment_sha256" and good is stop):       # a stop may have no payment to name
                        continue
                    self.assertRaises(ValueError, ad.read, dict(good, **{k: v}))
            self.assertRaises(ValueError, ad.read, dict(good, extra=1))
            self.assertRaises(ValueError, ad.read, dict(good, status=[dict(pay["status"][0], extra=1)]))
        for bad in (None, 1, "x", [], {}):
            self.assertRaises(ValueError, ad.read, bad)
        h = pay["status"][0]
        for bad in (dict(pay, amount=0), dict(pay, evaluated_at=-1), dict(pay, status=[h, h]), dict(pay, status=[dict(h, artifact="")])):
            self.assertRaises(ValueError, ad.read, bad)
        ad.read(dict(pay, amount=1, evaluated_at=0, status=[h, dict(h, artifact="closed_payment")]))
        two = rep.sign(pay, SEED, "2026-12-28T00:00:00Z")          # a report of version 2 is another document
        self.assertEqual(rep.verify(two, KEY), "verified")
        self.assertRaises(rep.Bad, ad.check, [json.dumps(two)], KEY)

    def test_a_head_known_from_elsewhere(self):
        """SPEC 32.33 (c): a refusal cut from the end, or a list signed again without it, is seen by who noted a hash before."""
        lines = self.records([G.listed(), G.listed(value=1), G.listed()])
        sha = [x["record_sha256"] for x in ad.check(lines, KEY)[0]]
        self.assertEqual(json.loads(lines[1])["report"]["previous_sha256"], sha[0])
        again = json.loads(lines[2])["report"]
        again = signed(dict(again, n=2, previous_sha256=sha[0]))
        with tempfile.TemporaryDirectory() as t:
            def run(shown, *a):
                with open(os.path.join(t, "r"), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("\n".join(shown))
                err = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                    return ad.main(["d", KEY, fh.name, *a]), "--head is not among" in err.getvalue()
            for shown in (lines[:1], [lines[0], again]):        # both hold by themselves
                self.assertEqual(run(shown), (0, False))
                self.assertEqual(run(shown, "--head", sha[1]), (1, True))
            for h in sha:                                       # and the list may have grown since
                self.assertEqual(run(lines, "--head", h), (0, False))
            other = signed(json.loads(lines[1])["report"], OTHER)
            self.assertEqual(run([other], "--head", ad.hashlib.sha256(other.encode()).hexdigest()), (1, True))
            for a in (("--head",), ("--head", ""), ("--head", sha[0].upper()), ("--head", sha[0], "x"), ("--hea", sha[0]), (sha[0],)):
                self.assertEqual(run(lines, *a), (64, False), a)

    def test_who_bears_the_loss_of_the_gap(self):
        """SPEC 32.33 (b): beside the verdict, never inside it; a record of 0.24.0 has no such entry, and is read as before."""
        r = json.loads(self.records([G.listed(NOW - 300)])[0])["report"]
        self.assertEqual(r["gap_loss"], "not_stated")
        for v in ("not_stated", "no_rule_found", "rule:PSD2 Art. 73", "rule:x", "rule:" + "x" * 295):
            for as_of, want in ((NOW - 300, "allowed"), (NOW - 301, "stale"), (None, "unresolved")):
                out = ad.check([signed(dict(r, gap_loss=v, status=[dict(r["status"][0], status_as_of=as_of)]))], KEY)[0][0]
                self.assertEqual((out["verdict"], out["gap_loss"]), (want, v))
        for v in ("", "rule:", "rule: x", "rule:x ", "rule:a\nb", "rule:" + "x" * 296, "Rule:x", "rules:x", "rule x", "none", None, 1, [], {}):
            self.assertRaises(ValueError, ad.read, dict(r, gap_loss=v))
        old = dict({k: v for k, v in r.items() if k not in ("gap_loss", "budget_unit", "payment_sha256", "evidence")}, format="apc-guard-decision/1")
        self.assertEqual(ad.check([signed(old)], KEY)[0][0]["gap_loss"], "not_in_format_1")
        self.assertRaises(ValueError, ad.read, dict(r, format="apc-guard-decision/1"))
        self.assertRaises(ValueError, ad.read, dict(old, format="apc-guard-decision/2"))
        self.assertRaises(ValueError, ad.read, dict(r, format="apc-guard-decision/4"))
        db = G.state()
        for doc in (G.listed(), G.listed(value=1)):         # the guard writes it, and decides the same
            self.assertEqual([g.decide(copy.deepcopy(doc), T.USER.jwk, G.state(), NOW, status_key=T.OTHER.jwk, gap=v)["gap_loss"] for v in ("no_rule_found", "rule:x")], ["no_rule_found", "rule:x"])
        db.close()

    def test_what_was_available_when_it_signed(self):
        """SPEC 32.57, asked by gouda11-11 in FG-TIDA/use-cases 92: beside the verdict, never in it; the records named here are invented."""
        doc, sha = G.listed(NOW - 300), lambda v: ad.hashlib.sha256(json.dumps(v, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        inner = doc["payment_payload"]["payload"]
        payment, nonce, h = sha(inner), inner["authorization"]["nonce"].lower(), "ab" * 32
        e = {"record": "acceptance 7", "record_sha256": h, "source": "the risk register", "method": "policy 3.1", "verifier": "risk office", "outcome": "verified", "observed_at": NOW, "time_token_sha256": "none", "payment_sha256": payment}
        lost = dict(e, record_sha256="none", outcome="not_found", payment_sha256="none", observed_at=0)

        def ask(had, d=doc, unit=None):
            db, lines = G.state(), []
            with contextlib.closing(db):
                db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
                out = g.decide(copy.deepcopy(d), T.USER.jwk, db, NOW, unit, T.OTHER.jwk, 300, lambda o: lines.append(g.sign_next(db, SEED, o)), "not_stated", had)
            return out["decision"], ad.check(lines, KEY)[0][0]
        plain = ask("not_stated")[1]
        self.assertEqual((plain["verdict"], plain["evidence"], plain["payment_sha256"], plain["budget_unit"], "evidence_does_not_show" in plain), ("allowed", "not_stated", payment, "not_given", False))
        new = ("evidence", "evidence_does_not_show", "record_sha256", "budget_unit", "evidence_gap")
        rest = lambda x: {k: v for k, v in x.items() if k not in new}
        for had, time_is in (("not_looked", None), ([lost], "the_signer_s_word"), ([e], "the_signer_s_word"), ([dict(e, time_token_sha256=h), lost], "a_time_stamp_is_named_and_not_checked_here"), ([dict(e, outcome="failed")] * 1, "the_signer_s_word"),
                             ([lost, dict(lost, outcome="source_not_reached", source="the archive")], "the_signer_s_word"), ([e, dict(e, source="the archive")], "the_signer_s_word"), ([dict(e, outcome="incomplete_or_conflicting"), dict(e, outcome="incomplete_or_conflicting", record_sha256="cd" * 32)], "the_signer_s_word")):
            d, x = ask(had, unit="minor")
            self.assertEqual((d, rest(x), x["evidence_does_not_show"], x["budget_unit"]), ("pay", rest(plain), ad.EVIDENCE_DOES_NOT_SHOW, "minor"))     # a record that failed changes no decision either: the guard is told, it does not judge it
            self.assertEqual(x["evidence"], "not_looked" if had == "not_looked" else {"authorization_nonce": nonce, "records": [dict(r, time_is=time_is if i == 0 else "the_signer_s_word") for i, r in enumerate(had)]})
        d, x = ask([dict(e, payment_sha256="none")], G.listed(value=1))         # beside a "stop" too
        self.assertEqual((d, x["verdict"], len(x["evidence"]["records"])), ("stop", "refused", 1))
        bad = [None, 1, "", "None", {}, [], [None], [{}], [e, e], [e, dict(e, observed_at=1)], [lost, dict(lost, outcome="source_not_reached")], [dict(e, record_sha256="%064x" % i) for i in range(17)], [dict(e, x=1)], [{k: v for k, v in e.items() if k != "source"}],
               [dict(e, observed_at=NOW + 1)], [dict(e, payment_sha256=h)], [dict(e, record_sha256="none")], [dict(e, outcome="not_found")], [dict(e, outcome="source_not_reached")], [dict(lost, outcome="incomplete_or_conflicting")], [dict(e, outcome="ok")]] \
            + [[dict(e, **{k: v})] for k in e for v in (None, "", 1.5, True, -1, [], "x ", "x\n", "x" * 301)] + [[dict(e, **{k: h.upper()})] for k in ("record_sha256", "time_token_sha256", "payment_sha256")]
        for had in bad:
            with self.assertRaises(ValueError, msg=had):
                ask(had)
        r = json.loads(self.records([doc])[0])["report"]
        fine = {"authorization_nonce": nonce, "records": [e]}
        ad.read(dict(r, evidence=fine))
        for change in [dict(evidence=v) for v in (None, 1, [], [e], "x", "none", {}, dict(fine, x=1), dict(fine, authorization_nonce=nonce[2:]), dict(fine, authorization_nonce=1), dict(fine, records="none"), dict(fine, records="not_stated"))] \
                + [dict(evidence=dict(fine, records=v)) for v in bad] + [dict(payment_sha256=v) for v in (None, 1, "x", "none")] + [dict(budget_unit=v) for v in (None, "", "x", [])] + [dict(evidence=fine, payment_sha256="cd" * 32)]:
            with self.assertRaises(ValueError, msg=change):
                ad.read(dict(r, **change))
        stop = dict({k: v for k, v in r.items() if k not in ("amount", "currency", "executable_until")}, decision="stop", reason="x", payment_sha256=None)
        ad.read(dict(stop, evidence=dict(fine, authorization_nonce=None, records=[lost])))
        self.assertRaises(ValueError, ad.read, dict(stop, evidence=dict(fine, records=[lost])))
        for n, lacks in ad.OLD.items():
            x = ad.check([signed(dict({k: v for k, v in r.items() if k not in lacks}, format=n))], KEY)[0][0]
            self.assertEqual((x["verdict"], x["evidence"], x["payment_sha256"], x["budget_unit"]), ("allowed", *["not_in_format_" + n[-1]] * 3))
            self.assertRaises(ValueError, ad.read, dict(r, format=n))

    def test_a_payment_that_can_no_longer_execute(self):
        """The guard stops it; a "pay" whose own record says the window had closed is not relied on."""
        doc = G.pay(G.opened([G.RANGE]))
        until = int(doc["payment_payload"]["payload"]["authorization"]["validBefore"]) - 1
        self.assertEqual([G.ask(doc, now=at) for at in (until, until + 1)], ["pay", "payment_can_no_longer_execute"])
        r = json.loads(self.records([doc], until)[0])["report"]
        self.assertEqual((r["executable_until"], r["evaluated_at"]), (until, until))
        for change, want in (({}, "allowed"), ({"executable_until": until - 1}, "unresolved"), ({"executable_until": None}, "allowed")):
            out, good = ad.check([signed(dict(r, **change))], KEY)
            self.assertEqual((out[0]["verdict"], good), (want, want == "allowed"), change)
        self.assertEqual(ad.judge(dict(r, executable_until=until - 1)), ("unresolved", "payment_window_closed_before_the_decision"))

    def test_each_fact_of_a_record(self):
        """What a record says is what the guard saw: the hashes, the age allowed, the time of a status that was not `valid`."""
        def sha(doc):
            return ad.hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        doc, bad, db = G.listed(NOW - 10), G.listed(NOW - 10, value=1), G.state()
        db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        pay = json.loads(g.sign_next(db, SEED, g.decide(copy.deepcopy(doc), T.USER.jwk, db, NOW, status_key=T.OTHER.jwk, status_max_age=301)))["report"]
        token = doc["mandate"]["pack"]["status_snapshots"][0]["token"]
        self.assertEqual((pay["format"], pay["bundle_sha256"], pay["status_max_age"], pay["status"]), ("apc-guard-decision/3", sha(doc), 301, [
            {"artifact": "open_payment", "status_as_of": NOW - 10, "status_snapshot_sha256": ad.hashlib.sha256(token.encode("ascii")).hexdigest()}]))
        stop = g.decide(copy.deepcopy(bad), T.USER.jwk, db, NOW, status_key=T.OTHER.jwk)
        self.assertEqual((stop["bundle_sha256"], stop["status"][0]["status_as_of"], db.execute("SELECT bundle_sha256 FROM stops").fetchall()), (sha(bad), NOW - 10, [(sha(bad),)]))
        for top, want in (({"status": {"another": {}}}, "mandate_status_mechanism_not_supported"), ({"status": {"status_list": {"idx": -1, "uri": "u"}}}, "mandate_status_claim_malformed"),
                          ({"status": "x"}, "mandate_status_claim_malformed")):
            out = g.decide(G.pay(T.issue(T.open_content([G.RANGE]), top=top)), T.USER.jwk, G.state(), NOW, status_key=T.OTHER.jwk)
            self.assertEqual((out["decision"], out["reason"], out["status"]), ("stop", want, []), top)
        h = pay["status"][0]
        for wrong in (dict(pay, n=0, previous_sha256="0" * 64), dict(pay, mandate_sha256=None), dict(pay, status=[dict(h, artifact=1)]), dict(pay, status=[dict(h, status_as_of="1")]),
                      dict(pay, status=[dict(h, status_as_of=True)]), dict(pay, status=[dict(h, status_snapshot_sha256="x")]), dict(pay, status=[dict(h, status_snapshot_sha256=1)])):
            self.assertRaises(ValueError, ad.read, wrong)
        self.assertEqual(ad.judge(ad.read(dict(pay, status=[h, dict(h, artifact="closed_payment", status_as_of=NOW - 302)]))), ("stale", "status_too_old"))      # each hop
        two = ad.check([signed(dict(pay, status=[h, dict(h, artifact="closed_payment", status_as_of=NOW - 302, status_snapshot_sha256=None)]))], KEY)[0][0]["status"]
        self.assertEqual([(x["artifact"], x["age"], x["snapshot_named"]) for x in two], [(h["artifact"], NOW - h["status_as_of"], True), ("closed_payment", 302, False)])
        # a record that another key signed is never the guard's: alone, and between two that are
        one = ad.check([signed(pay, OTHER)], KEY)
        self.assertEqual((one[0][0]["verdict"], one[0][0]["reason"], one[1]), ("not_the_guard_s", "failed:signed_by_another_key", False))
        lines = self.records([G.listed(), G.listed(value=1), G.listed()])
        out, good = ad.check([lines[0], signed(json.loads(lines[1])["report"], OTHER), lines[2]], KEY)
        self.assertEqual(([x["verdict"] for x in out], good), (["allowed", "not_the_guard_s", "a_record_is_missing_or_changed_before_this_one"], False))
        self.assertEqual(ad.check([lines[0], signed(json.loads(lines[2])["report"], OTHER)], KEY)[0][1]["verdict"], "not_the_guard_s")       # said first
        # of a check that failed a record shows the name, not what it found: here the address that the altered signature recovers
        doc = G.listed()
        sig = doc["payment_payload"]["payload"]["signature"]
        doc["payment_payload"]["payload"]["signature"] = sig[:-6] + ("00001b" if not sig.endswith("00001b") else "00011b")
        out = g.decide(doc, T.USER.jwk, db, NOW, status_key=T.OTHER.jwk)
        shown = json.loads(g.sign_next(db, SEED, out))["report"]["reason"]
        self.assertEqual(out["decision"], "stop")
        self.assertRegex(out["reason"], "recovers_0x[0-9a-f]{40}")
        self.assertEqual((shown, db.execute("SELECT reason FROM stops ORDER BY rowid DESC LIMIT 1").fetchone()[0]), ("check_failed:K3,L2.sig", out["reason"]))
        self.assertEqual([g._shown(x) for x in ("check_open:MP5=not_evaluated:a,b=c,MP7=x", "constraint_open:(undisclosed)=not_evaluated:undisclosed_terms", "mandate_status_too_old", "check_failed:", "check_failed:K3=failed:a=0x1")],
                         ["check_open:MP5,b,MP7", "constraint_open:(undisclosed)", "mandate_status_too_old", "check_failed:", "check_failed:K3"])
        g._rollback(db)         # nothing open: nothing to undo, and no error that would hide the first one

    def test_a_decision_and_its_record_are_stored_together(self):
        """SPEC 32.31 (b): the record cannot be written (a full disk) -> exit 64, nothing stored, and the same payment can be asked again."""
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                p = os.path.join(t, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(v if isinstance(v, str) else json.dumps(v))
                return p

            def run(doc, db, *more, fail=False):
                out = io.StringIO()
                with contextlib.ExitStack() as st:
                    st.enter_context(mock.patch.object(g.time, "time", return_value=NOW))
                    st.enter_context(contextlib.redirect_stdout(out))
                    st.enter_context(contextlib.redirect_stderr(io.StringIO()))
                    if fail:
                        st.enter_context(mock.patch.object(rep, "sign", side_effect=sqlite3.OperationalError("database or disk is full")))
                    return g.main(["g", doc, "--user-key", f("u", T.USER.jwk), "--status-key", f("k", T.OTHER.jwk), "--state", db, "--sign", f("seed", SEED.hex()), *more]), out.getvalue()

            def rows(db):
                with contextlib.closing(sqlite3.connect(db)) as c:
                    return tuple(c.execute("SELECT count(*) FROM %s" % x).fetchone()[0] for x in ("uses", "stops", "decisions"))
            for name, doc, rc, after in (("pay", G.listed(), 0, (1, 0, 1)), ("stop", G.listed(value=1), 1, (0, 1, 1))):
                db, d = os.path.join(t, name), f(name + ".json", doc)
                self.assertEqual(run(d, db, "--new-state", fail=True), (64, ""))
                self.assertEqual(rows(db), (0, 0, 0))
                got, out = run(d, db)
                self.assertEqual((got, rows(db), json.loads(out)["report"]["n"]), (rc, after, 1))
                with contextlib.closing(sqlite3.connect(db)) as c:        # the state file keeps what was printed, in its canonical form
                    self.assertEqual(json.loads(c.execute("SELECT record FROM decisions").fetchone()[0]), json.loads(out))

    def test_the_lines_of_the_file_and_the_seed(self):
        lines = self.records([G.listed(), G.listed(value=1)])
        with tempfile.TemporaryDirectory() as t:
            def run(main, *a):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return main(list(a))

            def f(text):
                p = os.path.join(t, "r")
                with open(p, "wb") as fh:
                    fh.write(text.encode("utf-8"))
                return p
            for sep, want in (("\n", 0), ("\r\n", 0), ("\u2028", 64), ("\u0085", 64), ("\x0c", 64), ("\r", 64), ("\n\n", 64)):
                self.assertEqual(run(ad.main, "d", KEY, f(lines[0] + sep + lines[1] + (sep if want == 0 else ""))), want, repr(sep))
            self.assertEqual(run(ad.main, "d", KEY, f(lines[0] + "\n" + lines[1])), 0)
            self.assertEqual(run(ad.main, "d", KEY, f(lines[0] + "\n\n")), 64)
            self.assertEqual(run(ad.main, "d", KEY, f(json.dumps(dict(json.loads(lines[0]), more=1)))), 64)        # a report of version 1 with a member too many
            if hasattr(os, "mkfifo"):       # a seed that is not a regular file is refused, not waited for
                os.mkfifo(os.path.join(t, "fifo"))
                self.assertRaises(rep.Bad, rep.read_seed, os.path.join(t, "fifo"))
            if os.name != "nt":             # there a folder cannot be opened at all: OSError, exit 64 the same
                self.assertRaises(rep.Bad, rep.read_seed, t)
            long = os.path.join(t, "long")          # what lies beyond the bound is not ignored
            with open(long, "w", encoding="ascii", newline="\n") as fh:
                fh.write(SEED.hex() + "\n" + " " * 200)
            self.assertRaises(rep.Bad, rep.read_seed, long)
            with open(long, "w", encoding="ascii", newline="\n") as fh:
                fh.write(SEED.hex() + "\n" + " " * 191)
            self.assertEqual(rep.read_seed(long), SEED)
            for prog in ("apc_decisions", "apc_closure", "apc_guard", "apc_spend"):        # SPEC 32.12 (f): without the signature library, one line and exit 64
                p = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(ad.__file__)), prog + ".py"), KEY, f(lines[0])],
                                   capture_output=True, text=True, encoding="utf-8", env=dict(os.environ, APC_SIGLIB=os.path.join(t, "absent")))
                self.assertEqual((p.returncode, p.stdout, "Traceback" in p.stderr, p.stderr.startswith(prog + ": ")), (64, "", False, True), prog)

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
                self.assertEqual(json.loads(out)["report"]["gap_loss"], "not_stated")       # never `no_rule_found` unless the guard was told so
                self.assertNotIn("pay_does_not_show", json.loads(out)["report"])            # the record is closed: its reader says it (SPEC 32.34 (f))
                lines += out
            self.assertEqual(run(ad.main, "d", KEY, f("r", lines))[0], 0)
            for v, want in (("rule:PSD2 Art. 73", 0), ("rule:", 64), ("", 64)):        # SPEC 32.33 (b)
                rc, out = run(g.main, "g", f("d0", G.listed()), "--user-key", user, "--status-key", key, "--state", db, "--sign", seed, "--gap-loss", v)
                self.assertEqual((rc, out and json.loads(out)["report"]["gap_loss"]), (want, v if want == 0 else ""))
            for v, want in (("not_looked", 0), ("none", 64), ([], 64), ("not_stated", 64), (None, 64), ("{", 64)):        # SPEC 32.57 (c)
                rc, out = run(g.main, "g", f("d0", G.listed()), "--user-key", user, "--status-key", key, "--state", db, "--sign", seed, "--evidence", f("e", "{" if v == "{" else json.dumps(v)))
                self.assertEqual((rc, out and json.loads(out)["report"]["evidence"]), (want, "not_looked" if want == 0 else ""))
            self.assertEqual(run(ad.main, "d", KEY, f("r", lines.replace('"n":2', '"n":3')))[0], 1)
            for a in ((KEY,), ("x", f("r1", lines)), (KEY, f("r2", "")), (KEY, f("r3", "{}")), (KEY, os.path.join(t, "none")), (KEY, f("r4", lines), "more")):
                self.assertEqual(run(ad.main, "d", *a)[0], 64, a)
            self.assertEqual(run(g.main, "g", f("d", G.listed()), "--user-key", user, "--state", db, "--sign", f("bad", "zz")), (64, ""))


    def test_a_second_attempt_and_an_accepted_risk(self):
        """SPEC 32.48 (d) and 32.38: the stop is a record like the others, and a risk accepted for it leaves it a stop."""
        import apc_risk
        db, lines, o = G.state(), [], G.opened([G.RANGE, G.budget(5000), G.again()])
        db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        for _ in range(2):
            g.decide(G.pay(o, 10, purchase="a"), T.USER.jwk, db, NOW, record=lambda out: lines.append(g.sign_next(db, SEED, out)))
        out, good = ad.check(lines, KEY)
        self.assertEqual((good, [(x["verdict"], x["reason"]) for x in out]), (True, [("allowed", None), ("refused", "this_purchase_has_an_earlier_attempt")]))
        who = {"organisation": "o", "role": "r"}
        risk = json.loads(signed({"format": apc_risk.FORMAT, "bearer": who, "authority": {"act": "a", "act_sha256": None}, "limits": dict.fromkeys(("suspend", "restrict", "approve_beyond"), who),
                                  "decision": {"risk": "pay twice", "payments": [out[1]["bundle_sha256"]], "accepted_at": 1, "conditions": ["allowed"]},
                                  "review": dict.fromkeys(("review", "disputes", "close"), who), "loss": "not_established"}, OTHER))
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "r")
            with open(f, "w", encoding="utf-8") as h:
                h.write(json.dumps(risk) + "\n")
            beside, good = ad.check(lines, KEY, apc_risk.records(f, risk["public_key"], None))
        self.assertNotEqual(beside[1]["risk_acceptance"], out[1]["risk_acceptance"])                # positive control: the record is read
        self.assertEqual((good, [(x["verdict"], x["reason"]) for x in beside]), (True, [(x["verdict"], x["reason"]) for x in out]))


class Revocation(unittest.TestCase):
    """tests/fixtures_revocation: a mandate revoked while it lasted, on Base Sepolia, 2026-12-28 (its README)."""

    def test_the_round(self):
        d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures_revocation")

        def load(name):
            with open(os.path.join(d, name), encoding="utf-8") as f:
                return f.read()
        doc = {n: json.loads(load(n + ".json")) for n in ("asked_0", "asked_1", "asked_2", "asked_3", "paid_0", "paid_3", "node1", "node2", "user", "status_key")}
        user, status = doc["user"], doc["status_key"]
        lines, key = load("decisions.jsonl").splitlines(), load("guard_key.txt").strip()
        out, good = ad.check(lines, key)
        self.assertTrue(good)
        self.assertEqual([(x["verdict"], x["reason"]) for x in out], [("allowed", None), ("refused", "mandate_status_invalid"),
                         ("refused", "mandate_status_too_old"), ("refused", "mandate_status_invalid")])
        db = G.state()                      # the guard asked again, at the times its records say
        for i, line in enumerate(lines):
            r = json.loads(line)["report"]
            again = g.decide(doc["asked_%d" % i], user, db, r["evaluated_at"], "minor", status)
            self.assertEqual((again["decision"], again["bundle_sha256"], again.get("reason", "").split(":")[0], again["status"]),
                             (r["decision"], r["bundle_sha256"], r.get("reason", ""), r["status"]), i)
        paid, nodes = [doc["paid_0"], doc["paid_3"]], [doc["node1"], doc["node2"]]
        tx = paid[1]["settlement"]["transaction"]
        def spend(docs, tolerance=sp.CLOCK_TOLERANCE, cancels=True):
            return sp.spend(copy.deepcopy(docs), user, nodes, "minor", status, asked=[s["source"] for s in nodes], tolerance=tolerance, stop_cancels_signed=cancels)
        stop = "mandate_status_invalid:" + tx                                   # the block is 4 seconds after the list (SPEC 32.46)
        for docs, tolerance, want, total, row in ((paid, 60, ("mandate_exceeded", "used_more_than_once", [stop]), 7, ("counted", ["used_more_than_once"], [stop.split(":")[0]])),
                                                  (paid, 4, ("mandate_exceeded", "used_more_than_once", [stop]), 7, ("counted", ["used_more_than_once"], [stop.split(":")[0]])),
                                                  (paid, 3, ("mandate_exceeded", "paid_after_the_revocation", ["used_more_than_once"]), 7, ("counted", ["paid_after_the_revocation", "used_more_than_once"], [])),
                                                  (paid[1:], 4, ("not_established", "payments_not_shown:" + paid[0]["settlement"]["transaction"], [stop]), 2, ("counted", [], [stop.split(":")[0]])),
                                                  (paid[1:], 3, ("mandate_exceeded", "paid_after_the_revocation", ["payments_not_shown:" + paid[0]["settlement"]["transaction"]]), 2, ("counted", ["paid_after_the_revocation"], [])),
                                                  (paid[:1], 3, ("not_established", "payments_not_shown:" + tx, []), 5, ("not_shown", [], ["payments_not_shown"]))):
            r = spend(docs, tolerance)
            self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), (*want, total))
            self.assertEqual([(x["state"], x["over"], x["reasons"]) for x in r["by_payment"] if x["transaction"] == tx], [row])
        r = spend(paid[1:], 3, False)                       # signed about when the list was issued, and the mandate does not say what a stop does to it (SPEC 32.54)
        self.assertEqual((r["verdict"], r["also"], r["by_payment"][1]["stop"]["signed"]), ("not_established", ["settled_after_the_stop_and_not_shown_when_signed:" + tx], "the_clocks_can_differ"))
        spend(paid)
        self.assertEqual(sp.apc_verify.verify_bundle(copy.deepcopy(paid[1]))["checks"]["MP2"], "not_evaluated:mandate_status_invalid")       # alone the bundle is judged as before
        for more, rc in ((["--clock-tolerance", "3", "--stop-cancels-signed"], 1), (["--clock-tolerance", "3"], 2), (["--clock-tolerance", "4", "--stop-cancels-signed"], 2), ([], 2),
                         (["--stop-cancels-signed", "--stop-cancels-signed"], 64), (["--stop-cancels-signed=1"], 64)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(sp.main(["apc_spend.py", "--user-key", os.path.join(d, "user.json"), "--status-key", os.path.join(d, "status_key.json"), "--budget-unit", "minor", *more]
                                         + [x for n in ("node1", "node2") for x in ("--statement", os.path.join(d, n + ".json"))] + [os.path.join(d, "paid_3.json")]), rc)
        # a risk accepted for the decision, signed before it: the decision stays refused; given to apc_spend.py it is a file that cannot be used (SPEC 32.46 (e))
        import apc_risk
        who = {"organisation": "o", "role": "r"}
        risk = {"format": apc_risk.FORMAT, "bearer": who, "authority": {"act": "a", "act_sha256": None}, "limits": dict.fromkeys(("suspend", "restrict", "approve_beyond"), who),
                "decision": {"risk": "the payment after the revocation is allowed", "payments": [out[3]["bundle_sha256"]], "accepted_at": 1, "conditions": ["allowed"]},
                "review": dict.fromkeys(("review", "disputes", "close"), who), "loss": "not_established"}
        accepted = json.loads(signed(risk, b"\x09" * 32))
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "r")
            with open(f, "w", encoding="utf-8") as h:
                h.write(json.dumps(accepted) + "\n")
            beside, good = ad.check(lines, key, apc_risk.records(f, accepted["public_key"], None))
        self.assertTrue(good)
        self.assertNotEqual(beside[3]["risk_acceptance"], out[3]["risk_acceptance"])                # positive control: the record is read
        self.assertEqual([(x["verdict"], x["reason"]) for x in beside], [(x["verdict"], x["reason"]) for x in out])
        for extra in (accepted, risk):                                          # given among the payments it is not one, and what the others prove is still said
            r = spend(paid + [extra], 3)
            self.assertEqual((r["verdict"], r["reason"], r["also"]), ("mandate_exceeded", "paid_after_the_revocation", ["not_a_payment_with_a_mandate", "used_more_than_once"]))


if __name__ == "__main__":
    unittest.main()
