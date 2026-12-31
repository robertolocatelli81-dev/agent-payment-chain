"""SPEC 32.50 (k): js/apc_bank.mjs gives the line and the exit code of apc_bank.py. Skips without Node 20 or later.
Synthetic test data. Invented; no real person, account or card."""
import contextlib
import copy
import functools
import io
import itertools
import json
import os
import random
import subprocess
import tempfile
import unittest
from unittest import mock

from tests import test_bank as B         # skips with its reason when the pack or openssl is absent
from tests.test_js_reader import NODE, VERSION
import apc_bank as ab

T, G = B.T, B.G
READER, BATCH = (os.path.join(B.ROOT, *p) for p in (("js", "apc_bank.mjs"), ("tests", "js_batch.mjs")))
BANK_ARGS = ["--bank-iss", "0015800000testorg", "--bank-tan", "openbanking.example"]
UK = [B.gb("000001", "00000002"), B.gb("000009", "00000002"), B.gb("000001", "00000009"), B.gb("000001", "00000002", "TSTB"), B.gb("000001", "00000002", check=0), "00000100000002", "00000900000002", "00000100000009"]
RANGE = {"type": "payment.amount_range", "currency": "EUR", "max": 5000}
OTHER_BANK = B.rsa.generate_private_key(public_exponent=65537, key_size=2048)
PIECES = [b"<", b">", b"&amp;", b"&#49;", b"&#x31;", b"&#0;", b"&#xD800;", b"&x;", b"&", b"<!-- - -->", b"<!-- -- -->", b"<![CDATA[1]]>", b"<![CDATA[]]>", b"]]>", b"<?a b?>", b"<?xml?>", b"\r\n", b"\r", b"\t", b" ", b"\0", b"\x01", b"\xff",
          b"\xef\xbb\xbf", b"\xc2\x85", b"\xe2\x80\xa8", b"\xef\xbf\xbf", b"\xf0\x9f\x98\x80", b"'", b'"', b"/", b"<a/>", b"</Ntry>", b"<Ntry>", b"xmlns='urn:x'", b"xmlns:q='urn:x' ", b"q:", b"\xc3\xa9", b"0", b"1", b"-", b"<!DOCTYPE a>", b"<!ENTITY>", b"1.0"]


def python(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), mock.patch.object(ab.time, "time", return_value=B.NOW):
        return [ab.main(["apc_bank.py", *args]), out.getvalue()]


@unittest.skipUnless(NODE and int(VERSION.lstrip("v").split(".")[0] or 0) >= 20, "Node 20 or later is not there")
class Same(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir, self.asked, self.count = d.name, [], 0
        self.user, self.bank, self.proc = (self.file(k) for k in (T.USER.jwk, B.BANK, T.OTHER.jwk))

    def file(self, v):
        self.count += 1
        p = os.path.join(self.dir, str(self.count))
        with open(p, "wb") as f:
            f.write(v if isinstance(v, bytes) else json.dumps(v).encode())
        return p

    def say(self, mandates, statements=(), responses=(), receipts=(), more=()):
        """One question, as arguments of either program. A response is (body, header)."""
        a = ["--user-key", self.user, *more]
        for s in statements:
            a += ["--statement", self.file(s)]
        for b, h in responses:
            a += ["--response", self.file(b), self.file(h)]
        for r in receipts:
            a += ["--receipt", self.file(r)]
        self.asked.append(a + [self.file(m) for m in mandates])

    def same(self, unread=False):
        """The answers of Python, after a comparison of each with that of JavaScript. unread: JavaScript may say that it does not read a mandate; where Python exits 0, only with "any"."""
        r = subprocess.run([NODE, BATCH], input=json.dumps([["bank", a, B.NOW] for a in self.asked]), capture_output=True, text=True, encoding="utf-8", timeout=600)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        theirs, ours, differ = json.loads(r.stdout), [], []
        self.assertEqual(len(theirs), len(self.asked))
        for a, js in zip(self.asked, theirs):
            ours.append(python(a))
            if ours[-1] != js and not (unread and js == [64, ""] and (ours[-1][0] or unread == "any")):
                sent = []
                for p in a:
                    if os.path.exists(p) and "--user-key" not in a[a.index(p) - 1]:
                        with open(p, "rb") as f:
                            sent.append(f.read()[:4000])
                differ.append((ours[-1], js, sent))
        for x in differ[:5]:
            print(*x, sep="\n  ")
        self.assertEqual(len(differ), 0)
        return ours

    BOTH = property(lambda self: ["--bank-key", self.bank, "--receipt-key", self.proc, *BANK_ARGS])

    def test_generated_cases_of_every_document(self):
        r, seen, codes = random.Random(2749), set(), set()
        for n in range(500):
            if n % 20 == 0:
                m = B.mandate()
                b = B.body(m)
                self.say([m], r.choice(([], [B.camt([B.entry(B.end_to_end(m))])])), [(b, B.sign(b).encode())], more=self.BOTH)
                continue
            cons = r.choice(([RANGE], [RANGE], [RANGE, {"type": "payment.budget", "currency": "EUR", "max": r.choice((13, 25, 1300, 2500, 9000))}], [dict(RANGE, min=r.choice((1, 1300)))], [],
                             [RANGE, {"type": "payment.budget", "currency": "EUR", "max": 30}, dict({"type": "payment.agent_recurrence", "frequency": r.choice(("ON_DEMAND", "DAILY"))}, **r.choice(({}, {"max_occurrences": 1}, {"max_occurrences": 2})))],
                             [{"type": "payment.allowed_payees", "allowed": [{"id": r.choice(("m", "merchant-1", "x")), "name": "n"}]}], [{"type": "payment.allowed_payment_instruments", "allowed": [{"id": "payto://iban/" + r.choice((B.PAYER, B.ELSE)), "type": "bank_account"}]}],
                             [{"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"}]))
            terms = T.open_content(cons, **r.choice(({}, {"exp": T.NOW + 30 * 86400}, {"exp": T.NOW + 30}, {"exp": T.NOW - 5, "nbf": T.NOW - 99}, {"nbf": T.NOW + 90}, {"nbf": T.NOW + 86400 * 5})))
            if r.random() < .15:
                del terms["exp"]
            o = T.issue(terms)
            extra = r.choice(({}, {}, {"transaction_id": "ORDER-7"}, {"transaction_id": "NOTPROVIDED"}, {"transaction_id": "x" * 36}, {"transaction_id": "x" * 32}, {"transaction_id": "\U0001f600" * 31}))
            ms = [B.mandate(r.choice((1250, 1250, 1250, 6000)), o=o, instrument=r.choice(({}, {}, {}, {"id": "card-1"}, {"payee_address": None}, {"payee_address": "payto://iban/ZZTESTBANK1/" + B.PAYEE}, {"payee_address": "payto://iban/" + UK[0]}, {"id": "payto://iban/" + UK[4]})), **extra) for _ in range(r.choice((1, 1, 2, 3)))]
            docs = {"statements": [], "responses": [], "receipts": []}
            for _ in range(r.choice((0, 1, 1, 2))):
                kind, es = r.choice(("053", "054")), []
                for _ in range(r.randrange(4)):
                    m = r.choice(ms)
                    e = B.entry(r.choice((B.end_to_end(m), B.end_to_end(m), "ORDER-7", "NOTPROVIDED")), amount=r.choice(("12.50", "12.50", "12.50", "12.51", "12.49", "60.00")), ccy=r.choice(("EUR",) * 5 + ("USD",)), side=r.choice(("DBIT", "DBIT", "DBIT", "CRDT")),
                                ref=r.choice((None, None, None, "", "SAME")), state=r.choice(("BOOK", "BOOK", "BOOK", "PDNG", "INFO", "FUTR")), day=r.choice((B.DAY, B.DAY, B.iso(T.NOW + 40 * 86400)[:10], B.iso(T.NOW)[:10] + "Z")), payee=r.choice((B.PAYEE, B.PAYEE, B.ELSE, None, r.choice(UK[:5]))),
                                tx=r.choice(("", "", "", "<RtrInf/>", "<Chrgs/>", "<AmtDtls><InstdAmt><Amt Ccy='EUR'>12.50</Amt></InstdAmt></AmtDtls>")), rvsl=r.choice(("", "", "", "<RvslInd>true</RvslInd>", "<RvslInd>0</RvslInd>")))
                    es.append(e.replace("</TxDtls>", "</TxDtls>" + e[e.index("<TxDtls>"):e.index("</NtryDtls>")], 1) if r.random() < .1 else e)
                s = B.camt(es, kind, account=r.choice((B.PAYER, B.PAYER, B.ELSE)), closing=r.choice((None, None, None, 5)))
                docs["statements"] += [s] if r.random() < .8 or kind == "054" else [s, B.camt(es, "054")]
            for _ in range(r.choice((0, 0, 1, 2))):
                m, at = r.choice(ms), T.NOW + r.choice((60, 60, 90, 91, 86400 * 6))
                b = B.body(m, r.choice(("12.50", "12.50", "12.5", "12.51", "12.49", "60")), ccy=r.choice(("EUR",) * 5 + ("USD",)), status=r.choice(sorted(ab.OB_STATUS) + ["ACSC"] * 12 + ["BAD"]), ident=r.choice((None, None, "one")), payer=r.choice((B.PAYER, B.PAYER, B.ELSE, r.choice(UK))),
                           payee=r.choice((B.PAYEE, B.PAYEE, B.ELSE, r.choice(UK), r.choice(UK))), created=at, e2e=r.choice((None, None, None, "ORDER-7", "?")))
                docs["responses"].append((b, B.sign(b, header={ab.OB + "iat": min(at, B.NOW)}).encode() + b"\n"))
            for _ in range(r.choice((0, 0, 1, 2))):
                docs["receipts"].append(B.receipt(r.choice(ms), payment_id=r.choice(("p1", "p2")), **r.choice(({}, {}, {"status": "Error", "error": "e", "error_description": "d"}, {"reference": "x"}, {"iat": 1.5}))))
            self.say(ms, more=self.BOTH + r.choice(([], [], ["--budget-unit", "major"], ["--budget-unit", "minor"])), **docs)
        for a, b in itertools.product(UK, UK):           # each account beside each other, in both papers
            if a[:1] == "G":
                m = B.mandate(instrument={"payee_address": "payto://iban/" + a})
                raw = B.body(m, payee=b)
                self.say([m], [B.camt([B.entry(B.end_to_end(m), payee=x)]) for x in UK[:2]], [(raw, B.sign(raw).encode())], more=self.BOTH)
        for rc, line in self.same():
            seen.add(rc)
            if line:
                doc = json.loads(line)
                codes |= {doc.get("reason"), *doc["also"], *(x["breach"] for x in doc["breaches"])}
        self.assertLessEqual({0, 1, 2}, seen)
        self.assertGreater(len(codes), 35, sorted(map(str, codes)))      # the generator reaches most of the answers

    def test_every_breach_beside_every_document_refused(self):
        """SPEC 32.50 (g), 32.64 (f): a document that is refused hides no breach and makes none, whatever it says."""
        day, again = 86400, {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 1}
        plain = lambda *cons, **kw: T.issue(T.open_content([RANGE, *cons], **dict({"exp": T.NOW + 30 * day}, **kw)))      # noqa: E731

        def of(o=None, bodies=({},), n=1, **kw):
            ms = [B.mandate(**({"o": o} if o else {}), **kw) for _ in range(n)]
            return ms, [B.body(m, **b) for m in ms for b in bodies]
        payer = {"type": "payment.allowed_payment_instruments", "allowed": [{"id": "payto://iban/" + B.ELSE, "type": "bank_account"}]}
        cases = {None: of(), "paid_before_the_mandate": of(plain(nbf=T.NOW + 9 * day)), "paid_after_the_mandate": of(plain(exp=T.NOW - 9 * day)), "another_payee": of(bodies=({"payee": B.ELSE},)), "another_payer_account": of(bodies=({"payer": B.ELSE},)),
                 "another_currency": of(bodies=({"ccy": "USD"},)), "amount_over_the_mandate": of(bodies=({"amount": "12.51"},)), "a_term_of_the_mandate_is_broken": of(plain(payer)), "paid_twice": of(bodies=({}, {})),
                 "used_more_than_once": of(plain(), n=2), "max_occurrences": of(plain(again, dict(RANGE, type="payment.budget", max=9000)), n=2), "budget": of(plain(dict(again, max_occurrences=9), dict(RANGE, type="payment.budget", max=20)), n=2)}
        self.assertEqual(set(ab.BREACHES) - set(cases), {"paid_after_the_revocation"})          # the status of a mandate is read by Python alone: tests/test_bank.py
        wanted = []
        for b, (ms, bodies) in cases.items():
            good, bad = [(x, B.sign(x).encode()) for x in bodies], B.body(ms[0], amount="99.00", payee=B.ELSE, payer=B.ELSE)       # it would break the payee, the payer, the amount and the uses
            paid = B.camt([B.entry(B.end_to_end(ms[0]), amount="99.00", payee=B.ELSE)] * 2)
            for kind, code, kw in (("response", "the_signature_does_not_verify", {"responses": good + [(bad, good[0][1])]}), ("response", "", {"responses": good + [(bad, B.sign(bad, key=OTHER_BANK).encode())]}),
                                                  ("response", "", {"responses": [(bad + b" ", B.sign(bad).encode())] + good}), ("statement", "xml_malformed", {"responses": good, "statements": [paid[:-9]]}),
                                                  ("receipt", "the_signature_does_not_verify", {"responses": good, "receipts": [B.receipt(ms[0], key=T.AGENT)]}), (None, "", {"responses": good})):
                self.say(ms, more=self.BOTH + ["--budget-unit", "major"], **kw)
                wanted.append((b, kind, code))
        said = [(rc, json.loads(line)) for rc, line in self.same()]
        alone = {b: r["breaches"] for (b, kind, _), (_, r) in zip(wanted, said) if kind is None}
        for (b, kind, code), (rc, r) in zip(wanted, said):
            with self.subTest(breach=b, kind=kind, code=code):
                self.assertEqual((rc, r["verdict"]) if b or kind else rc, (1, "mandate_exceeded") if b else (2, "not_established") if kind else 0, r)
                named = [x for x in [r.get("reason", ""), *r["also"]] if x.startswith("refused:")]
                self.assertEqual([x.split(":")[1].rsplit("_", 1)[0] for x in named], [kind] * bool(kind))
                self.assertTrue(all(x.endswith(code) for x in named), named)
                self.assertEqual((r["breaches"], b is None or b in [x["breach"] for x in r["breaches"]]), (alone[b], True))

    def test_every_question_of_test_bank(self):
        """The tests of tests/test_bank.py run again, and all that they ask of the Python functions is asked of both programs."""
        good, inside, ask, statement, response = B.mandate(), [], B.ask, ab.read_statement, ab.read_response

        def asked(ms, statements=(), responses=(), receipts=(), **kw):
            if set(kw) <= {"budget_unit"}:
                self.say(ms, statements, [(b, B.sign(b).encode()) for b in responses], receipts, self.BOTH + (["--budget-unit", kw["budget_unit"]] if kw.get("budget_unit") else []))
            inside.append(1)
            try:
                return ask(ms, statements, responses, receipts, **kw)
            finally:
                inside.pop()

        def alone(read, doc):
            def f(raw, *a):
                if not inside and isinstance(raw, bytes):
                    doc(raw, *a)
                return read(raw, *a)
            return f
        on_response = lambda raw, h, *a: self.say([good], responses=[(raw, h.encode("utf-8", "surrogatepass"))], more=self.BOTH) if a[:3] == (B.BANK, *BANK_ARGS[1::2]) and isinstance(h, str) else None       # noqa: E731
        with mock.patch.object(B, "ask", asked), mock.patch.object(ab, "read_statement", alone(statement, lambda raw: self.say([good], [raw]))), mock.patch.object(ab, "read_response", alone(response, on_response)):
            r = unittest.TestResult()
            unittest.defaultTestLoader.loadTestsFromTestCase(B.Bank).run(r)
        self.assertTrue(r.wasSuccessful(), r.errors + r.failures)
        ours = self.same(unread=True)
        self.assertGreater(len(ours), 500)

    def test_a_mandate_changed_anywhere_and_signed_again(self):
        """Every member of the closed mandate, of the open one and of the proof between them: the same answer, or JavaScript decides nothing."""
        budget, again = {"type": "payment.budget", "currency": "EUR", "max": 30}, {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 2}
        payees = {"type": "payment.allowed_payees", "allowed": [{"id": "m", "name": "n"}]}
        inst = {"id": "payto://iban/" + B.PAYER, "type": "bank_account", "payee_address": "payto://iban/" + B.PAYEE}
        opened = T.open_content([RANGE, budget, again], exp=T.NOW + 86400, nbf=T.NOW)
        closed = T.closed_content(payment_amount={"amount": 1250, "currency": "EUR"}, payment_instrument=inst)

        def every(v, path=()):
            for k in list(v) if isinstance(v, dict) else range(len(v)):
                yield path + (k,)
                if isinstance(v[k], (dict, list)):
                    yield from every(v[k], path + (k,))

        def ask(o, c, mode="sd_hash"):
            try:
                o = T.issue(o)
                hop, chain = T.present(o, c, mode=mode)
                pack = T.pack([("open_payment", o), ("closed_payment", hop)], {"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk})
            except (T.AP2.Ap2EvidenceError, TypeError, AttributeError, KeyError):
                return
            m = {"profile": B.am.PROFILE, "pack": pack, "chain": chain}
            b = B.body(m)
            self.say([m], responses=[(b, B.sign(b).encode())], more=self.BOTH + ["--budget-unit", "major"])
        for mode in ("sd_hash", "issuer_jwt_hash", "both", "sd_hash_wrong", "issuer_jwt_hash_wrong", "none"):
            ask(opened, closed, mode)
        ask(dict(opened, constraints=[RANGE, payees]), closed)
        for doc, side in ((closed, 0), (opened, 1)):
            for path in every(doc):
                for v in (None, 0, -1, 1, True, "", "x", [], {}, "DROP", "ADD"):
                    d = copy.deepcopy(doc)
                    at = functools.reduce(lambda x, k: x[k], path[:-1], d)
                    if v == "ADD" and isinstance(at, dict):
                        at["%sx" % path[-1]] = 1
                    elif v == "DROP":
                        del at[path[-1]]
                    else:
                        at[path[-1]] = v
                    ask(*((opened, d) if side == 0 else (d, closed)))
        self.assertGreater(len(self.asked), 300)
        ours = self.same(unread="any")
        self.assertEqual(ours[0][0], 2)                # the control: read by both, a budget without the other payments
        self.assertEqual({rc for rc, _ in ours}, {1, 2, 64})

    def test_a_statement_changed_anywhere(self):
        """Bytes put in, taken out and moved: the same code of refusal, or the same reading."""
        m, r = B.mandate(), random.Random(2750)
        e = B.end_to_end(m)
        base = [B.camt([B.entry(e), B.entry(e, side="CRDT", tx="<RtrInf/>")]), B.camt([B.entry(e)], "054", page="<NtfctnPgntn><PgNb>1</PgNb><LastPgInd>true</LastPgInd></NtfctnPgntn>")]
        for n in range(2500):
            s = r.choice(base)
            for _ in range(r.choice((1, 1, 2))):
                i, j = r.randrange(len(s)), r.randrange(1, 30)
                k = r.randrange(5)
                s = (s[:i] + r.choice(PIECES) + s[i:] if k < 2 else s[:i] + s[i + j:] if k == 2 else s[:i] + s[i:i + j] * 2 + s[i + j:] if k == 3 else s[:i] + bytes([r.randrange(32, 127)]) + s[i + 1:])
            self.say([m], [s])
        for text in ("12.50", "0", "00", "1e2", "-1", "+1", "1.", ".1", "1.123456", "1.001", "\u0661", "9" * 18, "9" * 19, "1 "):
            for ccy in ("EUR", "JPY", "BHD", "CLF", "XXX", "eur", "toString"):
                self.say([m], [B.camt([B.entry(e)], "054").replace(b"<Amt Ccy='EUR'>12.50", ("<Amt Ccy='%s'>%s" % (ccy, text)).encode())])
        for day in ("2026-02-29", "2028-02-29", "2026-13-01", "0000-01-01", "0001-01-01", "9999-12-31", "2026-12-29+14:00", "2026-12-29+14:59", "2026-12-29-15:00", "2026-12-29Z", "2026-12-29T10:00:00", "2026-12-29 ", "2026-1-1"):
            self.say([m], [B.camt([B.entry(e, day=day)])])
        for _, line in self.same():
            self.assertNotIn(B.PAYEE, line)

    def test_every_currency(self):
        ccys = sorted(ab.apc_mandate.ISO4217_EXPONENT)
        m = B.mandate()
        for c in ccys:
            for text in ("1.1", "1.11", "1.111", "1.1111", "1.11111"):
                self.say([m], [B.camt([B.entry(B.end_to_end(m), amount=text, ccy=c)], "054")])
        refused = sum("amount_finer_than_its_currency" in line for _, line in self.same())
        self.assertEqual(refused, sum(5 - e for e in ab.apc_mandate.ISO4217_EXPONENT.values()))

    def test_headers_bodies_and_receipts(self):
        m = B.mandate()
        raw, header = B.body(m), {}
        heads = [{}, {"x": 1}, {"crit": ab.OB_CRIT + ["b64"]}, {"crit": [ab.OB_CRIT[0]] * 3}, {"crit": "x"}, {"alg": "RS256"}, {"typ": "JWT"}, {"typ": None}, {"cty": "json"}, {"cty": None}, {"kid": "k2"}, {ab.OB + "iss": 1}, {ab.OB + "iat": True}, {ab.OB + "iat": 1.0}, {ab.OB + "iat": B.NOW + 61}, {ab.OB + "iat": 0}]
        for header in heads:
            self.say([m], responses=[(raw, B.sign(raw, header=header).encode())], more=self.BOTH)
        good = B.sign(raw).encode()
        for h in (good[:-2], good + b"=", good.replace(b"..", b".x."), b"", b"\xff", good + b"\r\n", b"\t" + good, good[:-1] + b"_"):
            self.say([m], responses=[(raw, h)], more=self.BOTH)
        self.say([m], responses=[(raw, good)])
        base = json.loads(raw)

        def every(v, path=()):
            for k in list(v):
                yield path + (k,)
                if isinstance(v[k], dict):
                    yield from every(v[k], path + (k,))
        for path in every(base):
            for v in (None, 7, 1.5, True, [], {}, "", "x", "99.00", B.ELSE, "DROP", "ADD"):
                d = json.loads(raw)
                at = functools.reduce(lambda x, k: x[k], path[:-1], d)
                at[path[-1] + "x" if v == "ADD" else path[-1]] = v
                if v == "DROP":
                    del at[path[-1]]
                b = json.dumps(d).encode()
                self.say([m], responses=[(b, B.sign(b).encode())], more=self.BOTH)
        for b in (b"", b"[]", b"{}", b'{"Data":{},"Data":{}}', raw + b" ", b"\xef\xbb\xbf" + raw, b"[" * 100 + b"]" * 100, b"\xff"):
            self.say([m], responses=[(b, B.sign(b).encode())], more=self.BOTH)
        for kw in ({}, {"iss": None}, {"iss": ""}, {"iat": True}, {"iat": 10 ** 30}, {"iat": -1}, {"status": "Done"}, {"status": 1}, {"psp_confirmation_id": ""}, {"error": None}, {"error": "x"}, {"reference": 1}, {"payment_id": None}, {"more": {}},
                   {"status": "Error"}, {"status": "Error", "error": "e", "error_description": "d"}, {"header": {"crit": []}}, {"header": {"alg": "ES384"}}, {"header": {"kid": 1}}, {"key": T.AGENT}):
            self.say([m], receipts=[B.receipt(m, **kw)], more=self.BOTH)
        for raw in (b"", b"a.b", b"a.b.c", b"\xff", B.receipt(m) + b"\n", B.receipt(m) + b"=", B.receipt(m)[:-1]):
            self.say([m], receipts=[raw], more=self.BOTH)
        self.assertEqual({rc for rc, _ in self.same()}, {0, 1, 2})

    def test_usage(self):
        m, f = self.file(B.mandate()), self.file(b"x")
        u = ["--user-key", self.user]
        b, one = B.body(B.mandate()), ["--bank-key", self.bank, *BANK_ARGS]
        self.asked = [[], u, [m], u + u + [m], u + ["--bank-iss", "", m], u + ["--statement", f, "--statement", f, m], u + ["--state", f, m], u + ["--budget-unit", "cents", m], u + ["--budget-unit"], u + [f], u + ["none"], u + [m, m], u + ["--bank-key", self.user, m], ["--user-key", self.bank, m],
                      ["--user-key", self.proc, m], u + ["--response", f, m], u + ["--receipt-key", self.bank, m], u + ["--statement", "none", m], u + [self.dir]]
        self.assertEqual({rc for rc, _ in self.same()}, {64})
        self.asked = [u + one[:i] + one[i + 2:] + ["--response", self.file(b), self.file(B.sign(b).encode()), m] for i in (0, 2, 4)]       # each of the three left out alone
        self.assertEqual({(rc, json.loads(line)["verdict"], json.loads(line)["reason"]) for rc, line in self.same()}, {(2, "not_established", "refused:response_1:the_key_of_the_bank_is_not_given")})

    def test_keys_and_times_at_their_edges(self):
        m, raw = B.mandate(), B.body(B.mandate())
        doc = ["--response", self.file(raw), self.file(B.sign(raw).encode())]
        n = lambda size, first=128, last=1: T.b64u(bytes([first]) + bytes(size - 2) + bytes([last]))         # noqa: E731
        for change in ({"n": n(256)}, {"n": n(1024)}, {"n": n(255)}, {"n": n(1025)}, {"n": n(256, 127)}, {"n": n(256, 128, 2)}, {"n": B.BANK["n"] + "="}, {"n": ""}, {"kty": "EC"}, {"e": "Aw"}, {"kid": ""}, {"kid": 1}, {"alg": "PS256", "use": "sig", "key_ops": ["verify"]},
                       {"alg": "RS256"}, {"use": "enc"}, {"d": "AA"}, {"x5c": []}):
            self.asked.append(["--user-key", self.user, "--bank-key", self.file(dict(B.BANK, **change)), *BANK_ARGS, *doc, self.file(m)])
        for change in ({"d": "AA"}, {"crv": "P-384"}, {"kty": "OKP"}, {"alg": "ES256"}, {"alg": "ES384"}, {"x": T.b64u(b"\x01" * 32)}, {"x": ""}):
            self.asked.append(["--user-key", self.file(dict(T.USER.jwk, **change)), "--statement", self.file(B.camt([B.entry(B.end_to_end(m))])), self.file(m)])
        # a booking at each side of the first second of the mandate, by how the bank writes the time: of any zone, of one zone, of a day
        for zone, last in (("", 12 * 3600), ("Z", 0), ("+14:00", -14 * 3600), ("-01:59", 7140)):
            for d in (-1, 0, 1):
                start = T.NOW // 86400 * 86400 + 86400
                late = B.mandate(open_kw={"nbf": start + last + d})
                self.say([late], [B.camt([B.entry(B.end_to_end(late)).replace("<Dt>%s</Dt>" % B.DAY, "<DtTm>%s%s</DtTm>" % (B.iso(start)[:19], zone))])])
        for least in (1249, 1250, 1251):
            self.say([B.mandate(cons=[dict(RANGE, min=least)])], [B.camt([])], [(raw, B.sign(raw).encode())], more=self.BOTH)
        ours = self.same()
        self.assertEqual({rc for rc, _ in ours}, {1, 2, 64})
        self.assertEqual(["paid_before_the_mandate" in line for _, line in ours[24:36]], [False, False, True] * 4)

    def test_a_mandate_it_does_not_read_is_never_decided(self):
        """Where Python reads more, JavaScript says nothing: exit 64, no line. Where the mandate is not sound, neither decides."""
        good = B.mandate()
        cut = dict(good, chain=good["chain"][:-20] + "A" * 10 + good["chain"][-10:])
        other = dict(good, chain=B.mandate()["chain"])
        cases = [B.mandate(listed={"iat": T.NOW}), B.mandate(cons=[RANGE, {"type": "payment.new_rule", "x": 1}]), B.mandate(cons=[RANGE, {"type": "payment.execution_date", "not_before": "2026-01-01"}]), cut, other, dict(good, profile="x"), dict(good, x=1), {}, []]
        for m in cases:
            self.asked.append(["--user-key", self.user, self.file(m)])
        r = subprocess.run([NODE, BATCH], input=json.dumps([["bank", a, B.NOW] for a in self.asked]), capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(json.loads(r.stdout), [[64, ""]] * len(cases))
        self.assertEqual([python(a)[0] for a in self.asked], [2, 2, 2] + [64] * 6)

    def test_the_program_alone(self):
        m = B.mandate()
        self.say([m], [B.camt([B.entry(B.end_to_end(m))] * 1)])
        r = subprocess.run([NODE, READER, *self.asked[0]], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual([r.returncode, r.stdout, r.stderr], [*python(self.asked[0]), ""])
        r = subprocess.run([NODE, READER, "--help"], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual((r.returncode, "apc_bank.mjs" in r.stdout, r.stdout.isascii()), (0, True, True))
        r = subprocess.run([NODE, READER, B.PAYER], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual((r.returncode, r.stdout, B.PAYER in r.stderr), (64, "", False))


if __name__ == "__main__":
    unittest.main()
