"""SPEC 32.50: bank transfers and card receipts against an AP2 mandate (apc_bank.py). Synthetic test data. Invented; no real person, account or card.
The IBANs begin with ZZ, a code ISO 3166-1 leaves to its users and gives to no country; the keys are made at each run."""
import contextlib
import copy
import io
import itertools
import json
import os
import random
import re
import tempfile
import unittest
from unittest import mock

from tests import test_guard as G
from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import apc_bank as ab
import apc_mandate as am

LABEL = "Synthetic test data. Invented; no real person, account or card."
PAYER, PAYEE, ELSE = "ZZ11TESTPAYER00000001", "ZZ22TESTPAYEE00000002", "ZZ33TESTOTHER00000003"
def gb(sort, number, code="TEST", check=None):
    """An invented IBAN of the form of the United Kingdom (Pay.UK, Format of the IBAN issued in the UK, October 2018)."""
    text = code + sort + number
    digits = "".join(str(int(c, 36)) for c in text + "GB00")
    return "GB%02d" % ((98 - int(digits) % 97) if check is None else check) + text


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
BANK = {"kty": "RSA", "e": "AQAB", "n": T.b64u(RSA.public_key().public_numbers().n.to_bytes(256, "big")), "kid": "bank-test-1"}
NOW = T.NOW + 7200
DAY = ab.datetime.datetime.fromtimestamp(T.NOW + 86400, ab.datetime.timezone.utc).strftime("%Y-%m-%d")


def iso(t):
    return ab.datetime.datetime.fromtimestamp(t, ab.datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def mandate(cents=1250, cons=None, open_kw=None, currency="EUR", o=None, instrument=None, listed=None, extra=(), **kw):
    inst = dict({"id": "payto://iban/" + PAYER, "type": "bank_account", "payee_address": "payto://iban/" + PAYEE}, **(instrument or {}))
    inst = {k: v for k, v in inst.items() if v is not None}
    cons = [{"type": "payment.amount_range", "currency": currency, "max": 5000}] if cons is None else cons
    o = o or (T.issue if listed is None else G.names_a_list)(T.open_content(cons, **dict({"exp": T.NOW + 30 * 86400}, **(open_kw or {}))))
    hop, chain = T.present(o, T.closed_content(cents, payment_amount={"amount": cents, "currency": currency}, payment_instrument=inst, **kw), nonce=os.urandom(4).hex())
    pack = G.sealed_pack(o, hop, **listed) if listed else T.pack([("open_payment", o), ("closed_payment", hop), *extra], dict({"open_payment": T.USER.jwk, "closed_payment": T.AGENT.jwk}, **{n: T.USER.jwk for n, _ in extra}), None)
    return {"profile": am.PROFILE, "pack": pack, "chain": chain}


def end_to_end(m):
    return "AP2" + ab.hashlib.sha256(m["chain"].encode()).hexdigest()[:28].upper()


def entry(e2e="NOTPROVIDED", amount="12.50", ccy="EUR", side="DBIT", ref=None, state="BOOK", day=DAY, payee=PAYEE, more="", tx="", entry_amount=None, rvsl=""):
    ref = "BANKREF%d" % next(COUNT) if ref is None else ref
    return ("<Ntry><Amt Ccy='%s'>%s</Amt><CdtDbtInd>%s</CdtDbtInd>%s<Sts><Cd>%s</Cd></Sts><BookgDt><Dt>%s</Dt></BookgDt><BkTxCd/>%s<NtryDtls><TxDtls><Refs>%s<EndToEndId>%s</EndToEndId></Refs>"
            "<Amt Ccy='%s'>%s</Amt><CdtDbtInd>%s</CdtDbtInd>%s%s</TxDtls></NtryDtls></Ntry>") % (
        ccy, entry_amount or amount, side, rvsl, state, day, more, "<AcctSvcrRef>%s</AcctSvcrRef>" % ref if ref else "", e2e, ccy, amount, side,
        "<RltdPties><Cdtr><Pty><Nm>TEST PAYEE</Nm></Pty></Cdtr><CdtrAcct><Id><IBAN>%s</IBAN></Id></CdtrAcct></RltdPties>" % payee if payee else "", tx)


COUNT = itertools.count()


def camt(entries, kind="053", account=PAYER, opening=100000, closing=None, head="", ns=None, page=""):
    top, one = ab.KINDS[kind][:2]
    total = opening
    for e in entries:
        if "<Cd>BOOK</Cd></Sts>" in e:
            total += int(re.search(r">([0-9.]+)</Amt>", e)[1].replace(".", "")) * (-1 if "<CdtDbtInd>DBIT" in e else 1)
    closing = total if closing is None else closing
    bal = "".join("<Bal><Tp><CdOrPrtry><Cd>%s</Cd></CdOrPrtry></Tp><Amt Ccy='EUR'>%d.%02d</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt/></Bal>" % (c, v // 100, v % 100) for c, v in (("OPBD", opening), ("CLBD", closing)))
    return ("<?xml version='1.0' encoding='UTF-8'?>%s<!-- %s --><Document xmlns='%s'><%s><GrpHdr><MsgId>TEST%d</MsgId></GrpHdr><%s><Id>1</Id>%s<Acct><Id><IBAN>%s</IBAN></Id><Nm>TEST PAYER</Nm></Acct>%s%s</%s></%s></Document>"
            % (head, LABEL, ns or ab.NS % kind, top, next(COUNT), one, page, account, bal if kind == "053" else "", "".join(entries), one, top)).encode()


def scheme(account):
    return "UK.OBIE.IBAN" if account[:1].isalpha() else "UK.OBIE.SortCodeAccountNumber"


def body(m, amount="12.50", ccy="EUR", status="ACSC", ident=None, payer=PAYER, payee=PAYEE, created=None, e2e=None, **kw):
    created = T.NOW + 60 if created is None else created
    d = {"DomesticPaymentId": ident or "test-%d" % next(COUNT), "ConsentId": "c", "CreationDateTime": iso(created), "Status": status, "StatusUpdateDateTime": iso(created + 5),
         "Initiation": {"InstructionIdentification": "i", "EndToEndIdentification": e2e or end_to_end(m), "InstructedAmount": {"Amount": amount, "Currency": ccy},
                        "DebtorAccount": {"SchemeName": scheme(payer), "Identification": payer, "Name": "TEST PAYER"}, "SupplementaryData": {"note": LABEL},
                        "CreditorAccount": {"SchemeName": scheme(payee), "Identification": payee, "Name": "TEST PAYEE"}}}
    d.update(kw)
    return json.dumps({"Data": d, "Links": {"Self": "https://bank.example/1"}, "Meta": {}}).encode()


def sign(raw, header=None, drop=(), key=RSA):
    h = dict({"typ": "JOSE", "cty": "application/json", "alg": "PS256", "kid": BANK["kid"], ab.OB + "iat": T.NOW + 70, ab.OB + "iss": "0015800000testorg", ab.OB + "tan": "openbanking.example", "crit": ab.OB_CRIT}, **(header or {}))
    h = T.b64u(json.dumps({k: v for k, v in h.items() if k not in drop}).encode())
    s = key.sign((h + "." + T.b64u(raw)).encode(), padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    return h + ".." + T.b64u(s)


def signed(raw, **kw):
    return ab.read_response(raw, sign(raw, **kw), BANK, "0015800000testorg", "openbanking.example", NOW)


def receipt(m, key=T.OTHER, header=None, **kw):
    c = {"status": "Success", "iss": "https://processor.example", "iat": T.NOW + 90, "reference": ab.apc_ap2.sha_b64u(m["chain"].split("~~")[-1]), "payment_id": "p1", "psp_confirmation_id": "s1", "network_confirmation_id": "n1"}
    c.update(kw)
    return key.jws(dict({"alg": "ES256"}, **(header or {})), {k: v for k, v in c.items() if v is not None}).encode()


def ask(ms, statements=(), responses=(), receipts=(), **kw):
    return ab.judge([ab.read_mandate(m, T.USER.jwk) for m in ms], [ab.read_statement(s) for s in statements], [signed(r) for r in responses], [ab.read_receipt(r, T.OTHER.jwk) for r in receipts], **kw)


def first_reason(r):
    """The first reason, with the verdict that goes with it: never one without the other."""
    want = "payment_within_the_mandate" if "reason" not in r else "mandate_exceeded" if r["reason"] in ab.BREACHES else "not_established"
    if r["verdict"] != want:
        raise AssertionError(r)
    return r.get("reason")


class Bank(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = mandate()
        cls.e2e = end_to_end(cls.m)

    def refused(self, code, f, *a, **k):
        with self.assertRaises(ab.Refused) as c:
            f(*a, **k)
        self.assertEqual(str(c.exception), code)

    def test_a_signed_and_settled_payment_is_the_only_exit_0(self):
        r = ask([self.m], responses=[body(self.m)])
        self.assertEqual((r["verdict"], r["also"], r["total"], r["by_payment"][0]["evidence"]), ("payment_within_the_mandate", [], 1250, ab.SIGNED), r)
        same = camt([entry(self.e2e)])
        r = ask([self.m], [same])
        self.assertEqual((r["verdict"], r["reason"], r["also"], r["by_payment"][0]["evidence"]), ("not_established", "the_statement_is_not_signed", [], ab.STATED), r)
        r = ask([self.m], [same], [body(self.m)])          # one payment, two documents
        self.assertEqual((r["verdict"], r["total"], r["by_payment"][0]["evidence"]), ("payment_within_the_mandate", 1250, ab.SIGNED), r)
        self.assertEqual(first_reason(ask([self.m])), "no_document_shows_the_payment")

    def test_accepted_is_not_settled(self):
        for s, what in ab.OB_STATUS.items():
            r = ask([self.m], responses=[body(self.m, status=s)])
            want = {"settled": ("payment_within_the_mandate", None, 0), "refused": ("not_established", "no_payment_is_shown", 0)}.get(what, ("not_established", "an_accepted_payment_is_not_settled", 1250))
            self.assertEqual((r["verdict"], r.get("reason"), r["held"]), want, s)
        self.assertEqual({s for s, w in ab.OB_STATUS.items() if w == "settled"}, {"ACSC", "ACCC"})
        self.refused("code_not_known:Status", signed, body(self.m, status="AcceptedSettlementCompleted"))
        r = ask([self.m], responses=[body(self.m, ident="a", status="ACSP"), body(self.m, ident="a")])
        self.assertEqual(r["verdict"], "payment_within_the_mandate", r)
        r = ask([self.m], [camt([entry(self.e2e, state="PDNG")], "054")])
        self.assertEqual((first_reason(r), r["held"], r["total"]), ("an_accepted_payment_is_not_settled", 1250, 0))

    BROKEN = (("amount_over_the_mandate", {"amount": "12.51"}), ("another_payee", {"payee": ELSE}), ("another_currency", {"ccy": "USD"}))

    def test_a_breach_is_told_by_either_document_and_with_its_level(self):
        for why, kw in self.BROKEN:
            r = ask([self.m], responses=[body(self.m, **kw)])
            self.assertEqual((r["verdict"], r["breaches"]), ("mandate_exceeded", [{"breach": why, "evidence": ab.SIGNED}]), r)
            tx = "<AmtDtls><InstdAmt><Amt Ccy='USD'>12.50</Amt></InstdAmt></AmtDtls>" if "ccy" in kw else ""
            r = ask([self.m], [camt([entry(self.e2e, tx=tx, **kw)], "054")])
            self.assertEqual((r["verdict"], r["breaches"]), ("mandate_exceeded", [{"breach": why, "evidence": ab.STATED}]), r)
        r = ask([self.m], responses=[body(self.m, payer=ELSE)])
        self.assertEqual(first_reason(r), "another_payer_account")
        self.assertEqual(first_reason(ask([self.m], [camt([entry(self.e2e)], account=ELSE)])), "another_payer_account")
        big = mandate(6000)
        self.assertEqual(first_reason(ask([big], responses=[body(big, "60.00")])), "a_term_of_the_mandate_is_broken")

    def test_twice(self):
        two = [entry(self.e2e), entry(self.e2e)]
        r = ask([self.m], [camt(two)])
        self.assertEqual((first_reason(r), r["total"]), ("paid_twice", 2500), r)
        self.assertEqual(ask([self.m], responses=[body(self.m), body(self.m)])["breaches"], [{"breach": "paid_twice", "evidence": ab.SIGNED}])
        e = entry(self.e2e)                                                             # one booking told by a statement and by a notification
        self.assertEqual(first_reason(ask([self.m], [camt([e]), camt([e], "054")])), "the_statement_is_not_signed")
        a, b = entry(self.e2e, ref="A"), entry(self.e2e, ref="A", amount="99.00")
        self.assertIn("the_documents_disagree", ask([self.m], [camt([a]), camt([b], "054")])["also"] + [first_reason(ask([self.m], [camt([a]), camt([b], "054")]))])
        self.assertEqual(ask([self.m], [camt([a]), camt([b], "054")])["verdict"], "not_established")
        r = ask([self.m], [camt([entry(self.e2e, ref="")]), camt([entry(self.e2e, ref="")], "054")])
        self.assertEqual((r["verdict"], r["total"]), ("not_established", 1250))
        self.assertIn("two_movements_cannot_be_told_apart", [r["reason"], *r["also"]])
        r = ask([self.m], [camt([entry(self.e2e, ref="A"), entry(self.e2e, ref="A")])])
        self.assertIn("one_bank_reference_on_two_movements", [r["reason"], *r["also"]])
        self.assertEqual(r["verdict"], "not_established")

    def test_a_return_of_a_part_hides_no_payment(self):
        """before: two payments and a return of 0.01 were `not_established`, and the mandate could be used again (SPEC 32.50 (g))"""
        part = lambda amount: entry(self.e2e, amount, side="CRDT", tx="<RtrInf/>")      # noqa: E731
        for kw, proof in ((dict(responses=[body(self.m), body(self.m)], statements=[camt([part("0.01")])]), ab.SIGNED), (dict(statements=[camt([entry(self.e2e), entry(self.e2e), part("12.49")])]), ab.STATED)):
            r = ask([self.m], **kw)
            self.assertEqual((r["verdict"], r["reason"], [(b["breach"], b["evidence"]) for b in r["breaches"]]), ("mandate_exceeded", "paid_twice", [("paid_twice", proof)]))
        r = ask([self.m], responses=[body(self.m)], statements=[camt([part("0.01")])])
        self.assertEqual((r["verdict"], r["reason"], r["net"], r["by_payment"][0]["state"]), ("not_established", "a_payment_came_back", 1249, "paid"))
        r = ask([self.m], responses=[body(self.m), body(self.m)], statements=[camt([part("12.49"), part("0.01")])])     # the whole of one, in two parts
        self.assertEqual((r["verdict"], r["reason"], r["net"]), ("not_established", "paid_again_after_a_return", 1250))

    def test_what_came_back(self):
        back = [entry(self.e2e, side="CRDT", tx="<RtrInf/>"), entry(self.e2e, side="CRDT", rvsl="<RvslInd>true</RvslInd>")]
        for b in back:
            r = ask([self.m], [camt([entry(self.e2e), b])])
            self.assertEqual((r["verdict"], r["reason"], r["total"], r["net"]), ("not_established", "a_payment_came_back", 1250, 0), r)
            r = ask([self.m], [camt([entry(self.e2e), b, entry(self.e2e)])])
            self.assertEqual((r["verdict"], r["reason"], r["net"]), ("not_established", "paid_again_after_a_return", 1250), r)
            r = ask([self.m], [camt([entry(self.e2e), b, entry(self.e2e), entry(self.e2e)])])
            self.assertEqual(first_reason(r), "paid_twice")
            self.assertEqual(first_reason(ask([self.m], [camt([b])])), "a_return_without_its_payment")
        r = ask([self.m], [camt([entry(self.e2e, rvsl="<RvslInd>true</RvslInd>")])])     # DBIT and true: a credit taken back, not a payment
        self.assertEqual((first_reason(r), r["total"]), ("no_document_shows_the_payment", 0))
        self.assertIn("a_credit_names_the_mandate", ask([self.m], [camt([entry(self.e2e, side="CRDT")])])["by_payment"][0]["reasons"])

    def test_the_whole_open_mandate(self):
        cons = [{"type": "payment.amount_range", "currency": "EUR", "max": 5000}, {"type": "payment.budget", "currency": "EUR", "max": 30},
                {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 2}]
        o = T.issue(T.open_content(cons, exp=T.NOW + 30 * 86400))
        ms = [mandate(1250, o=o) for _ in range(3)]
        r = ask(ms[:2], responses=[body(m) for m in ms[:2]])
        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("not_established", "budget_unit_ambiguous", ["other_payments_of_the_mandate_are_not_shown"]), r)
        r = ask(ms, responses=[body(m) for m in ms], budget_unit="major")
        self.assertEqual([b["breach"] for b in r["breaches"]], ["max_occurrences", "budget"], r)
        r = ask(ms, [camt([entry(end_to_end(ms[2]))])], [body(m) for m in ms[:2]])
        self.assertEqual({b["evidence"] for b in r["breaches"]}, {ab.STATED})            # the weakest of what makes the count
        o = T.issue(T.open_content(cons[:1], exp=T.NOW + 86400))
        ms = [mandate(o=o), mandate(o=o)]
        self.assertEqual(ask(ms, responses=[body(m) for m in ms])["breaches"], [{"breach": "used_more_than_once", "evidence": ab.SIGNED}])
        self.assertEqual(ask(ms, responses=[body(ms[0]), body(ms[1], status="RJCT")])["verdict"], "payment_within_the_mandate")
        self.assertEqual(first_reason(ask(ms, responses=[body(ms[0])])), "no_document_shows_the_payment")
        back = entry(end_to_end(ms[0]), side="CRDT", tx="<RtrInf/>")
        r = ask(ms, [camt([entry(end_to_end(ms[0])), back, entry(end_to_end(ms[1]))])])
        self.assertIn("over_unless_a_return_counts", r["also"])
        self.assertEqual(r["verdict"], "not_established")
        r = ask([self.m], [camt([entry(self.e2e), entry()])])
        self.assertEqual((r["movements_of_no_mandate_given"], "movements_of_no_mandate_given" in r["also"]), (1, True))
        with self.assertRaises(ValueError):
            ask([self.m, mandate()])
        with self.assertRaises(ValueError):
            ask([self.m, self.m])

    def test_what_the_mandate_does_not_say(self):
        for inst, why in (({"payee_address": None}, "the_mandate_names_no_payee_account"), ({"id": "card-1"}, "the_mandate_names_no_payer_account"), ({"payee_address": PAYEE}, "the_mandate_names_no_payee_account")):
            m = mandate(instrument=inst)
            r = ask([m], responses=[body(m)])
            self.assertEqual((r["verdict"], r["reason"]), ("not_established", why))
        self.assertEqual(first_reason(ask([self.m], [camt([entry(self.e2e, payee=None)])])), "the_payee_account_is_not_shown")
        m = mandate(transaction_id="ORDER-7")
        self.assertEqual(ask([m], responses=[body(m, e2e="ORDER-7")])["verdict"], "payment_within_the_mandate")
        self.assertEqual(first_reason(ask([m], responses=[body(m, e2e="ORDER-8")])), "a_response_is_of_no_mandate_given")
        o = T.issue(T.open_content([{"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"}, {"type": "payment.amount_range", "currency": "EUR", "max": 5000}, {"type": "payment.budget", "currency": "EUR", "max": 5000}]))
        two = [mandate(o=o, transaction_id="ORDER-7"), mandate(o=o, transaction_id="ORDER-7")]
        r = ask(two, responses=[body(two[0], e2e="ORDER-7")])
        self.assertEqual(first_reason(r), "one_reference_two_mandates")
        m = mandate(cons=[])
        self.assertEqual(first_reason(ask([m], responses=[body(m)])), "mandate_without_an_amount_limit")
        m = mandate(transaction_id="NOTPROVIDED")
        self.assertEqual(first_reason(ask([m], [camt([entry()])])), "no_document_shows_the_payment")

    def test_times_and_a_stop(self):
        for created, want in ((T.NOW + 30 * 86400 + 61, "paid_after_the_mandate"), (T.NOW + 30 * 86400 + 60, "the_clocks_can_differ"), (T.NOW + 30 * 86400, None)):
            raw = body(self.m, created=created)
            r = ab.judge([ab.read_mandate(self.m, T.USER.jwk)], responses=[ab.read_response(raw, sign(raw, header={ab.OB + "iat": created}), BANK, "0015800000testorg", "openbanking.example", created)])
            self.assertEqual(first_reason(r), want)
        m = mandate(open_kw={"nbf": T.NOW + 86400 * 9})
        self.assertEqual(first_reason(ask([m], responses=[body(m)])), "paid_before_the_mandate")
        early, late = (iso(T.NOW + n * 86400)[:10] for n in (0, 40))
        self.assertEqual(ask([m], [camt([entry(end_to_end(m), day=early)])])["breaches"], [{"breach": "paid_before_the_mandate", "evidence": ab.STATED}])
        self.assertEqual(first_reason(ask([self.m], [camt([entry(self.e2e, day=late)])])), "the_order_is_not_shown_in_time")
        for listed, key, want in (({"iat": T.NOW}, T.OTHER.jwk, None), ({"iat": T.NOW}, None, "mandate_status_key_not_given"), ({"iat": T.NOW - 1, "value": 1}, T.OTHER.jwk, "paid_after_the_revocation"),
                                  ({"iat": T.NOW, "value": 1}, T.OTHER.jwk, "mandate_status_invalid"), ({}, T.OTHER.jwk, "mandate_status_not_captured")):
            m = mandate(listed=listed)
            self.assertEqual(ask([m], responses=[body(m)], status_key=key, status_max_age=300).get("reason"), want, listed)
        m = mandate(listed={"iat": T.NOW - 1, "value": 1})
        self.assertEqual(ask([m], [camt([entry(end_to_end(m))])], status_key=T.OTHER.jwk, status_max_age=10 ** 8)["verdict"], "not_established")       # a booking does not date the order

    def test_a_card_receipt_never_closes_the_amount(self):
        r = ask([self.m], receipts=[receipt(self.m)])
        self.assertEqual((r["verdict"], r["reason"], r["held"], r["total"], r["by_payment"][0]["evidence"]), ("not_established", "the_receipt_has_no_amount", 1250, 0, ab.RECEIPT), r)
        self.assertEqual(first_reason(ask([self.m], receipts=[receipt(self.m, status="Error", error="e", error_description="d")])), "no_payment_is_shown")
        self.assertEqual(ask([self.m], receipts=[receipt(self.m), receipt(self.m, payment_id="p2")])["breaches"], [{"breach": "paid_twice", "evidence": ab.RECEIPT}])
        big = mandate(6000)
        self.assertEqual(ask([big], receipts=[receipt(big)])["breaches"], [{"breach": "a_term_of_the_mandate_is_broken", "evidence": ab.RECEIPT}])
        self.assertEqual(first_reason(ask([self.m], receipts=[receipt(big)])), "a_receipt_is_of_no_mandate_given")
        r = ask([self.m], responses=[body(self.m)], receipts=[receipt(self.m, status="Error", error="e", error_description="d")])
        self.assertEqual(first_reason(r), "the_documents_disagree")
        for raw, code in ((receipt(self.m, key=T.AGENT), "the_signature_does_not_verify"), (receipt(self.m, header={"crit": ["x"]}), "receipt_header_not_known"), (receipt(self.m, header={"alg": "none"}), "receipt_header_not_known"),
                          (receipt(self.m, psp_confirmation_id=None), "receipt_outside_its_schema"), (receipt(self.m, iat=1.5), "receipt_outside_its_schema"), (receipt(self.m, status="Done"), "receipt_outside_its_schema"),
                          (receipt(self.m, error="x"), "receipt_outside_its_schema"), (receipt(self.m, status="Error"), "receipt_outside_its_schema"), (b"a.b", "receipt_malformed"), (b"\xff", "receipt_malformed")):
            self.refused(code, ab.read_receipt, raw, T.OTHER.jwk)
        self.refused("the_key_of_the_receipt_is_not_given", ab.read_receipt, receipt(self.m), None)

    def test_pairs_a_breach_shown_wins_over_what_is_missing(self):
        """Every breach beside every gap: exit 1, with the breach first and the gap named."""
        m, e = self.m, self.e2e
        breaches = {"amount_over_the_mandate": lambda: [camt([entry(e, amount="12.51")])], "another_payee": lambda: [camt([entry(e, payee=ELSE)])], "paid_twice": lambda: [camt([entry(e), entry(e)])]}
        gaps = {"the_statement_is_not_signed": {}, "movements_of_no_mandate_given": {"statements": [camt([entry()], "054")]}, "a_response_is_of_no_mandate_given": {"responses": [body(m, e2e="OTHER")]},
                "a_receipt_is_of_no_mandate_given": {"receipts": [receipt(mandate())]}, "refused:statement_9:xml_malformed": {"refused": ["refused:statement_9:xml_malformed"]},
                "no_opening_and_closing_balance": {"statements": [camt([]).replace(b"OPBD", b"XXXX")]}, "the_movements_do_not_give_the_balance": {"statements": [camt([entry()], closing=5)]},
                "a_document_is_a_part": {"statements": [camt([], "054", page="<NtfctnPgntn><PgNb>1</PgNb><LastPgInd>false</LastPgInd></NtfctnPgntn>")]}, "the_documents_disagree": {"receipts": [receipt(m, status="Error", error="e", error_description="d")]}}
        for (b, f), (g, kw) in itertools.product(breaches.items(), gaps.items()):
            with self.subTest(b=b, g=g):
                kw = dict(kw)
                r = ask([m], f() + kw.pop("statements", []), **kw)
                self.assertEqual((r["verdict"], r["reason"]), ("mandate_exceeded", b), r)
                self.assertIn(g, r["also"])
        for (b1, f1), (b2, f2) in itertools.combinations(breaches.items(), 2):          # two breaches at once
            self.assertEqual({x["breach"] for x in ask([m], f1() + f2())["breaches"]} >= {b1, b2}, True, (b1, b2))

    def test_the_signed_word_is_counted_when_the_two_differ(self):
        r = ask([self.m], [camt([entry(self.e2e, amount="99.00")])], [body(self.m)])
        self.assertEqual((r["verdict"], r["reason"], r["total"]), ("not_established", "the_documents_disagree", 1250), r)
        r = ask([self.m], [camt([entry(self.e2e, payee=ELSE)])], [body(self.m)])
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "the_documents_disagree"), r)

    def test_the_reference_is_whole_where_a_scheme_carries_31_characters(self):
        own = [r for r in ab.read_mandate(self.m, T.USER.jwk)["refs"] if r.startswith("AP2")]
        self.assertEqual([len(r) for r in own], [31])
        self.assertEqual(ask([self.m], [camt([entry(own[0][:31], amount="99.00")])])["breaches"], [{"breach": "amount_over_the_mandate", "evidence": ab.STATED}])
        for n, long in ((31, False), (32, True), (35, True), (36, False)):      # of 36 it is no reference at all
            m = mandate(transaction_id="t" * n)
            self.assertEqual("a_transaction_id_is_longer_than_31_characters" in ask([m], responses=[body(m)])["notices"], long, n)
        o = T.issue(T.open_content([{"type": "payment.amount_range", "currency": "EUR", "max": 5000}]))
        self.assertEqual(ask([mandate(o=o), mandate(o=o, transaction_id="t" * 32)])["notices"], ["a_transaction_id_is_longer_than_31_characters"])          # one of two is enough

    def test_accounts_of_the_united_kingdom(self):
        """Every form of the mandate's account beside every form the bank can show: a breach only between two account numbers that differ."""
        self.assertEqual(gb("309617", "00709943", "LOYD"), "GB19LOYD30961700709943")      # the example of the Pay.UK standard
        self.assertEqual(ab.uk(gb("000001", "00000002", "AZZZ")), "00000100000002")              # the letters to the last of them
        sort, number = "000001", "00000002"
        good = gb(sort, number)
        named = {"good": good, "wrong_check": gb(sort, number, check=0), "letters": gb("00000A", number), "long": gb(sort, number + "0"), "elsewhere": "ZZ22TEST" + sort + number}
        shown = {"same": sort + number, "other_sort": "000009" + number, "other_number": sort + "00000009", "both": "00000900000009"}
        for (name, mine), (form, theirs), who in itertools.product(named.items(), shown.items(), ("payee", "payer")):
            with self.subTest(name=name, form=form, who=who):
                m = mandate(instrument={"payee_address" if who == "payee" else "id": "payto://iban/" + mine})
                r = ask([m], responses=[body(m, **{who: theirs})])
                want = "the_%s_account_cannot_be_compared" % who if name != "good" else {"same": None, "other_sort": "the_%s_account_has_another_sort_code" % who}.get(form, {"payee": "another_payee", "payer": "another_payer_account"}[who])
                self.assertEqual((first_reason(r), r["also"]), (want, []))
                self.assertFalse(re.search(r"%s|%s" % (theirs, mine), json.dumps(r)))
        for text in ("0000010000000", "000001000000022", "00000100000O02", "00-00-0100000002", "", "\u0661" * 14):
            raw = json.loads(body(self.m))
            raw["Data"]["Initiation"]["CreditorAccount"].update(SchemeName="UK.OBIE.SortCodeAccountNumber", Identification=text)
            self.refused("sort_code_account_malformed", signed, json.dumps(raw).encode())

    def test_the_two_forms_of_one_account_do_not_disagree(self):
        mine, theirs = gb("000001", "00000002"), gb("000001", "00000009")
        m = mandate(instrument={"payee_address": "payto://iban/" + mine})
        e = end_to_end(m)
        for written, digits, want in ((mine, "00000100000002", None), (theirs, "00000100000002", "the_documents_disagree"), (mine, "00000900000002", "the_payee_account_has_another_sort_code"), (mine, "00000100000009", "another_payee"), (ELSE, "00000100000002", "the_documents_cannot_be_compared"),
                                      (gb("000001", "00000002", "TSTB"), "00000100000002", None)):
            r = ask([m], [camt([entry(e, payee=written)])], [body(m, payee=digits)])
            self.assertEqual(first_reason(r), want, (written, digits))
            self.assertEqual("the_documents_disagree" in [r.get("reason"), *r["also"]], written == theirs or digits != "00000100000002", (written, digits))
        r = ask([m], [camt([entry(e, payee=mine)], account=ELSE)], [body(m, payee=mine)])          # the payer's account is looked at too
        self.assertEqual((r["verdict"], first_reason(r)), ("not_established", "the_documents_disagree"))
        for written, want in ((theirs, "another_payee"), (gb("000009", "00000002"), "the_payee_account_has_another_sort_code"), (gb("000001", "00000002", "TSTB"), "the_payee_account_cannot_be_compared"), (mine, "the_statement_is_not_signed")):
            self.assertEqual(first_reason(ask([m], [camt([entry(e, payee=written)])])), want)          # one rule, whichever way the bank writes the account

    def test_a_mandate_without_an_end_is_said_and_changes_nothing(self):
        no_end = "the_open_mandate_shows_no_expiry"
        for cons in ([{"type": "payment.amount_range", "currency": "EUR", "max": 5000}], []):
            m, ends = mandate(o=T.issue({k: v for k, v in T.open_content(cons).items() if k != "exp"})), mandate(cons=cons)
            for kw in ({}, {"amount": "12.51"}, {"status": "PDNG"}):
                a, b = (ask([x], responses=[body(x, ident="one", **kw)]) for x in (m, ends))
                self.assertEqual((a["notices"], b["notices"]), ([no_end], []))
                self.assertEqual([(x["verdict"], x.get("reason"), x["also"], x["breaches"]) for x in (a, b)][0], (b["verdict"], b.get("reason"), b["also"], b["breaches"]))

    def test_what_a_breach_is_not(self):
        r = ask([self.m], responses=[body(self.m, "12.51")])
        for part in ("not authorised in law", "strong customer authentication"):
            self.assertEqual(sum(part in x for x in r["does_not_show"]), 1, part)

    # -------------------------------------------------------------- the readers
    def test_xml_refused(self):
        ok = camt([entry(self.e2e)])
        ab.read_statement(ok)
        dtd = b"<!DOCTYPE Document [<!ENTITY a 'aaaaaaaaaa'><!ENTITY b '&a;&a;&a;'>]>"
        for raw, code in ((camt([], head=dtd.decode()), "xml_dtd_or_entity"), (camt([], head="<!DOCTYPE Document SYSTEM 'file:///etc/passwd'>"), "xml_dtd_or_entity"), (camt([], head="<?php x?>"), "xml_processing_instruction"),
                          (camt([], ns=(ab.NS % "053")[:-2] + "13"), "namespace_not_known"), (camt([], ns="urn:x"), "namespace_not_known"), (b"<Document/>", "namespace_not_known"), (ok.replace(b"'1.0'", b"'1.1'"), "xml_malformed"), (ok.replace(b"<BkTxCd/>", "<BkTxCd><\u00e9/></BkTxCd>".encode()), "xml_malformed"), (ok[:-3], "xml_malformed"), (b"", "xml_malformed"),
                          (ok.replace(b"UTF-8", b"ISO-8859-1"), "xml_not_utf_8"), (ok.decode().encode("utf-16"), "xml_not_utf_8"), (ok.decode().encode("utf-16-le"), "xml_not_utf_8"), (ok.replace(b"TEST PAYER", b"\xff"), "xml_not_utf_8"),
                          (ok.replace(b"<Ntry>", b"<Ntry><Zz99Secret/>"), "element_not_known:/Document/BkToCstmrStmt/Stmt/Ntry"), (ok.replace(b"<Ntry>", b"<Ntry>x"), "text_not_expected:/Document/BkToCstmrStmt/Stmt/Ntry"),
                          (ok.replace(b"<Sts>", b"<Sts a='1'>"), "attribute_not_known:/Document/BkToCstmrStmt/Stmt/Ntry/Sts"), (ok.replace(b"BOOK", b"BOOKED"), "code_not_known:Sts"), (ok.replace(b"DBIT", b"dbit"), "code_not_known:CdtDbtInd"),
                          (ok.replace(b"<BkTxCd/>", b"<BkTxCd/><BkTxCd/>"), "element_twice:/Document/BkToCstmrStmt/Stmt/Ntry/BkTxCd"), (ok.replace(b"<BkTxCd/>", b"<BkTxCd><x xmlns='urn:y'/></BkTxCd>"), "namespace_not_known"),
                          (ok.replace(b"<BkTxCd/>", b"<BkTxCd>" + b"<a>" * 40 + b"</a>" * 40 + b"</BkTxCd>"), "xml_too_deep_or_too_long"), (ok.replace(PAYEE.encode(), b"1234"), "iban_malformed"),
                          (ok.replace(DAY.encode(), b"2026-02-30"), "date_malformed"),
                          (ok.replace(b"<Amt Ccy='EUR'>12.50", b"<Amt Ccy='XXX'>12.50"), "currency_not_known"), (ok.replace(b"<Acct><Id><IBAN>" + PAYER.encode() + b"</IBAN></Id><Nm>TEST PAYER</Nm></Acct>", b""), "element_missing:Acct/Id"),
                          (camt([entry(self.e2e).replace("</Amt><CdtDbtInd>DBIT</CdtDbtInd><Rl", "</Amt><CdtDbtInd>CRDT</CdtDbtInd><Rl")]), "a_detail_against_its_entry")):
            with self.subTest(code, raw=raw[:200]):
                self.refused(code, ab.read_statement, raw)
        with mock.patch.object(ab, "MAX_ELEMENTS", 5):
            self.refused("xml_too_deep_or_too_long", ab.read_statement, ok)
        with mock.patch.object(ab.apc_verify, "MAX_BUNDLE_BYTES", 5):
            self.refused("xml_too_deep_or_too_long", ab.read_statement, ok)

    def test_every_element_renamed_removed_or_doubled_never_makes_it_better(self):
        """Over the whole document: no change of one element gives `payment_within_the_mandate`, a traceback, or a text of the document in the answer."""
        ok = camt([entry(self.e2e)]).decode()
        names, seen = sorted(set(re.findall(r"<([A-Z][A-Za-z]+)", ok))), set()
        m = ab.read_mandate(self.m, T.USER.jwk)
        for n in names:
            for new in (ok.replace("<%s" % n, "<%sQ" % n).replace("</%s>" % n, "</%sQ>" % n), re.sub(r"<%s[ >].*?</%s>" % (n, n), "", ok, count=1), re.sub(r"(<%s[ >].*?</%s>)" % (n, n), r"\1\1", ok, count=1),
                        re.sub(r"(<%s[^>]*>)[^<]+(</%s>)" % (n, n), r"\1\2", ok), ok.replace("<%s" % n, "<%s b='1'" % n, 1)):
                try:
                    out = ab.judge([m], [ab.read_statement(new.encode())])
                    seen.add(out["verdict"])
                except ab.Refused as e:
                    out = str(e)
                    seen.add(out.split(":")[0])
                self.assertNotIn("TEST PAY", json.dumps(out))
                self.assertFalse(re.search("ZZ[0-9]{2}|BANKREF", json.dumps(out)), out)
        self.assertNotIn("payment_within_the_mandate", seen)
        self.assertTrue({"element_not_known", "element_missing", "element_twice", "attribute_not_known", "not_established"} <= seen, seen)

    def test_amounts_and_dates(self):
        for text, ccy, want in (("12.5", "EUR", 1250), ("12", "EUR", 1200), ("0.01", "EUR", 1), ("12.50000", "EUR", 1250), ("7", "JPY", 7), ("7.0", "JPY", 7), ("1.234", "BHD", 1234), ("999999999999999999", "EUR", 99999999999999999900)):
            self.assertEqual(ab.money(text, ccy), want)
        for text in ("", "-1", "+1", ".5", "5.", "1e2", "01", "1,5", " 1", "1 ", "1\n", "NaN", "\u0661", "1.123456"):
            self.refused("amount_malformed", ab.money, text, "EUR")
        self.refused("amount_finer_than_its_currency", ab.money, "1.001", "EUR")
        rng = random.Random(27)
        for _ in range(2000):
            u, e = rng.randrange(10 ** 12), rng.choice((("EUR", 2), ("JPY", 0), ("BHD", 3)))
            self.assertEqual(ab.money("%d" % (u // 10 ** e[1]) + ("." + str(u % 10 ** e[1]).zfill(e[1]) if e[1] else ""), e[0]), u)
        self.assertEqual(ab.when("1970-01-02"), (86400 - 14 * 3600, 2 * 86400 - 1 + 12 * 3600))
        self.assertEqual(ab.when("1970-01-02Z"), (86400, 2 * 86400 - 1))
        self.assertEqual(ab.when("1970-01-01T10:00:00.5+02:00", True), (28800, 28800))
        self.assertEqual(ab.when("1970-01-01T10:00:00-02:30", True), (45000, 45000))
        for t in ("1970-01-01T10:00:00", "1970-01-01", "1970-13-01T00:00:00Z", "1970-01-01T10:00:00+15:00", "1970-01-01T24:00:00Z", "0000-01-01T00:00:00Z"):
            self.refused("date_malformed", ab.when, t, True)

    def test_what_the_files_of_banks_have_and_the_grammar_allows(self):
        ok = camt([entry(self.e2e)])
        xsi = b"<Document xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance' xsi:%s='urn:x x.xsd' "
        self.assertEqual(ab.read_statement(ok.replace(b"<Document ", xsi % b"schemaLocation")), ab.read_statement(ok))
        self.refused("attribute_not_known:/Document", ab.read_statement, ok.replace(b"<Document ", xsi % b"type"))
        r = ask([self.m], [ok.replace(b"<BookgDt><Dt>" + DAY.encode() + b"</Dt></BookgDt>", b"")])
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "the_booking_is_not_dated"))

    def test_a_batch(self):
        def batch(a, b, total, amounts=True):
            tx = "".join("<TxDtls><Refs><EndToEndId>%s</EndToEndId></Refs>%s<RltdPties><CdtrAcct><Id><IBAN>%s</IBAN></Id></CdtrAcct></RltdPties></TxDtls>" % (e, "<Amt Ccy='EUR'>%s</Amt>" % x if amounts else "", PAYEE) for e, x in ((self.e2e, a), ("X", b)))
            return "<Ntry><Amt Ccy='EUR'>%s</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>%s</Dt></BookgDt><AcctSvcrRef>B</AcctSvcrRef><BkTxCd/><NtryDtls>%s</NtryDtls></Ntry>" % (total, DAY, tx)
        r = ask([self.m], [camt([batch("12.50", "7.50", "20.00")])])
        self.assertEqual((r["total"], r["movements_of_no_mandate_given"], first_reason(r)), (1250, 1, "the_statement_is_not_signed"), r)
        for b, why in ((batch("12.50", "7.50", "21.00"), "the_details_do_not_give_the_entry"), (batch("99", "1", "100.00", False), "a_batch_without_amounts")):
            r = ask([self.m], [camt([b])])
            self.assertEqual((r["verdict"], r["reason"], r["total"]), ("not_established", why, 0))

    def test_amounts_that_differ_from_the_order(self):
        self.assertEqual(first_reason(ask([self.m], responses=[body(self.m, "12.49")])), "amount_below_the_mandate")
        r = ask([self.m], [camt([entry(self.e2e, amount="12.60").replace("<BkTxCd/>", "<BkTxCd/><Chrgs/>", 1)])])
        self.assertEqual((r["verdict"], r["reason"]), ("not_established", "charges_can_be_in_the_amount"))
        usd = mandate(1250, currency="USD")
        tx = "<AmtDtls><InstdAmt><Amt Ccy='USD'>12.50</Amt></InstdAmt></AmtDtls>"
        self.assertEqual(first_reason(ask([usd], [camt([entry(end_to_end(usd), amount="11.00", tx=tx)])])), "the_debit_is_in_another_currency")
        self.assertEqual(first_reason(ask([usd], [camt([entry(end_to_end(usd), amount="11.00")])])), "the_amount_is_in_another_currency")

    def test_the_signature_of_the_bank(self):
        raw = body(self.m)
        signed(raw)
        for kw, code in (({"header": {"x": 1}}, "signature_header_not_known"), ({"drop": ("kid",)}, "signature_header_not_known"), ({"header": {"crit": ab.OB_CRIT + ["b64"]}}, "signature_crit_not_known"),
                         ({"header": {"crit": ab.OB_CRIT[:2]}}, "signature_crit_not_known"), ({"header": {"crit": [ab.OB_CRIT[0]] * 3}}, "signature_crit_not_known"), ({"header": {"b64": False}}, "signature_header_not_known"),
                         ({"header": {"alg": "RS256"}}, "signature_header_not_known"), ({"header": {"alg": "none"}}, "signature_header_not_known"), ({"header": {"typ": "JWT"}}, "signature_header_not_known"), ({"header": {"cty": "text"}}, "signature_header_not_known"),
                         ({"header": {"kid": "k2"}}, "signed_with_another_key"), ({"header": {ab.OB + "iss": "x"}}, "signed_for_another_issuer_or_trust_anchor"), ({"header": {ab.OB + "tan": "x"}}, "signed_for_another_issuer_or_trust_anchor"),
                         ({"header": {ab.OB + "iat": NOW + 61}}, "signature_time_not_in_the_past"), ({"header": {ab.OB + "iat": str(NOW)}}, "signature_time_not_in_the_past"), ({"header": {ab.OB + "iat": True}}, "signature_time_not_in_the_past"),
                         ({"header": {ab.OB + "iat": T.NOW - 61}}, "the_times_do_not_agree"), ({"key": rsa.generate_private_key(public_exponent=65537, key_size=2048)}, "the_signature_does_not_verify")):
            self.refused(code, signed, raw, **kw)
        signed(raw, drop=("typ", "cty"))
        s = sign(raw)
        read = lambda b, h, k=BANK: ab.read_response(b, h, k, "0015800000testorg", "openbanking.example", NOW)
        self.refused("the_signature_does_not_verify", read, raw + b" ", s)              # the exact bytes
        self.refused("the_signature_does_not_verify", read, raw, s[:-2])
        self.refused("signature_not_detached", read, raw, s.replace("..", "." + T.b64u(raw) + "."))
        self.refused("signature_header_malformed", read, raw, "e30x.." + s.split("..")[1])
        self.refused("the_key_of_the_bank_is_not_given", read, raw, s, None)
        for k in ({"kty": "EC"}, dict(BANK, e="Aw"), dict(BANK, d="x"), dict(BANK, n=T.b64u(b"\xff" * 128)), dict(BANK, alg="RS256"), dict(BANK, use="enc"), {x: v for x, v in BANK.items() if x != "kid"}):
            with self.assertRaises(ValueError):
                ab.rsa_key(k)

    def test_the_body_is_closed_at_every_level(self):
        """An unknown member, a missing one or a wrong type, at each object that is read."""
        base, codes = json.loads(body(self.m)), set()

        def objects(v, path=()):
            yield path
            for k, x in v.items():
                if isinstance(x, dict) and k not in ("Links", "Meta", "SupplementaryData"):
                    yield from objects(x, path + (k,))
        for path in list(objects(base)):
            at = base
            for k in path:
                at = at[k]
            for k in ["ZZ99SECRET", *at]:
                for v in (None, 7, [], "x", "DROP"):
                    d = copy.deepcopy(base)
                    here = d
                    for p in path:
                        here = here[p]
                    here[k] = v
                    if v == "DROP":
                        del here[k]
                    try:
                        out = ask([self.m], responses=[json.dumps(d).encode()])
                        self.assertTrue(k == "ZZ99SECRET" and v == "DROP" or out["verdict"] == "not_established" or k in ("SupplementaryData", "Name", "ConsentId", "InstructionIdentification", "Links", "Meta", "DomesticPaymentId"), (path, k, v, out))
                    except ab.Refused as e:
                        codes.add(str(e).split(":")[0])
                        self.assertNotIn("SECRET", str(e))
        self.assertTrue({"member_not_known", "member_missing", "member_malformed"} <= codes, codes)
        self.refused("body_malformed", signed, b'{"Data":{},"Data":{}}')

    # -------------------------------------------------------------- the edges
    def test_edges_of_the_readers(self):
        ok = camt([entry(self.e2e)])
        nest = lambda n: ok.replace(b"<BkTxCd/>", b"<BkTxCd>" + b"<a>" * n + b"</a>" * n + b"</BkTxCd>")      # BkTxCd is the fifth level
        self.assertEqual((ab.MAX_DEPTH, ab.MAX_ELEMENTS), (32, 1000000))
        ab.read_statement(nest(27))
        self.refused("xml_too_deep_or_too_long", ab.read_statement, nest(28))
        count = len(re.findall(rb"<[A-Z]", ok))
        for most, size, fits in ((count, 10 ** 6, True), (count - 1, 10 ** 6, False), (count, len(ok), True), (count, len(ok) - 1, False)):
            with mock.patch.object(ab, "MAX_ELEMENTS", most), mock.patch.object(ab.apc_verify, "MAX_BUNDLE_BYTES", size):
                ab.read_statement(ok) if fits else self.refused("xml_too_deep_or_too_long", ab.read_statement, ok)
        self.refused("xml_malformed", ab.read_statement, camt([], head="<?\u00e9 x?>"))
        for kind, one in (("053", b"Stmt"), ("054", b"Ntfctn")):
            self.refused("element_missing:" + one.decode(), ab.read_statement, re.sub(b"<%s>.*</%s>" % (one, one), b"", camt([], kind)))
        self.assertEqual(ab.read_statement(ok)["not_read"], ["/Document/BkToCstmrStmt/" + x for x in ("GrpHdr", "Stmt/Acct/Nm", "Stmt/Bal/Dt", "Stmt/Id", "Stmt/Ntry/BkTxCd", "Stmt/Ntry/NtryDtls/TxDtls/RltdPties/Cdtr")])
        self.assertIn("/Data/Initiation/SupplementaryData", signed(body(self.m))["not_read"])
        for zone, good in (("+14:00", 1), ("-14:59", 1), ("+15:00", 0), ("+01:60", 0)):
            t = "2026-12-29T10:00:00" + zone
            ab.when(t, True) if good else self.refused("date_malformed", ab.when, t, True)
        owed = camt([entry(self.e2e)], opening=1250, closing=2500).replace(b"CRDT</CdtDbtInd><Dt/>", b"DBIT</CdtDbtInd><Dt/>")       # an account overdrawn: from 12.50 owed to 25.00 owed
        self.assertEqual(ab.read_statement(owed)["gaps"], [])
        self.assertEqual(ab.read_statement(camt([entry(self.e2e)], opening=1250, closing=2500))["gaps"], ["the_movements_do_not_give_the_balance"])

    def test_edges_of_the_signed_documents(self):
        raw, iss, tan = body(self.m), "0015800000testorg", "openbanking.example"
        s = sign(raw)
        for k, i, t in ((None, iss, tan), (BANK, None, tan), (BANK, iss, None)):
            self.refused("the_key_of_the_bank_is_not_given", ab.read_response, raw, s, k, i, t, NOW)
        self.refused("signature_header_malformed", ab.read_response, raw, s.replace("..", "B.."), BANK, iss, tan, NOW)
        signed(raw, header={ab.OB + "iat": NOW + 60})
        for iat in (0, -1):
            self.refused("signature_time_not_in_the_past", signed, raw, header={ab.OB + "iat": iat})
        for late, good in ((60, 1), (61, 0)):
            b = body(self.m, created=T.NOW + 70 + late, StatusUpdateDateTime=iso(T.NOW + 70 + late))
            signed(b) if good else self.refused("the_times_do_not_agree", signed, b)
        self.refused("the_times_do_not_agree", signed, body(self.m, StatusUpdateDateTime=iso(T.NOW + 59)))
        for n, good in ((256, 1), (1024, 1), (255, 0), (1025, 0)):
            for edit in (None, 0, -1):
                v = bytearray(b"\xff" * n)
                if edit is not None:
                    v[edit] = 0x7f if edit == 0 else 0xfe
                k = dict(BANK, n=T.b64u(bytes(v)))
                if good and edit is None:
                    self.assertIs(ab.rsa_key(k), k)
                else:
                    self.assertRaises(ValueError, ab.rsa_key, k)
        self.assertRaises(ValueError, ab.rsa_key, dict(BANK, kid=""))
        self.assertRaises(ValueError, ab.rsa_key, dict(BANK, n=T.b64u(b"\x80" + bytes(254) + b"\x02")))
        least = {"kty": "RSA", "n": T.b64u(b"\x80" + bytes(254) + b"\x01"), "e": "AQAB", "kid": "k"}
        for k in (least, dict(least, alg="PS256", use="sig", key_ops=["verify"])):
            self.assertIs(ab.rsa_key(k), k)

    def test_edges_of_the_mandate(self):
        for tid, e2e, tied in (("x", "x", True), ("y" * 35, "y" * 35, True), ("z" * 36, "z" * 36, False), ("", "", False)):
            m = mandate(transaction_id=tid)
            self.assertEqual(ask([m], [camt([entry(e2e)])])["total"], 1250 if tied else 0, tid)
        for m in (mandate(-1), mandate(currency="ZZZ"), dict(self.m, pack=mandate()["pack"])):
            with self.assertRaises(ValueError) as c:
                ab.read_mandate(m, T.USER.jwk)
            self.assertIn(str(c.exception), ("an amount or a time of a mandate cannot be read", "a mandate does not verify: failed:chain_hop_not_in_pack"))
        again = {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND"}
        for m in (mandate(cons=[dict(again, frequency="SOON")]), mandate(cons=[{"type": "payment.budget", "currency": "EUR"}]), mandate(open_kw={"iat": "x"}), mandate(payee={"id": 1, "name": "n"})):
            with self.assertRaises(ValueError) as c:
                ab.read_mandate(m, T.USER.jwk)
            self.assertEqual(str(c.exception), "a member of a mandate is malformed")
        self.assertTrue(ab.read_mandate(mandate(cons=[again]), T.USER.jwk)["broken"])       # well formed, and against AP2's rule: no amount range beside it
        zero = mandate(0)
        self.assertEqual(ab.read_mandate(zero, T.USER.jwk)["amount"], 0)
        self.assertIsNone(ab.read_mandate(mandate(instrument={"id": ""}), T.USER.jwk)["payer"])
        self.assertEqual(ab.read_mandate(mandate(cons=[{"type": "payment.new"}]), T.USER.jwk)["gaps"], ["term:unknown_constraint"])
        o = T.issue(T.open_content([{"type": "payment.amount_range", "currency": "EUR", "max": 5000}]))
        for most, gaps in ((5000, []), (1, ["outside_a_restriction_or_not_shown_within"])):
            m = mandate(o=o, extra=[("limit", T.restriction(o, [{"type": "payment.amount_range", "currency": "EUR", "max": most}]))])
            self.assertEqual(ab.read_mandate(m, T.USER.jwk)["gaps"], gaps)
        c = T.open_content([{"type": "payment.amount_range", "currency": "EUR", "max": 5000}])
        c["constraints"].append({"...": T.digest(T.disc({"type": "payment.budget", "currency": "EUR", "max": 1}))})      # a term that nobody shows
        self.assertIn("term:undisclosed_terms", ab.read_mandate(mandate(o=T.issue(c)), T.USER.jwk)["gaps"])
        shown = {"id": "payto://iban/" + PAYER, "type": "iban", "payee_address": "payto://iban/" + PAYEE}
        hidden = {"type": "payment.allowed_payment_instruments", "allowed": [shown, {"...": T.digest(T.disc(dict(shown, id="payto://iban/" + ELSE)))}]}      # another account that nobody shows
        for one, there in ((hidden, True), (dict(hidden, allowed=[shown]), False)):
            self.assertEqual("the_mandate_can_name_an_account_not_shown" in ab.read_mandate(mandate(o=T.issue(T.open_content([one])), instrument=shown), T.USER.jwk)["gaps"], there)

    def test_edges_of_the_comparison(self):
        m, e = self.m, self.e2e
        said = lambda r: [r["reason"], *r["also"]]
        r = ask([m], [camt([entry(e, ref="A", state="PDNG")], "054"), camt([entry(e, ref="A")])])         # announced, then booked: one
        self.assertEqual((r["total"], said(r)), (1250, ["the_statement_is_not_signed"]))
        self.assertEqual(ask([m], [camt([entry(e, ref="")])])["also"], [])                                # one document without references has nothing to be confused with
        r = ask([m], [camt([entry("other", state="INFO")], "054")])
        self.assertEqual((r["movements_of_no_mandate_given"], said(r)), (0, ["no_document_shows_the_payment", "no_payment_is_shown"]))
        two = [mandate(transaction_id="ORDER-7", o=o) for o in [T.issue(T.open_content([{"type": "payment.amount_range", "currency": "EUR", "max": 5000}]))] * 2]
        self.assertIn("one_reference_two_mandates", said(ask(two, [camt([entry("ORDER-7")])])))
        for other in ({"status": "RJCT"}, {"amount": "12.51"}, {"payee": ELSE}):
            r = ask([m], responses=[body(m, ident="a"), body(m, ident="a", **other)])
            self.assertEqual((r["verdict"], r["reason"], r["total"]), ("not_established", "the_documents_disagree", 0))
        r = ask([m], [camt([entry(e)])], [body(m, status="RJCT")])
        self.assertIn("the_documents_disagree", said(r))
        r = ask([m], responses=[body(m, status="RJCT"), body(m)])                                         # refused once, then paid by another order
        self.assertEqual(r["verdict"], "payment_within_the_mandate", r)
        r = ask([m], responses=[body(m), body(m, status="PDNG")])
        self.assertEqual(said(r), ["another_payment_can_still_be_settled"])
        r = ask([m], receipts=[receipt(m), receipt(m, status="Error", error="e", error_description="d")])
        self.assertEqual(said(r)[0], "the_documents_disagree")
        booked = lambda ref, at: entry(ref).replace("<Dt>%s</Dt>" % DAY, "<DtTm>%s</DtTm>" % iso(at))
        end = T.NOW + 30 * 86400
        for d, want in ((60, "the_clocks_can_differ"), (1, "the_clocks_can_differ"), (0, None)):
            n = mandate(open_kw={"nbf": T.NOW + 60 + d, "exp": end})
            self.assertEqual(ask([n], responses=[body(n)]).get("reason"), want, d)
        for kw, when_booked, want in (({"nbf": T.NOW + 100, "exp": end}, T.NOW + 100, False), ({"nbf": T.NOW + 100, "exp": end}, T.NOW + 99, True)):
            n = mandate(open_kw=kw)
            self.assertEqual("paid_before_the_mandate" in ask([n], [camt([booked(end_to_end(n), when_booked)])])["by_payment"][0]["over"], want)
        n = mandate(open_kw={"exp": T.NOW + 100})
        for late in (0, 1):
            self.assertEqual("the_order_is_not_shown_in_time" in ask([n], [camt([booked(end_to_end(n), T.NOW + 100 + late)])])["by_payment"][0]["reasons"], bool(late))
        back = entry(e, side="CRDT", tx="<RtrInf/>")
        r = ask([m], [camt([back])], [body(m), body(m)])
        self.assertEqual((r["verdict"], r["reason"], r["net"]), ("not_established", "paid_again_after_a_return", 1250))
        self.assertEqual(ask([m], [camt([back])], [body(m), body(m), body(m)])["breaches"], [{"breach": "paid_twice", "evidence": ab.SIGNED}])
        n = mandate(cons=[{"type": "payment.new"}])
        self.assertIn("term:unknown_constraint", said(ask([n], responses=[body(n)])))
        self.assertEqual(ask([n], responses=[body(n, status="RJCT")])["by_payment"][0]["reasons"], [])
        n = mandate(listed={"iat": T.NOW})
        self.assertIn("mandate_status_key_not_given", said(ask([n], [camt([entry(end_to_end(n))])])))

    def test_edges_of_the_budget(self):
        def paid(most, unit, currency="EUR", frequency="ON_DEMAND", back=False):
            o = T.issue(T.open_content([{"type": "payment.amount_range", "currency": "EUR", "max": 5000}, {"type": "payment.budget", "currency": currency, "max": most}, {"type": "payment.agent_recurrence", "frequency": frequency}]))
            ms = [mandate(o=o) for _ in range(2)]
            r = ask(ms, [camt([entry(end_to_end(ms[0]), side="CRDT", tx="<RtrInf/>")])] * back, [body(m) for m in ms], budget_unit=unit)
            return r["verdict"], [r["reason"], *r["also"]]
        rest = "other_payments_of_the_mandate_are_not_shown"
        for most, unit, want in ((25, "major", rest), (24, "major", "budget"), (2500, "minor", rest), (2499, "minor", "budget"), (2500, None, rest), (2499, None, "budget_unit_ambiguous"), (25, None, "budget_unit_ambiguous"), (24, None, "budget"), (25, "minor", "budget")):
            verdict, said = paid(most, unit)
            self.assertEqual((verdict, said[0]), ("mandate_exceeded" if want == "budget" else "not_established", want), (most, unit))
            self.assertIn(rest, said)
        self.assertIn("over_unless_a_return_counts", paid(24, "major", back=True)[1])
        self.assertNotIn("over_unless_a_return_counts", paid(25, "major", back=True)[1])
        self.assertIn("the_frequency_is_not_checked", paid(99, "major", frequency="DAILY")[1])
        self.assertNotIn("the_frequency_is_not_checked", paid(99, "major")[1])
        self.assertIn("not_evaluated:budget_currency_exponent_unknown", paid(25, None, currency="ZZZ")[1])

    # -------------------------------------------------------------- the program
    def test_what_the_program_says_beside_its_exit_code(self):
        f = {"u": T.USER.jwk, "m": self.m, "s": camt([entry(self.e2e)]), "bad": b"<", "dup": b'{"a":1,"a":2}', "b": BANK, "l": mandate(listed={"iat": T.NOW}), "k": T.OTHER.jwk}
        rc, out, _ = self.run_main(["--user-key", "u", "--statement", "s", "--statement", "bad", "m"], f)
        d = json.loads(out)
        self.assertEqual((rc, d["reason"], [x["kind"] for x in d["documents"]], d["documents"][1]["sha256"]), (2, "refused:statement_2:xml_malformed", ["statement"] * 2, ab.hashlib.sha256(b"<").hexdigest()))
        self.assertEqual(out, json.dumps(d, sort_keys=True) + "\n")
        for args, text in ((["--user-key", "dup", "m"], "--user-key: not JSON, or a member given twice"), (["--user-key", "b", "m"], "--user-key: not a P-256 public key in JWK form"), (["--user-key", "k", "m"], "an open mandate is not signed by the user's key")):
            self.assertEqual(self.run_main(args, f), (64, "", "apc_bank: nothing decided: %s\n" % text))
        for age, stale in (([], True), (["--status-max-age", "9999999"], False)):          # a booking the day after a status of now
            rc, out, _ = self.run_main(["--user-key", "u", "--status-key", "k", *age, "--statement", "x", "l"], dict(f, x=camt([entry(end_to_end(f["l"]))])))
            self.assertEqual((rc, "status" in " ".join(json.loads(out)["by_payment"][0]["reasons"])), (2, stale), out)

    def run_main(self, args, files):
        with tempfile.TemporaryDirectory() as d:
            for n, v in files.items():
                with open(os.path.join(d, n), "wb") as f:
                    f.write(v if isinstance(v, bytes) else json.dumps(v).encode())
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(ab.time, "time", return_value=NOW):
                rc = ab.main(["apc_bank.py"] + [os.path.join(d, a) if a in files else a for a in args])
        return rc, out.getvalue(), err.getvalue()

    def test_exit_codes_and_nothing_personal_in_the_output(self):
        raw = body(self.m)
        f = {"u": T.USER.jwk, "b": BANK, "k": T.OTHER.jwk, "m": self.m, "ok": raw, "sig": sign(raw).encode() + b"\n", "s": camt([entry(self.e2e)]), "two": camt([entry(self.e2e), entry(self.e2e)]), "bad": camt([]).replace(b"<Acct>", b"<ZZ44IBAN/><Acct>"),
             "r": receipt(self.m), "mx": dict(self.m, ZZ44IBAN=1), "dup": b'{"ZZ44IBAN":1,"ZZ44IBAN":2}'}
        bank = ["--bank-key", "b", "--bank-iss", "0015800000testorg", "--bank-tan", "openbanking.example"]
        u = ["--user-key", "u"]
        for args, want in ((u + bank + ["--response", "ok", "sig", "m"], 0), (u + ["--statement", "s", "m"], 2), (u + ["--statement", "two", "m"], 1), (u + ["--statement", "two", "--statement", "bad", "m"], 1), (u + ["--statement", "bad", "m"], 2),
                           (u + ["--response", "ok", "sig", "m"], 2), (u + bank + ["--response", "s", "sig", "m"], 2), (u + ["--receipt", "r", "--receipt-key", "k", "m"], 2), (u + ["--receipt", "r", "m"], 2), (u + ["m"], 2),
                           (["m"], 64), (u + ["mx"], 64), (u + ["dup"], 64), (u + ["none"], 64), (["--user-key", "b", "m"], 64), (["--user-key", "k", "m"], 64), (u + u + ["m"], 64), (u + ["--bank-iss", "", "m"], 64), (u + ["--bank-key", "u", "m"], 64),
                           (u + ["--statement", "s", "--statement", "s", "m"], 64), (u + ["m", "m"], 64), (u + ["--state", "s", "m"], 64), (u + ["--budget-unit", "cents", "m"], 64), (["--help"], 0)):
            with self.subTest(args):
                rc, out, err = self.run_main(args, f)
                self.assertEqual(rc, want, out + err)
                self.assertFalse(re.search("ZZ[0-9]{2}|TEST PAY|BANKREF|AP2[0-9A-F]{28}|Traceback", out + err), out + err)
                self.assertTrue((out + err).isascii())
        with mock.patch.object(ab, "judge", side_effect=KeyError(PAYER)):
            rc, out, err = self.run_main(u + ["--statement", "s", "m"], f)
        self.assertEqual((rc, out, err), (70, "", "apc_bank: nothing decided, an error of this program: KeyError\n"))


def unlabelled(files):
    """The test data of bank transfers and cards that does not say it is invented: every XML or JSON file with an IBAN, a camt document or a card in it."""
    return sorted(n for n, t in files.items() if re.search(r"payto://iban/|camt\.05[34]|<IBAN>|pan_last_four|UK\.OBIE", t) and LABEL not in t)


class Label(unittest.TestCase):
    def test_every_file_of_test_data_says_that_it_is_invented(self):
        files = {}
        for d, sub, names in os.walk(os.path.join(ROOT, "tests")):
            sub[:] = [s for s in sub if s != "__pycache__"]
            for n in names:
                p = os.path.join(d, n)
                with open(p, encoding="utf-8", errors="replace") as f:
                    text = f.read()
                beside = os.path.join(d, "README.md")
                if not n.endswith((".py", ".md")) and os.path.exists(beside):       # a format with no place for a comment: said in the file beside it
                    with open(beside, encoding="utf-8") as f:
                        text += f.read() if n.endswith((".json", ".jwt", ".txt")) else ""
                files[os.path.relpath(p, ROOT)] = text
        self.assertEqual(unlabelled(files), [])
        self.assertIn(os.path.join("tests", "test_bank.py"), files)
        self.assertEqual(unlabelled({"new.xml": "<IBAN>ZZ00</IBAN>", "said.xml": "<!-- %s --><IBAN>ZZ00</IBAN>" % LABEL}), ["new.xml"])       # it can fail

    def test_the_label_decides_nothing(self):
        m = mandate()
        with_it = camt([entry(end_to_end(m))])
        self.assertEqual(ask([m], [with_it]), ask([m], [with_it.replace(LABEL.encode(), b"x")]))


if __name__ == "__main__":
    unittest.main()
