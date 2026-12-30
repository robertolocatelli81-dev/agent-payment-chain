"""SPEC 32.61: a payment confirmed with an EU wallet against the bank's movement (apc_sca.py). Synthetic test data. Invented; no real person, account or card.
The keys are made at each run and the presentations are built here from TS12 1.0.1: no wallet made them."""
import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from unittest import mock

from tests import test_bank as B
from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
import apc_bank as ab
import apc_sca as sca

ISSUER, WALLET, IAT, REF = T.Key(), T.Key(), T.NOW, "8D8AC610566D4EF09C22186B2A5ED793"
AMR = [{"possession": "key_in_local_internal_wscd"}, {"inherence": "fingerprint_device"}]


def data(raw=None, drop=(), type_="urn:eudi:sca:payment:1", **kw):
    p = dict({"transaction_id": REF, "payee": {"name": "TEST PAYEE", "id": B.PAYEE}, "currency": "EUR", "amount": 12.5}, **kw)
    d = {"type": type_, "credential_ids": ["c"], "transaction_data_hashes_alg": ["sha-256"], "payload": {k: v for k, v in p.items() if k not in drop}}
    return T.b64u((raw or json.dumps(d)).encode())


def presentation(td, issuer=ISSUER, wallet=WALLET, claims=None, **kw):
    a = issuer.jws({"alg": "ES256", "typ": "dc+sd-jwt"}, dict({"iss": "https://bank.example", "vct": "https://bank.example/sca", "iat": IAT - 86400, "exp": IAT + 86400, "cnf": {"jwk": WALLET.jwk}}, **(claims or {}))) + "~"
    kb = dict({"aud": "x509_san_dns:shop.example", "iat": IAT, "nonce": "n", "jti": "j", "response_mode": "direct_post.jwt", "amr": AMR, "sd_hash": T.digest(a), "transaction_data_hashes": [T.digest(td)], "transaction_data_hashes_alg": "sha-256"}, **kw)
    return a + wallet.jws({"alg": "ES256", "typ": "kb+jwt"}, {k: v for k, v in kb.items() if v is not None})


def body(**kw):
    return B.body(None, **dict({"e2e": REF}, **kw))


def entry(*a, **kw):
    return B.entry(REF, *a, **kw)


def ask(td=None, statements=(), responses=(), ref=REF):
    return sca.judge(sca.read_transaction(td or data()), ref, [ab.read_statement(s) for s in statements], [B.signed(r) for r in responses], iat=IAT)


def three(r):
    return r["amount"], r["currency"], r["payee"]


class Sca(unittest.TestCase):
    def test_the_only_exit_0_and_the_three_answers(self):
        r = ask(responses=[body()])
        self.assertEqual((r["verdict"], three(r), r["reasons"], r["evidence"]), ("as_authorised", ("equal",) * 3, [], ab.SIGNED))
        for kw, want, breach in (({"amount": "12.51"}, ("differs", "equal", "equal"), "another_amount"), ({"amount": "12.49"}, ("differs", "equal", "equal"), "another_amount"),
                                 ({"ccy": "GBP"}, ("not_shown", "differs", "equal"), "another_currency"), ({"payee": B.ELSE}, ("equal", "equal", "differs"), "another_payee")):
            r = ask(responses=[body(**kw)])
            self.assertEqual((r["verdict"], three(r), r["breaches"]), ("not_as_authorised", want, [{"breach": breach, "evidence": ab.SIGNED}]), kw)

    def test_a_statement_is_not_signed(self):
        r = ask(statements=[B.camt([entry()])])
        self.assertEqual((r["verdict"], three(r), r["reasons"], r["evidence"]), ("not_established", ("equal",) * 3, ["the_statement_is_not_signed"], ab.STATED))
        r = ask(statements=[B.camt([entry("12.60")])])
        self.assertEqual((r["verdict"], r["breaches"]), ("not_as_authorised", [{"breach": "another_amount", "evidence": ab.STATED}]))
        self.assertEqual(ask(statements=[B.camt([entry()])], responses=[body()])["verdict"], "as_authorised")
        r = ask(statements=[B.camt([entry("12.60")])], responses=[body()])
        self.assertEqual((r["verdict"], r["reasons"], r["amount"]), ("not_established", ["the_documents_disagree"], "equal"))
        for e, why in ((entry("12.60", more="<Chrgs><TtlChrgsAndTaxAmt Ccy='EUR'>0.10</TtlChrgsAndTaxAmt></Chrgs>"), "charges_can_be_in_the_amount"), (entry(payee=None), "the_payee_account_is_not_shown"),
                       (entry("99.00", day="2020-01-01"), "a_payment_before_the_authorisation_has_the_reference"),
                       (entry().replace("<BookgDt><Dt>%s</Dt></BookgDt>" % B.DAY, ""), "the_booking_is_not_dated")):
            r = ask(statements=[B.camt([e])])
            self.assertEqual((r["verdict"], why in r["reasons"]), ("not_established", True), (why, r["reasons"]))

    def test_what_is_missing_is_never_taken_as_equal(self):
        for kw, why in (({}, "no_document_shows_the_payment"), ({"ref": None}, "the_reference_of_the_payment_is_not_given"), ({"statements": [B.camt([B.entry("ANOTHER")])]}, "no_document_shows_the_payment"),
                        ({"responses": [body(e2e="ANOTHER")]}, "a_response_is_of_another_payment"), ({"responses": [body(status="ACSP")]}, "an_accepted_payment_is_not_settled"), ({"responses": [body(status="RJCT")]}, "the_bank_refused_the_payment")):
            r = ask(**kw)
            self.assertEqual((r["verdict"], r["reasons"][0], three(r)), ("not_established", why, ("not_shown",) * 3))
        for payee in ("DE-SHOP-1", "ZZ22", B.PAYEE.lower()):
            r = ask(data(payee={"name": "x", "id": payee}), responses=[body()])
            self.assertEqual((r["verdict"], r["payee"], r["reasons"]), ("not_established", "not_shown", ["the_authorised_payee_is_not_an_account"]))
        for payee in ("payto://iban/" + B.PAYEE, " ".join(re.findall(".{1,4}", B.PAYEE))):
            self.assertEqual(ask(data(payee={"name": "x", "id": payee}), responses=[body()])["verdict"], "as_authorised")
        r = ask(data(amount_estimated=True), responses=[body(amount="13.00")])
        self.assertEqual((r["verdict"], r["reasons"]), ("not_established", ["the_amount_was_an_estimate"]))

    def test_twice_and_back_and_a_breach_beside_what_is_missing(self):
        self.assertEqual(ask(responses=[body(), body()])["breaches"], [{"breach": "paid_twice", "evidence": ab.SIGNED}])
        self.assertEqual(ask(statements=[B.camt([entry(), entry()])])["breaches"], [{"breach": "paid_twice", "evidence": ab.STATED}])
        one = body(ident="same")
        self.assertEqual(ask(responses=[one, json.dumps(json.loads(one), indent=1).encode()])["verdict"], "as_authorised")      # one payment read twice
        r = ask(statements=[B.camt([entry(), entry(side="CRDT", tx="<RtrInf/>")])])
        self.assertEqual((r["verdict"], r["returned"], "a_payment_came_back" in r["reasons"]), ("not_established", 1, True))
        breaches = {"another_amount": body(amount="99.00"), "another_currency": body(ccy="GBP"), "another_payee": body(payee=B.ELSE)}
        missing = {"wait": {"responses": [body(status="ACSP")]}, "other": {"responses": [body(e2e="ANOTHER")]}, "statement": {"statements": [B.camt([entry(day="2020-01-01")])]}, "id": {"td": data(payee={"name": "x", "id": "SHOP"})}}
        for b, doc in breaches.items():
            for m, kw in missing.items():
                if (b, m) != ("another_payee", "id"):
                    r = ask(kw.get("td"), kw.get("statements", ()), [doc, *kw.get("responses", ())])
                    self.assertEqual((r["verdict"], b in [x["breach"] for x in r["breaches"]], r["reasons"] != []), ("not_as_authorised", True, True), (b, m))

    def test_the_transaction_data_are_closed_at_every_level(self):
        good = json.loads(ab.apc_ap2.b64u_decode(data(payee={"name": "x", "id": B.PAYEE, "logo": "l", "website": "w"}, pisp={"legal_name": "a", "brand_name": "b", "domain_name": "c"}, date_time="d", execution_date="e", amount_estimated=False,
                                                      amount_earmarked=True, sct_inst=True)))
        sca.read_transaction(data(json.dumps(good)))

        def code(d):
            with self.assertRaises(ab.Refused) as e:
                sca.read_transaction(data(d if isinstance(d, str) else json.dumps(d)))
            return str(e.exception)
        levels, required = ((), ("payload",), ("payload", "payee"), ("payload", "pisp")), {"type", "credential_ids", "payload", "transaction_id", "payee", "currency", "amount", "name", "id", "legal_name", "brand_name", "domain_name"}
        for path in levels:
            def changed(f):
                d = json.loads(json.dumps(good))
                n = d
                for k in path:
                    n = n[k]
                f(n)
                return d
            here = "".join("/" + k for k in path)
            for odd in ("new", "Amount", "id ", "\u0430mount", ""):
                self.assertEqual(code(changed(lambda n: n.update({odd: 1}))), "member_not_known:" + here)
            node = good
            for k in path:
                node = node[k]
            for k in node:
                if k in required:
                    self.assertEqual(code(changed(lambda n: n.pop(k))), "member_missing:%s/%s" % (here, k))
                for bad in (None, [], {}, 1, "x", True, 1.5):
                    if type(bad) is not type(node[k]) and not (k == "amount" and type(bad) in (int, float)):
                        self.assertRegex(code(changed(lambda n: n.update({k: bad}))), "^member_(malformed|missing):")
        text = json.dumps(good)
        for d, want in ((text.replace('"amount": 12.5', '"amount": 12.5, "amount": 12.5'), "not_json"), (text.replace("12.5", "1.25e1"), "amount_malformed"), (text.replace("12.5", "-12.5"), "amount_malformed"), (text.replace("12.5", "12.505"), "amount_finer_than_its_currency"),
                        (text.replace("EUR", "ZZZ"), "currency_not_known"), (text.replace("sca:payment:1", "sca:payment:2"), "not_a_payment"), (text.replace("sca:payment:1", "sca:emandate:1"), "not_a_payment"), ("[]", "member_malformed:"), ("", "not_json"),
                        (text.replace('"sct_inst": true', '"recurrence": {"frequency": "MNTH"}'), "a_recurring_payment_is_not_read"), (text.replace(REF, "x" * 37), "member_malformed:/payload/transaction_id"), (text.replace(REF, ""), "member_malformed:/payload/transaction_id")):
            self.assertEqual(code(d if d else " "), want)
        for n in ("12.50", "12.500", "12.5"):
            self.assertEqual(sca.read_transaction(data(text.replace("12.5", n)))["units"], 1250)
        self.assertEqual(sca.read_transaction(data(json.dumps(dict(good, type="https://standardsbody.example/payment"))))["notices"], ["the_type_is_not_a_name_of_ts12"])
        self.assertRaises(ab.Refused, sca.read_transaction, data() + "=")

    def test_the_presentation(self):
        td = data()
        sca.read_presentation(presentation(td), td, ISSUER.jwk)
        good = presentation(td)
        for p, key, d, why in ((good, WALLET.jwk, td, "under the key"), (presentation(td, wallet=T.OTHER), ISSUER.jwk, td, "under the key"), (presentation(td, issuer=T.OTHER), ISSUER.jwk, td, "under the key"),
                               (good, ISSUER.jwk, data(amount=99), "did not sign"), (presentation(td, transaction_data_hashes_alg="sha-512"), ISSUER.jwk, td, "did not sign"), (presentation(td, transaction_data_hashes=None), ISSUER.jwk, td, "did not sign"),
                               (presentation(td, transaction_data_hashes=T.digest(td)), ISSUER.jwk, td, "did not sign"), (presentation(td, sd_hash="x"), ISSUER.jwk, td, "under the key"), (presentation(td, claims={"exp": IAT - 1}), ISSUER.jwk, td, "under the key"),
                               (presentation(td, claims={"nbf": IAT + 1}), ISSUER.jwk, td, "under the key"), (presentation(td, claims={"cnf": {}}), ISSUER.jwk, td, "under the key"), (good.rsplit("~", 1)[0] + "~", ISSUER.jwk, td, "no KB-JWT"), ("x", ISSUER.jwk, td, "."), ("", ISSUER.jwk, td, "."),
                               (good[:-4] + "AAAA", ISSUER.jwk, td, "under the key"), (presentation(td, iat="1"), ISSUER.jwk, td, "no KB-JWT")):
            with self.subTest(why=why, n=len(p)), self.assertRaisesRegex(ValueError, why):
                sca.read_presentation(p, d, key)

    def test_how_the_user_was_recognised_stands_beside(self):
        ok = {"jti": "j", "response_mode": "m"}
        for amr, want in ((AMR, "two_categories_or_more"), ([{"inherence": "fingerprint_device"}, {"inherence": "face_device"}], "one_category"), (AMR[:1], "one_category"), (AMR + [{"inherence": "iris"}], "amr_not_known"), ([{"location": "home"}], "amr_not_known"),
                          ([{"inherence": "pattern"}], "amr_not_known"), ([], "amr_malformed"), (None, "amr_malformed"), ("pwd", "amr_malformed"), (["pwd"], "amr_malformed"), ([dict(AMR[0], **AMR[1])], "amr_malformed"), ([{"inherence": ["face_device"]}], "amr_malformed")):
            r = sca.recognition(dict(ok, amr=amr))
            self.assertEqual((r["result"], len(r["methods"]), r["missing"]), (want, len(amr) if want.endswith(("more", "category")) else 0, []))
        self.assertEqual((sca.recognition({})["result"], sca.recognition({"jti": 1})["missing"]), ("amr_absent", ["jti", "response_mode"]))

    def run_main(self, args, files):
        with tempfile.TemporaryDirectory() as d:
            for n, v in files.items():
                with open(os.path.join(d, n), "wb") as f:
                    f.write(v if isinstance(v, bytes) else v.encode() if isinstance(v, str) else json.dumps(v).encode())
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sca.time, "time", return_value=B.NOW):
                rc = sca.main(["x"] + [os.path.join(d, a) if a in files else a for a in args])
        return rc, out.getvalue(), err.getvalue()

    def test_the_program(self):
        td, uuid = data(), "8D8AC610-566D-4EF0-9C22-186B2A5ED793"
        long, raw = data(transaction_id=uuid), body()
        f = {"p": presentation(td) + "\n", "d": td + "\n", "i": ISSUER.jwk, "b": B.BANK, "r": raw, "g": B.sign(raw), "s": B.camt([entry("99.00")]), "bad": b"<", "pl": presentation(long), "dl": long, "one": presentation(td, amr=AMR[1:]),
             "f": data(ZZ44IBAN=1), "pf": presentation(data(ZZ44IBAN=1))}
        base, bank = ["--presentation", "p", "--transaction-data", "d", "--issuer-key", "i"], ["--bank-key", "b", "--bank-iss", "0015800000testorg", "--bank-tan", "openbanking.example"]
        other = ["--presentation", "pl", "--transaction-data", "dl", "--issuer-key", "i"]
        paid = bank + ["--response", "r", "g"]
        for args, want in ((base + paid, 0), (["--presentation", "one"] + base[2:] + paid, 0), (base + ["--statement", "s"], 1), (base + ["--statement", "s", "--statement", "bad"], 1), (base + paid + ["--statement", "bad"], 2), (base, 2), (other + paid, 2),
                           (other + paid + ["--end-to-end-id", REF], 0), (base + ["--response", "r", "g"], 2), (["--help"], 0), ([], 64), (base[2:], 64), (base + base[:2], 64), (base + ["--end-to-end-id", ""], 64), (base + ["--end-to-end-id", "NOTPROVIDED"], 64),
                           (base + ["--end-to-end-id", "x" * 36], 64), (base[:4] + ["--issuer-key", "b"], 64), (base[:4] + ["--issuer-key", "none"], 64), (["--presentation", "pf", "--transaction-data", "f"] + base[4:], 64), (["--presentation", "pl"] + base[2:], 64), (base + ["--stat", "s"], 64)):
            with self.subTest(args):
                rc, out, err = self.run_main(args, f)
                self.assertEqual(rc, want, out + err)
                self.assertFalse(re.search("ZZ[0-9]{2}|TEST PAY|BANKREF|Traceback|" + REF + "|" + uuid, out + err), out + err)
                if out and args != ["--help"]:
                    r = json.loads(out)
                    self.assertEqual((r["tied_by"], r["recognition"]["result"], len(r["documents"])), ("the_reader" if "--end-to-end-id" in args else "the_transaction_id", "one_category" if "one" in args else "two_categories_or_more", len({"r", "s", "bad"} & set(args))))
        rc, out, _ = self.run_main(other, f)
        self.assertEqual((rc, json.loads(out)["reasons"]), (2, ["the_reference_of_the_payment_is_not_given"]))      # 36 characters: no reference of a bank
        with mock.patch.object(sca, "judge", side_effect=KeyError(B.PAYEE)):
            self.assertEqual(self.run_main(base, f), (70, "", "apc_sca: nothing decided, an error of this program: KeyError\n"))


if __name__ == "__main__":
    unittest.main()
