"""SPEC 32.73: a number of a mandate written with a point or an exponent, in every program that reads a mandate. The keys, mandates and payments
are invented and made at each run; the mandate written by the AP2 SDK itself is tests/fixtures_mandate/budget_written_by_the_sdk.json."""
import contextlib
import copy
import decimal
import hashlib
import json
import re
import unittest
from unittest import mock

from tests import test_mandate as T
from tests import test_guard as G
from tests import test_sca as W
from tests import test_spend as S
import apc_bank
import apc_guard
import apc_spend

am, AP2 = T.am, T.AP2
NOT_READ = "not_evaluated:number_not_read_by_ap2_evidence_pack"


class Written:
    """json, whose dumps writes the string "@@x@@" as the literal x."""
    def __getattr__(self, name):
        return getattr(json, name)

    @staticmethod
    def dumps(*a, **k):
        return re.sub(r'"@@(.*?)@@"', r"\1", json.dumps(*a, **k))


@contextlib.contextmanager
def written():
    """The builders of test_mandate with a pack that holds any number: ap2-evidence-pack makes none with a fraction, another program can."""
    build = AP2.build_evidence

    def any_number(*a, **k):
        with am._numbers(False) if hasattr(am, "_numbers") else contextlib.nullcontext():
            return build(*a, **dict(k, accept_integral_floats=True))
    with mock.patch.object(T, "json", Written()), mock.patch.object(AP2, "build_evidence", any_number):
        yield


def scenario(**kw):
    with written():
        return T.scenario(**kw)[0]


def budget(x, currency="USD"):
    return T.BASE[1:] + [{"type": "payment.budget", "currency": currency, "max": "@@%s@@" % x if isinstance(x, str) else x}]


def checks(doc):
    r = T.run(doc)
    return r["verdict"], r["checks"], r["mandate"]


class NumberForms(unittest.TestCase):
    def test_an_integer_however_it_is_written(self):
        """The outcomes are those of the same mandate with the integer, and the report names what was read."""
        for text, n in (("300.0", 300), ("1e2", 100), ("3.00e2", 300), ("3000e-1", 300), ("-0.0", 0), ("0e99999", 0), ("9007199254740991.0", 2 ** 53 - 1)):
            with self.subTest(text):
                v, c, m = checks(scenario(cons=budget(text)))
                v0, c0, m0 = checks(scenario(cons=budget(n)))
                self.assertEqual((v, c, m["constraints"]), (v0, c0, m0["constraints"]))
                self.assertEqual((c["MP1"], m["integral_literals_read"], "numbers_not_read" in m), ("verified", {"open_payment": [text]}, False))
                self.assertNotIn("integral_literals_read", m0)
        for kw in ({"closed_kw": {"payment_amount": {"amount": "@@1250.0@@", "currency": "USD"}}}, {"cons": [dict(T.BASE[0], max="@@5e3@@")]},
                   {"open_kw": {"exp": T.NOW + 3600.0, "iat": float(T.NOW)}}):
            self.assertEqual([checks(scenario(**kw))[1][k] for k in ("MP1", "MP2", "MP3")], ["verified"] * 3, kw)

    def test_a_number_that_the_pack_does_not_read_is_no_proof_of_falsity(self):
        for text, mp3 in (("200.5", "not_evaluated:budget_needs_past_spend"), ("1e400", "not_evaluated:budget_needs_past_spend"), ("9007199254740992.0", "not_evaluated:budget_needs_past_spend"),
                          ("9007199254740992", "not_evaluated:budget_needs_past_spend"), ("300.000000000000000000001", "not_evaluated:budget_unit_ambiguous"), ("0.001", "not_evaluated:budget_unit")):
            with self.subTest(text):
                v, c, m = checks(scenario(cons=budget(text)))
                self.assertEqual((v, c["MP1"], c["MP2"], c["MP3"], c["MP5"], c["MP7"]), ("chain_incomplete", NOT_READ, "verified", mp3, NOT_READ, NOT_READ))
                written_again = {"1e400": "1" + "0" * 29 + "…", "9007199254740992.0": "9007199254740992"}.get(text)        # the pack has the value, not the text
                self.assertEqual(m["numbers_not_read"], sorted({text, written_again or text}))
        five = [dict(T.BASE[0], max=5000.5)], [dict(T.BASE[0], min=0.5)], [{"type": "payment.agent_recurrence", "frequency": "MONTHLY", "max_occurrences": 2.5}, T.BASE[0]] + budget(300)
        for kw in [{"cons": x} for x in five] + [{"open_kw": {k: T.NOW + 3600.5}} for k in ("iat", "exp")] + [{"closed_kw": {"iat": T.NOW + 0.5}}]:
            with self.subTest(kw):
                v, c, _ = checks(scenario(**kw))
                self.assertEqual((v, c["MP1"], c["MP3"]), ("chain_incomplete", NOT_READ, NOT_READ))
        doc = scenario(cons=budget(10 ** 20), extra=[("r", lambda o: T.restriction(o, T.BASE))])        # the pack holds, and its restriction is not taken
        self.assertEqual([checks(doc)[1][k] for k in ("MP1", "MP5", "MP7")], [NOT_READ] * 3)
        for kw in ({"closed_kw": {"risk_data": {"score": 0.25}}}, {"open_kw": {"another": [1e-7]}}):        # no term of the mandate
            self.assertEqual([checks(scenario(**kw))[1][k] for k in ("MP1", "MP2", "MP3")], [NOT_READ, "verified", "verified"])

    def test_what_is_wrong_stays_wrong_beside_such_a_number(self):
        good = scenario(cons=budget(200.5))
        self.assertEqual(checks(good)[0], "chain_incomplete")

        def claim(d):
            next(c for c in d["resolved_claims"]["delegate_payload"][0]["constraints"] if c["type"] == "payment.budget")["max"] = 200.6

        def signature(d):
            head, sig = d["sd_jwt_compact"].split("~")[0].rsplit(".", 1)
            d["sd_jwt_compact"] = d["sd_jwt_compact"].replace(sig, ("B" if sig[0] == "A" else "A") + sig[1:])
        for what, edit in (("the claim is not the signed one", claim), ("the signature", signature), ("another key", lambda d: d["key"].update(jwk=T.OTHER.jwk)),
                           ("a number that no token has", lambda d: d.update(note=1.5)), ("the claim is an integer", lambda d: d["resolved_claims"].update(iat=2 ** 60))):
            doc = copy.deepcopy(good)
            edit(doc["mandate"]["pack"]["artifacts"][0])
            with self.subTest(what):
                v, c, _ = checks(doc)
                self.assertEqual((v, c["MP1"]), ("chain_failed", "failed:ap2_pack_not_valid"))
        doc = scenario(cons=budget(300))                                       # a pack altered without such a number, and with one that is whole
        doc["mandate"]["pack"]["artifacts"][0]["name"] = "another"
        self.assertEqual(checks(doc)[1]["MP1"], "failed:ap2_pack_not_valid")
        doc = scenario(cons=budget(300))                                       # the signed 300 is 300.0 in the pack: not a pack, as before
        next(c for c in doc["mandate"]["pack"]["artifacts"][0]["resolved_claims"]["delegate_payload"][0]["constraints"] if c["type"] == "payment.budget")["max"] = 300.0
        self.assertEqual(checks(doc)[1]["MP1"], "failed:ap2_pack_not_valid")
        doc = scenario(extra=[("p", W.presentation(W.data(), issuer=T.USER, claims={"limit": 1.5}))])        # the signature of who presents a token
        self.assertEqual(checks(doc)[1]["MP1"], NOT_READ)
        token = doc["mandate"]["pack"]["artifacts"][2]
        token["sd_jwt_compact"] = token["sd_jwt_compact"][:-9] + ("B" if token["sd_jwt_compact"][-9] == "A" else "A") + token["sd_jwt_compact"][-8:]
        self.assertEqual(checks(doc)[1]["MP1"], "failed:ap2_pack_not_valid")
        token["kb_jwt"].update(verified=False, signature_ok=False)             # and the pack says so itself, in both places: no contradiction to refuse
        self.assertEqual(checks(doc)[1]["MP1"], "failed:ap2_pack_not_valid")
        doc = scenario(open_kw={"a": 1.5, "b": 2.5})                          # two signed numbers, each in the place of the other
        doc["mandate"]["pack"]["artifacts"][0]["resolved_claims"]["delegate_payload"][0].update(a=2.5, b=1.5)
        self.assertEqual(checks(doc)[1]["MP1"], "failed:ap2_pack_not_valid")
        for kw, check, why in (({"cons": budget(200.5), "cents": 20100}, "MP3", "failed:amount_exceeds_budget"), ({"cons": budget(-200.5)}, "MP3", "failed:amount_exceeds_budget"),
                               ({"cons": budget(200.5), "value": 1}, "MP4", "failed:value_not_the_mandate_amount"), ({"cons": budget(200.5), "nonce": "0x" + "11" * 32}, "MP4", "failed:nonce_not_the_chain_hash"),
                               ({"cons": budget(200.5), "closed_key": T.OTHER}, "MP2", "failed:closed_hop_not_signed_by_the_delegate"),
                               ({"closed_kw": {"payment_amount": {"amount": 12.5, "currency": "USD"}}}, "MP4", "failed:payment_amount_malformed"),
                               ({"open_kw": {"exp": T.NOW + 0.5, "payment_amount": {"amount": 12.5, "currency": "USD"}}}, "MP3", "failed:open_mandate_schema:payment_amount"),
                               ({"closed_kw": {"payment_amount": {"amount": "@@1e400@@", "currency": "USD"}}}, "MP4", "failed:value_not_the_mandate_amount")):
            with self.subTest(kw):
                v, c, _ = checks(scenario(**kw))
                self.assertEqual((v, c[check]), ("chain_failed", why))

    def test_what_the_pack_itself_contradicts(self):
        """Built as a forger would: every token is good and the digest is made again, so that what is asserted fails for its own reason alone."""
        def sealed(pack):
            with am._numbers():
                body = AP2.loads_strict(json.dumps(pack))
                pack["evidence_digest_sha256"] = hashlib.sha256(AP2._canon({k: v for k, v in body.items() if k not in AP2._DIGEST_EXCLUDED})).hexdigest()

        def stand_in(pack):
            """What stood for 200.5 before it was salted: a whole number anybody could work out."""
            n = int.from_bytes(hashlib.sha256(b"200.5").digest(), "big") + (1 << 256)
            next(c for c in pack["artifacts"][0]["resolved_claims"]["delegate_payload"][0]["constraints"] if c["type"] == "payment.budget")["max"] = n

        def checkout(pack):
            """A closed checkout mandate whose checkout_hash is not that of its checkout."""
            t = T.issue({"vct": "mandate.checkout.1", "checkout_jwt": T.OTHER.jws({"alg": "ES256"}, {"ucp": {}, "ap2": {}}), "checkout_hash": "A" * 43})
            p = AP2.parse_sd_jwt(t)
            pack["artifacts"].append(dict(copy.deepcopy(pack["artifacts"][0]), name="co", sd_jwt_compact=t, resolved_claims=AP2.resolve_disclosures(p["payload"], p["disclosures"])))
        for what, edit, want in (("nothing", lambda p: None, NOT_READ), ("bindings", lambda p: p.update(bindings=[]), "failed:ap2_pack_not_valid"),
                                 ("stand-in", stand_in, "failed:ap2_pack_not_valid"), ("checkout", checkout, "failed:ap2_pack_not_valid")):
            doc = scenario(cons=budget(200.5))
            edit(doc["mandate"]["pack"])
            sealed(doc["mandate"]["pack"])
            self.assertEqual(checks(doc)[1]["MP1"], want, what)
        real = AP2.verify_evidence
        with mock.patch.object(AP2, "verify_evidence", lambda *a, **k: dict(real(*a, **k), not_before={"state": "failed"})):
            self.assertEqual(checks(scenario(cons=budget(200.5)))[1]["MP1"], "failed:ap2_pack_not_valid")

    def test_a_limit_with_a_fraction(self):
        """A payment past it is past it, whoever reads the fraction; one within it is not evaluated; what is malformed beside it still is."""
        for edit, want in (({"max": 1249.5}, "failed:amount_out_of_range"), ({"max": 1250.5}, NOT_READ), ({"min": 1250.5}, "failed:amount_out_of_range"), ({"min": 1249.5}, NOT_READ),
                           ({"max": 1250.5, "currency": "EUR"}, "failed:currency_differs"), ({"max": 1250.5, "min": "0"}, "failed:constraint_malformed"), ({"currency": 1.5}, "failed:constraint_malformed")):
            v, c, m = checks(scenario(cons=[dict(T.BASE[0], **edit)]))
            self.assertEqual((v, c["MP1"], c["MP3"]), ("chain_incomplete" if want == NOT_READ else "chain_failed", NOT_READ, want), edit)
            if edit == {"max": 1249.5}:
                self.assertEqual(m["stated"]["amount"], "over")
        again = {"type": "payment.agent_recurrence", "frequency": "MONTHLY", "max_occurrences": 2.5}
        self.assertEqual(checks(scenario(cons=T.BASE + [again]))[1]["MP3"], "failed:recurrence_without_amount_range_or_budget")
        self.assertEqual(dict(checks(scenario(cons=T.BASE + [budget(300)[-1], again]))[2]["constraints"])["constraints[4]"], NOT_READ)

    def test_many_digits_without_the_decimal_module_in_c(self):
        """decimal written in Python refuses more than 4300 digits with a ValueError: a good mandate is not called false for that."""
        def python(text):
            if sum(map(str.isdigit, text)) > 4300:
                raise ValueError("Exceeds the limit (4300 digits) for integer string conversion")
            return decimal.Decimal(text)
        with mock.patch.object(am, "decimal", mock.Mock(wraps=decimal, Decimal=python)):
            self.assertEqual(am._value("300." + "0" * 5000), 300)
            self.assertEqual(am._value("200.5" + "0" * 5000), 200.5)
            self.assertEqual(am._value("9007199254740992." + "0" * 5000), 2 ** 53)
        self.assertEqual(am._value("9007199254740993.5"), 2 ** 53 + 2)        # past 2^53 a fraction is lost in the double, as in the SDK

    def test_a_member_written_twice(self):
        for a, b in (("300.0", "300.0"), ("200.5", "200.5")):
            doc = scenario(cons=budget(300))
            with mock.patch.object(T, "json", Written()):
                o = T.issue(T.open_content([{"type": "payment.budget", "currency": "USD", "max": '@@%s, "max": %s@@' % (a, b)}]))
            doc["mandate"]["pack"]["artifacts"][0]["sd_jwt_compact"] = o
            self.assertEqual(checks(doc)[1]["MP1"], "failed:ap2_pack_not_valid")

    def test_times_with_a_fraction(self):
        pair = scenario(open_kw={"exp": T.NOW + 10.5})
        for t, want in ((T.NOW + 10, "verified"), (T.NOW + 11, "failed:paid_after_mandate_expiry")):
            res, _, rep = T.direct(pair, t)
            self.assertEqual((res["MP6"], rep["time"]["exp"]), (want, T.NOW + 10.5))
        self.assertEqual(T.direct(scenario(open_kw={"nbf": T.NOW + 10.5}), T.NOW + 10)[0]["MP6"], "failed:paid_before_mandate_validity")
        for bad in ("1", None, True, [1.5]):
            self.assertEqual(T.direct(scenario(open_kw={"nbf": bad}), T.NOW)[0]["MP6"], "failed:malformed")

    def test_the_other_readers_of_a_token(self):
        mod = am._load()[0]
        for text, v in (("300.0", 300), ("200.5", 200.5), ("1e400", 10 ** 309), ("-1e400", -10 ** 309), ("1e-999999999", 0), ("9007199254740993.0", 2 ** 53 + 1)):
            m = scenario(cons=budget(text))["mandate"]
            got = apc_guard._hop(mod, m, "open_payment")[0]["constraints"][-1]["max"]
            self.assertEqual((got, type(got)), (v, type(v)))
            self.assertFalse(apc_spend._hides_an_instrument(mod, m, "open_payment"))
            with self.assertRaises(AP2.Ap2EvidenceError):            # outside `_numbers` the pack is as published
                mod.parse_sd_jwt(m["pack"]["artifacts"][0]["sd_jwt_compact"]) and mod.resolve_disclosures({"x": 1}, ["WyJhIiwgMS41XQ"])
        self.assertEqual(apc_bank.read_mandate(scenario(cons=budget("300.0"))["mandate"], T.USER.jwk)["amount"], 1250)
        with self.assertRaisesRegex(ValueError, NOT_READ):
            apc_bank.read_mandate(scenario(cons=budget("200.5"))["mandate"], T.USER.jwk)

    def test_spend(self):
        """apc_spend.py counts the payments of a budget of 100.0 USD as it does for 100: within it, and past it. With 100.5 it does not say
        that the mandate is broken, nor that it is respected."""
        t = S.Terms("ask")
        t.setUp()
        self.addCleanup(t.tearDown)

        def answer(mx, cents):
            with written():
                o = t.opened([S.RANGE, S.budget(mx), S.again(), t.only])
                docs = [t.pay(o, c) for c in cents]
            return t.ask(docs, t.said([(d, T.NOW + 60 * (i + 1)) for i, d in enumerate(docs)]))
        for cents, want in (((5000, 5000), "mandate_respected"), ((5000, 5000, 1), "budget")):
            for mx in (100, 100.0):
                self.assertEqual(answer(mx, cents), want)
        self.assertEqual(answer(100.5, (5000, 5000, 100)), "check_open:MP1,MP5,MP7")

    def test_the_guard(self):
        """And the status list of a mandate, whose own times can have a fraction: none of it is an error of the mandate."""
        for mx, want in ((100, "pay"), (100.0, "pay"), (100.5, "check_open:" + ",".join(k + "=" + NOT_READ for k in ("MP1", "MP5", "MP7")))):
            with written():
                doc = G.pay(G.opened([G.RANGE, G.budget(mx)]))
            self.assertEqual(G.ask(doc, unit="major"), want, mx)
        for iat, mp1, said in ((float(T.NOW - 10), "verified", "says `valid`"), (T.NOW - 10.5, NOT_READ, "is not told")):
            with written(), mock.patch.object(AP2, "check_status_snapshot", lambda *a, **k: {}):        # ap2-evidence-pack would not make the second
                o = G.names_a_list(T.open_content(T.BASE))
                hop, chain = T.present(o, T.closed_content())
                doc = dict(scenario(), mandate={"profile": am.PROFILE, "pack": G.sealed_pack(o, hop, iat), "chain": chain})
            c, notes, _ = T.direct(doc, T.NOW)
            if mp1 == "verified":
                self.assertIsNone(apc_guard.status_unknown(am._load()[0], doc["mandate"], ["open_payment"], T.NOW, T.OTHER.jwk, 3600))
            self.assertEqual((c["MP1"], c["MP2"], [said in n for n in notes if n.startswith("MP2")]), (mp1, "verified", [True]))

    def test_a_presentation_of_an_eu_wallet(self):
        td = W.data()
        W.sca.read_presentation(W.presentation(td, claims={"limit": 10.0}), td, W.ISSUER.jwk)
        for claims, key, why in (({"limit": 10.5}, W.ISSUER, "holds a number"), ({"exp": W.IAT - 10.5}, W.ISSUER, "holds a number"), ({"limit": 10.5}, T.OTHER, "does not verify"), ({"exp": W.IAT - 10.0}, W.ISSUER, "does not verify")):
            with self.assertRaisesRegex(ValueError, why):
                W.sca.read_presentation(W.presentation(td, claims=claims), td, key.jwk)


if __name__ == "__main__":
    unittest.main()
