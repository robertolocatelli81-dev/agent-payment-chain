"""Found by the review of 0.27.0 before its release (SPEC 32.50 (g), 32.52 (d), 32.56 (d), 32.61 (d)). Invented data, as tests/test_sca.py and tests/test_bank.py."""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import apc_siglib  # noqa: E402
import apc_spend  # noqa: E402
from tests import test_witness as W  # noqa: E402
try:
    from tests import test_bank as B, test_sca as S  # noqa: E402
    WHY = ""
except unittest.SkipTest as e:        # ap2-evidence-pack or cryptography is absent: the tests of the bank's documents skip, the other two run
    B, S, WHY = None, None, str(e)[:200]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READERS = """
import base64, sys
sys.modules["_json"] = None
import json
assert json.decoder.c_scanstring is None
import apc_verify, apc_registry, apc_ap2, apc_mcp, apc_block, apc_bank, apc_sca
def refused(f, text):
    try:
        f(text)
    except (ValueError, apc_verify.Refusal, apc_registry.Bad, apc_bank.Refused):
        return True
    return False
readers = {"verify": apc_verify.strict_json, "registry": apc_registry.strict_json, "ap2": apc_ap2._json, "mcp": apc_mcp.parse_line,
           "bank": lambda t: apc_bank._json(t.encode(), "not_json"), "sca": lambda t: apc_sca.read_transaction(base64.urlsafe_b64encode(t.encode()).decode().rstrip("="))}
bad = ['{"a":"\\\\u+041"}', '{"a":"\\\\u 041"}', '{"a":"\\\\u0_41"}', '{"a":"\\\\u-041"}', '{"\\\\u+061":1,"a":2}', '{"a":"\\\\\\\\\\\\u+041"}', '{"a":"\\\\u004"}']
good = ['{"a":"\\\\u0041"}', '{"a":"\\\\\\\\u+041"}', '{"a":"\\\\\\\\\\\\u00e9\\\\uD83D\\\\uDE00"}']
print(json.loads('"\\\\u+041"') if sys.version_info < (3, 12) else "A")      # the control: json alone reads a letter there
for name, f in readers.items():
    print(name, [refused(f, t) for t in bad], [refused(f, t) for t in (good if name != "sca" else [])])
"""


class Review(unittest.TestCase):
    @unittest.skipUnless(B, WHY)
    def test_a_response_created_before_the_user_confirmed(self):
        """before: `as_authorised`, exit 0, for a payment that the bank made a month before the user saw the amount"""
        edge = S.IAT - apc_spend.CLOCK_TOLERANCE
        self.assertEqual(S.ask(responses=[S.body(created=edge)])["verdict"], "as_authorised")
        for when in (edge - 1, S.IAT - 3600, S.IAT - 30 * 86400):
            r = S.ask(responses=[S.body(created=when)])
            self.assertEqual((r["verdict"], r["reasons"][0], r["payments"], S.three(r)), ("not_established", "a_payment_before_the_authorisation_has_the_reference", 0, ("not_shown",) * 3), when)
        r = S.ask(responses=[S.body(created=S.IAT - 3600), S.body()])       # the one after it is the payment
        self.assertEqual((r["verdict"], r["payments"]), ("not_established", 1), r)

    @unittest.skipUnless(B, WHY)
    def test_a_statement_beside_a_signed_response(self):
        """before: `not_as_authorised`, `another_payee` on a statement's word against the bank's signature; and `as_authorised` with payee `not_shown`"""
        r = S.ask(responses=[S.body()], statements=[B.camt([S.entry(payee=B.ELSE)])])
        self.assertEqual((r["verdict"], r["breaches"], r["reasons"], S.three(r)), ("not_established", [], ["the_documents_disagree"], ("equal",) * 3))
        r = S.ask(responses=[S.body()], statements=[B.camt([S.entry(payee=None)])])
        self.assertEqual((r["verdict"], S.three(r)), ("as_authorised", ("equal",) * 3))
        r = S.ask(responses=[S.body()], statements=[B.camt([S.entry("12.51")])])
        self.assertEqual((r["verdict"], r["reasons"]), ("not_established", ["the_documents_disagree"]))
        # one payment of the bank told in two ways by two signed responses: neither is taken, and one told twice in one way is one payment
        for kw in ({"amount": "12.51"}, {"ccy": "GBP"}, {"payee": B.ELSE}, {"created": S.IAT + 61}, {"status": "RJCT"}):
            r = S.ask(responses=[S.body(ident="one"), S.body(ident="one", **kw)])
            self.assertEqual((r["verdict"], r["breaches"], r["reasons"][0], r["payments"]), ("not_established", [], "the_documents_disagree", 0), kw)
        r = S.ask(responses=[S.body(ident="one"), S.body(ident="one")])
        self.assertEqual((r["verdict"], r["payments"]), ("as_authorised", 1))
        r = S.ask(statements=[B.camt([S.entry(payee=B.ELSE)])])              # alone, the statement is compared as before
        self.assertEqual((r["verdict"], [(b["breach"], b["evidence"]) for b in r["breaches"]]), ("not_as_authorised", [("another_payee", B.ab.STATED)]))

    @unittest.skipUnless(B, WHY)
    def test_a_return_of_a_part_hides_no_payment(self):
        """before: two payments and a return of 0.01 in an unsigned statement were `not_established`, not `paid_twice`"""
        back = lambda amount="12.50", **k: S.entry(amount, side="CRDT", tx="<RtrInf/>", **k)
        r = S.ask(responses=[S.body(), S.body()], statements=[B.camt([back("0.01")])])
        self.assertEqual((r["verdict"], [(b["breach"], b["evidence"]) for b in r["breaches"]]), ("not_as_authorised", [("paid_twice", B.ab.SIGNED)]))
        r = S.ask(statements=[B.camt([S.entry(), S.entry(), back("12.49")])])
        self.assertEqual((r["verdict"], [(b["breach"], b["evidence"]) for b in r["breaches"]]), ("not_as_authorised", [("paid_twice", B.ab.STATED)]))
        r = S.ask(responses=[S.body(), S.body()], statements=[B.camt([back()])])        # the whole of one: as before
        self.assertEqual((r["verdict"], r["breaches"], r["reasons"]), ("not_established", [], ["a_payment_came_back"]))
        r = S.ask(statements=[B.camt([S.entry(), S.entry(), S.entry(), back("12.49"), back("12.51")])])     # 25.00 back in two parts: two of three
        self.assertEqual((r["verdict"], r["breaches"]), ("not_established", []))
        twice = lambda r: (r["verdict"], [(b["breach"], b["evidence"]) for b in r["breaches"]])  # noqa: E731
        # whose word says twice: the statement's, where the bank signed one payment only, or one after what came back
        self.assertEqual(twice(S.ask(responses=[S.body()], statements=[B.camt([S.entry(), S.entry()])])), ("not_as_authorised", [("paid_twice", B.ab.STATED)]))
        self.assertEqual(twice(S.ask(responses=[S.body(), S.body()], statements=[B.camt([S.entry(), S.entry(), S.entry(), back()])])), ("not_as_authorised", [("paid_twice", B.ab.STATED)]))
        self.assertEqual(twice(S.ask(responses=[S.body(), S.body(), S.body()], statements=[B.camt([back()])])), ("not_as_authorised", [("paid_twice", B.ab.SIGNED)]))
        # as many movements stated as signed: the returns are set against the signed amounts, not against the statement's
        self.assertEqual(twice(S.ask(responses=[S.body(), S.body()], statements=[B.camt([S.entry("0.01"), S.entry("0.01"), back("0.02")])])), ("not_as_authorised", [("paid_twice", B.ab.SIGNED)]))
        self.assertEqual([apc_bank_undone(*a) for a in (([], [5]), ([5], [5, 5]), ([4], [5, 5]), ([4, 1], [5, 5]), ([20], [5, 5]), ([5, 5, 5], [5]), ([1], [None, 5]))], [0, 1, 0, 1, 1, 1, 1])

    @unittest.skipUnless(B, WHY)
    def test_another_currency_and_the_edge_of_a_booking(self):
        """not tried before: the three lines of a debit in another currency, and a booking at the edge of the tolerance"""
        asked = lambda a, c="EUR": "<AmtDtls><InstdAmt><Amt Ccy='%s'>%s</Amt></InstdAmt></AmtDtls>" % (c, a)        # noqa: E731
        for e, verdict, three, breaches, first in ((S.entry("10.70", ccy="GBP", tx=asked("12.50")), "not_established", ("equal",) * 3, [], "the_debit_is_in_another_currency"),
                                                 (S.entry("10.70", ccy="GBP", tx=asked("12.60")), "not_as_authorised", ("differs", "equal", "equal"), ["another_amount"], "the_debit_is_in_another_currency"),
                                                 (S.entry("12.50", ccy="GBP"), "not_established", ("not_shown", "not_shown", "equal"), [], "the_amount_is_in_another_currency"),
                                                 (S.entry("12.50", ccy="GBP", tx=asked("12.50", "USD")), "not_as_authorised", ("not_shown", "differs", "equal"), ["another_currency"], "the_statement_is_not_signed"),
                                                 (S.entry("12.50", tx=asked("99.00")), "not_established", ("equal",) * 3, [], "the_statement_is_not_signed")):
            r = S.ask(statements=[B.camt([e], "054")])
            self.assertEqual((r["verdict"], S.three(r), [b["breach"] for b in r["breaches"]], r["reasons"][0]), (verdict, three, breaches, first), e)
        s = B.ab.read_statement(B.camt([S.entry()]))
        last = s["moves"][0]["booked"][1]
        for iat, early in ((last + apc_spend.CLOCK_TOLERANCE, False), (last + apc_spend.CLOCK_TOLERANCE + 1, True), (last + 1, False)):
            r = S.sca.judge(S.sca.read_transaction(S.data()), S.REF, [s], [], iat=iat)
            self.assertEqual(("a_payment_before_the_authorisation_has_the_reference" in r["reasons"], r["payments"]), (early, 0 if early else 1), iat)

    def test_an_escape_that_is_not_four_hexadecimal_digits(self):
        """json without its C module: up to Python 3.11 "\\u+041" was "A" (and a member name written so was not seen as repeated); 0.26.1 too"""
        self.assertTrue(all(apc_siglib.json_escape_not_hex(t) for t in ('"\\u+041"', b'"\\u 041"', '"\\\\\\u0_41"', '"\\u004"', '"\\u')))
        self.assertFalse(any(apc_siglib.json_escape_not_hex(t) for t in ('"\\u0041"', '"\\\\u+041"', '"\\\\\\\\u"', '"u+041"', b'"\\uD83D\\uDE00"')))
        r = subprocess.run([sys.executable, "-B", "-c", READERS], cwd=ROOT, capture_output=True, text=True, timeout=120)
        lines = r.stdout.split("\n")
        self.assertEqual((r.returncode, lines[0]), (0, "A"), r.stderr[-800:])
        self.assertEqual(lines[1:-1], ["%s %r %r" % (k, [True] * 7, [False] * 3) for k in ("verify", "registry", "ap2", "mcp", "bank")] + ["sca %r []" % ([True] * 7)])

    def test_a_payment_number_before_two_payments(self):
        """before: two payments of one copy, counted as one copy paid, exit 0"""
        d = W.signed()
        n, ask = W.number(d, "report"), lambda blocks: W.Witness.ask(None, d, blocks)
        for blocks in ([[], W.pay(n, 5) + W.pay(n, 5)], [[], W.pay(n, 5), W.pay(n, 5)]):
            r = ask(blocks)
            self.assertEqual((r["verdict"], r["reason"], "mandate" in r), ("not_established", "a_payment_number_is_used_twice", False))
        r = ask([[], W.pay(n, 5), W.pay(bytes(32), 5) + W.pay(bytes(32), 5)])       # a number of no purchase, twice: left open as before
        self.assertEqual((r["verdict"], r["mandate"]["copies_paid"], len(r["others"]["payments"])), ("payments_within_the_mandate", 1, 2))

    def test_the_number_is_the_token_s_and_the_payer_s_and_the_exit_codes(self):
        """not tried before: a number logged by another contract or for another account; the edges of the tolerance; exit 0 and exit 1 of the program"""
        import contextlib
        import io
        import json
        import tempfile
        d, w = W.signed(), W.w
        n, t, key = W.number(d, "report"), bytes.fromhex(W.TOKEN[2:]), W.apc_solana.ed25519_public(W.SEED)
        m = w.read_mandate(d, key)
        ask = lambda blocks, **kw: W.Witness.ask(None, d, blocks, **kw)      # noqa: E731
        for log in ([bytes(20), [w.USED, W.word(W.PAYER), n], b""], [t, [w.USED, W.word(W.OTHER), n], b""], [t, [w.TRANSFER, W.word(W.PAYER), n], b""], [t, [w.USED, W.word(W.PAYER), n, n], b""]):
            r = ask([[], [log] + W.pay(None, 5)])
            self.assertEqual((r["verdict"], r["mandate"]["payments"], [x["number"] for x in r["others"]["payments"]]), ("payments_within_the_mandate", [], [None]), log)
        tol = w.apc_spend.CLOCK_TOLERANCE
        lo, hi = int(m["from"]), int(m["until"])
        for when, over in ((lo - tol, []), (lo - tol - 1, ["paid_before_the_mandate"]), (hi + tol, []), (hi + tol + 1, ["paid_after_the_mandate"])):
            start = min(when, lo) - 20
            r = ask([[], W.pay(n, 5)], start=start, step=when - start)
            self.assertEqual((r["mandate"]["payments"][0]["time"], r["mandate"]["payments"][0]["over"], r["verdict"]), (when, over, "mandate_exceeded" if over else "payments_within_the_mandate"), when)
        self.assertEqual(ask([[], W.pay(n, 5)], start=lo + 1)["reason"], "the_blocks_start_after_the_mandate")
        self.assertNotIn("reason", ask([[], W.pay(n, 5)], start=lo))
        with tempfile.TemporaryDirectory() as tmp:
            for name, units, want in (("in", 5, 0), ("over", 60000, 1)):
                f, last = W.chain([[], W.pay(n, units)])
                for k, v in (("m", d), ("b", f)):
                    with open(os.path.join(tmp, name + k), "w", encoding="utf-8") as fh:
                        json.dump(v, fh)
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    rc = w.main(["x", "--user-key", key.hex(), "--first-block", "5", "--last-block", "6", "--last-hash", "0x" + last.hex(), os.path.join(tmp, name + "m"), os.path.join(tmp, name + "b")])
                self.assertEqual((rc, json.loads(out.getvalue())["verdict"]), (want, "mandate_exceeded" if want else "payments_within_the_mandate"))

    def test_what_stands_between_a_number_and_its_payment(self):
        """not tried before (the case of two authorisations of one amount in one transaction): a number is of the payment just after it, whatever else the transaction logs"""
        d, w, t = W.signed(), W.w, bytes.fromhex(W.TOKEN[2:])
        n = W.number(d, "report")
        ask = lambda logs, doc=d: W.Witness.ask(None, doc, [[], logs])      # noqa: E731
        mine = lambda r: [(x["index"], x["purchase"]) for x in r["mandate"]["payments"]]     # noqa: E731
        used, paid = W.pay(n, 5)
        foreign, of_another_token = [bytes(20), [b"\x07" * 32, W.word(W.OTHER), n], b"x"], [bytes(20), paid[1], paid[2]]
        self.assertEqual(mine(ask([foreign, used, paid, foreign])), [(2, "report")])                    # a log of another contract before the pair, and after it
        self.assertEqual(mine(ask([foreign])), [])                                                      # the number in the log of another contract, and no payment: nothing of the mandate
        self.assertEqual(mine(ask(W.pay(bytes(32), 5) + [used, paid])), [(3, "report")])                # after a payment of another number, in one transaction
        for between in (foreign, of_another_token, [t, [w.USED, W.word(W.PAYER), bytes(32)], b""], [t, [w.TRANSFER, W.word(W.OTHER), W.word(W.SHOP)], paid[2]], [t, [w.TRANSFER, W.word(W.PAYER), W.word(W.SHOP)], bytes(32)],
                        [t, [w.TRANSFER, W.word(W.PAYER), W.word(W.PAYER)], paid[2]], [t, paid[1] + [n], paid[2]]):
            for logs in ([used, between, paid], [used, between], [paid, used]):
                r = ask(logs)
                self.assertEqual((r["verdict"], r["reason"]), ("not_established", "a_payment_number_is_used_and_no_payment_follows:6"), (between, len(logs)))
        whole = W.resign(dict(d, valid_until="2026-12-24T04:26:40+00:00"))        # an end with no fraction: the second of the edge is within
        m = w.read_mandate(whole, W.apc_solana.ed25519_public(W.SEED))
        self.assertEqual(m["until"], int(m["until"]))
        for when, over in ((int(m["until"]) + w.apc_spend.CLOCK_TOLERANCE, []), (int(m["until"]) + w.apc_spend.CLOCK_TOLERANCE + 1, ["paid_after_the_mandate"])):
            start = int(m["from"]) - 20
            r = W.Witness.ask(None, whole, [[], W.pay(W.number(whole, "report"), 5)], start=start, step=when - start)
            self.assertEqual(r["mandate"]["payments"][0]["over"], over, when)

    def test_the_report_of_the_eleven_checks_exits_with_2_when_none_is_not_met(self):
        """not tried before: the exit code 2 of apc_profile.py, on the example of this repository, which has no mandate"""
        import contextlib
        import io
        import json
        import apc_profile
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = apc_profile.main(["x", "--user-key", os.path.join(ROOT, "tests", "fixtures_spend", "base_sepolia_user.json"), os.path.join(ROOT, "examples", "base_sepolia_usdc.json")])
        got = {v["result"] for v in json.loads(out.getvalue())["checks"].values()}
        self.assertEqual((rc, got), (2, {"not_shown", "out_of_scope"}))

    @unittest.skipUnless(B, WHY)
    def test_the_exit_code_of_the_reader_s_cap(self):
        """not tried before: `over_the_reader_s_cap` is exit 1 (SPEC 32.59 (a)), on the three payments of tests/fixtures_spend"""
        import contextlib
        import io
        import json
        d = os.path.join(ROOT, "tests", "fixtures_spend")
        args = ["x", "--user-key", os.path.join(d, "base_sepolia_user.json"), "--asked", "base", "--asked", "publicnode"] + [a for n in "12" for a in ("--statement", os.path.join(d, "base_sepolia_node%s_format2.json" % n))]
        for cap, want, verdict in (("20/999999999", 0, "mandate_respected"), ("19/999999999", 1, "over_the_reader_s_cap"), ("9/1", 0, "mandate_respected"), ("8/1", 1, "over_the_reader_s_cap")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = apc_spend.main(args + ["--period-cap", cap] + [os.path.join(d, "base_sepolia_%s.json" % n) for n in "024"])
            self.assertEqual((rc, json.loads(out.getvalue())["verdict"]), (want, verdict), cap)

    def test_over_is_said_only_above_a_limit_in_the_same_currency(self):
        """`amount_over_the_mandate` is exit 1 (SPEC 32.53): under a minimum, at the limit, in another currency or against a limit that is no integer it is `differs`"""
        import apc_mandate
        fail, price = [("constraints[0]", "failed:amount_out_of_range")], [("preset.payment_amount", "failed:amount_mismatch")]
        top = lambda mx, **kw: [dict({"type": "payment.amount_range", "max": mx, "currency": "USD"}, **kw)]  # noqa: E731
        usd = lambda u, c="USD": {"amount": u, "currency": c}  # noqa: E731
        for cons, paid, exact, out, want in ((top(1000, min=500), usd(100), None, fail, "differs"), (top(1000), usd(1001), None, fail, "over"), (top(1000), usd(1000), None, fail, "differs"),
                                             (top(1000), usd(2000, "EUR"), None, fail, "differs"), ([], usd(900), usd(1000), price, "differs"), ([], usd(1100), usd(1000), price, "over"),
                                             ([], usd(1100, "EUR"), usd(1000), price, "differs"), (top("1000"), usd(1001), None, fail, "differs"), (top(True), usd(5), None, fail, "differs"),
                                             (top(2000) + top(1000), usd(1001), None, [("constraints[0]", "verified"), ("constraints[1]", fail[0][1])], "over"),
                                             (top(1000, min=700) + [{"type": "payment.budget", "max": 500, "currency": "USD"}], usd(600), None, fail, "differs")):       # the top of a term of another kind is no limit of a payment
            oc = dict({"constraints": cons}, **({"payment_amount": exact} if exact else {}))
            self.assertEqual(apc_mandate.stated(oc, {"payment_amount": paid}, out)["amount"], want, (cons, paid, exact))

    @unittest.skipUnless(B, WHY)
    def test_the_order_and_the_chain_of_the_eleven_checks(self):
        """not tried before: O4 with no order named in the mandate, and the two reasons of O3"""
        import copy
        import apc_profile
        from tests import test_mandate as T
        ask = lambda doc: {k: (v["result"], v["reason"]) for k, v in apc_profile.profile(copy.deepcopy(doc), T.USER.jwk)["checks"].items()}  # noqa: E731
        self.assertEqual(ask(T.scenario()[0])["O4"], ("met", "the_nonce_is_the_hash_of_the_mandate_that_names_the_order"))
        for tid in ("", None):
            self.assertEqual(ask(T.scenario(closed_kw={"transaction_id": tid})[0])["O4"], ("not_met", "the_mandate_names_no_order"), tid)
        net = T.scenario()[0]["payment_payload"]["accepted"]["network"]
        for iid, chain in ((net + ":0x" + "33" * 20, True), (net, False), ("eip155:1:0x" + "33" * 20, False), (net + ":0x" + "33" * 20 + ":x", False), ("x402-base-usdc", False)):
            inst = dict(T.INSTRUMENT, id=iid)
            doc = T.scenario([T.BASE[0], {"type": "payment.allowed_payment_instruments", "allowed": [dict(T.INSTRUMENT, id="another"), inst]}], closed_kw={"payment_instrument": inst})[0]
            self.assertEqual(ask(doc)["O3"], ("not_met", "the_mandate_names_the_chain_and_no_token" if chain else "the_mandate_names_neither_the_chain_nor_the_token"), iid)


def apc_bank_undone(backs, amounts):
    return B.ab._undone([{"units": u, "ccy": "EUR"} for u in backs], amounts, "EUR")


if __name__ == "__main__":
    unittest.main()
