"""SPEC 32.20 (a), (b), (c): the block time has a bound everywhere it is read, and the report shows the times MP6 compares.

(a) apc_verify, apc_permit2 and apc_mandate.check take no block time past 9999-12-31T23:59:59Z, as apc_drafts2 does
since 0.21.10 (32.19 (h)). Until 0.21.10 a header whose timestamp is 2^63 or more, which B1 verifies on a block on no
chain, made time.gmtime raise OverflowError when a mandate carried a payment.execution_date constraint: verdict `error`.
(b) the x402 PR 3220 profile's AU5 reads the block time only when B1 verified the header, and within the bound, as
VM5 does (32.19 (h)); until 0.21.10 it read the header's timestamp whatever B1 said, and a year past 9999 compared as
text.
(c) the report's `mandate` member carries `time`: the block time B1 proves (seconds and UTC text) and O's `exp` and
`nbf` as MP6 takes them, so that a reader can apply its own rule (a dispute policy that compares UTC dates).
Run from the root: python3 -m unittest tests.test_amend02111"""
import base64
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_drafts3 as d3  # noqa: E402
import apc_mandate as am  # noqa: E402
import apc_verify as av  # noqa: E402

BOUND = 253402300799                      # 9999-12-31T23:59:59Z
PAYER = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
PAY_TO = "0x209693bc6afc0c5328ba36faf03c514ef312287c"
ASSET = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"


def windows_gmtime():
    """time.gmtime with the range it has on Windows (through 3000-12-31T23:59:59Z, then OSError), on any platform."""
    import time
    from unittest import mock
    real = time.gmtime

    def gmtime(t=None):
        if t is not None and t > 32535215999:
            raise OSError(22, "Invalid argument")
        return real() if t is None else real(t)
    return mock.patch.object(time, "gmtime", gmtime)


class Bound(unittest.TestCase):
    def test_the_bound_is_9999_12_31_and_both_modules_name_it(self):
        import calendar
        self.assertEqual(calendar.timegm((9999, 12, 31, 23, 59, 59)), BOUND)
        self.assertEqual((av.MAX_BLOCK_TIME, am.MAX_BLOCK_TIME), (BOUND, BOUND))


class Au5(unittest.TestCase):
    """p3220 on a document built here (no bundle of the corpus): only AU5 is looked at."""

    def setUp(self):
        import apc_solana as sol
        with open(os.path.join(ROOT, "sources", "x402_prs_20261026", "authority-vectors.json"), encoding="utf-8") as fh:
            v = json.load(fh)
        self.m = dict(v["modelA"]["mandate"], subject=PAYER, asset=ASSET, recipients=[PAY_TO], cap="1000000",
                      perPayment="5000")
        seed = d3._b64u(v["keys"]["issuer"]["seedB64url"])
        self.sig = base64.urlsafe_b64encode(sol.ed25519_sign(seed, b"x402-mandate/1\n" + d3._jcs(self.m).encode())) \
            .rstrip(b"=").decode()
        self.nonce = d3.mandate_binding(d3.mandate_digest(self.m), "pay-001")

    def au5(self, b1, ts):
        doc = {"bundle_version": "apc-0.3",
               "payment_payload": {"accepted": {"network": "eip155:8453", "asset": ASSET, "payTo": PAY_TO, "amount": "2000"},
                                   "payload": {"authorization": {"from": PAYER, "nonce": self.nonce}}},
               "settlement": {"success": True, "transaction": "0x" + "ab" * 32},
               "inclusion": {"block_header": {"timestamp": hex(ts)}}}
        taken = {"draft_artifacts": [{"profile": d3.P3220, "artifact": {
            "envelope": {"mandate": self.m, "alg": "Ed25519", "sig": self.sig}, "paymentId": "pay-001"}}]}
        out = d3.p3220(doc, {"checks": {"B1": b1}}, None, taken)
        self.assertEqual(out["AU1[0]"], "verified")          # the case is the one meant: a valid mandate, signed
        return out["AU5[0]"]

    def test_block_time_proven_by_b1(self):
        self.assertEqual(self.m["notAfter"], "2027-01-01T00:00:00Z")
        self.assertEqual(self.au5("verified", 1798761599), "verified")                         # 2026-12-31T23:59:59Z
        self.assertEqual(self.au5("verified", 1798761600), "failed:expired_at_settlement")     # notAfter itself
        self.assertEqual(self.au5("verified", BOUND), "failed:expired_at_settlement")

    def test_no_block_time_without_b1(self):
        for b1 in ("failed:header_hash_not_the_block_hash", "not_evaluated:absent:no_inclusion", None):
            with self.subTest(b1):
                self.assertEqual(self.au5(b1, 1798761599), "not_evaluated:absent:no_block_time")
                self.assertEqual(self.au5(b1, 1798761600), "not_evaluated:absent:no_block_time")

    def test_no_block_time_past_the_bound(self):
        # 10000-01-01T00:00:00Z compared as text with "2027-..." read as earlier ("1" < "2"); 2^63 raised OverflowError
        for ts in (BOUND + 1, 2 ** 63, 2 ** 64 - 1):
            with self.subTest(ts):
                self.assertEqual(self.au5("verified", ts), "not_evaluated:absent:no_block_time")


class MandateTimes(unittest.TestCase):
    """apc_mandate.check on the published fixtures (tests/fixtures_mandate), with the block time given here."""

    @classmethod
    def setUpClass(cls):
        # SPEC 32.12 (i): without the pack the class is skipped with the reason; under APC_REQUIRE_DEPS=1 it fails
        if am._load()[0] is None:
            why = "ap2-evidence-pack v1.14.0 not loaded (APC_AP2EV): " + str(am._load()[2])
            if os.environ.get("APC_REQUIRE_DEPS") == "1":
                raise AssertionError("APC_REQUIRE_DEPS=1 and the dependency is not usable: " + why)
            raise unittest.SkipTest(why)

    def check(self, name, btime):
        with open(os.path.join(ROOT, "tests", "fixtures_mandate", name), encoding="utf-8") as fh:
            doc = json.load(fh)
        member = am.parse_member(doc["mandate"])
        au = doc["payment_payload"]["payload"]["authorization"]
        acc = doc["payment_payload"]["accepted"]
        res, _notes, rep = am.check(member, au, acc, btime)
        return res, rep

    def limits(self, name):
        _res, rep = self.check(name, None)
        return rep["time"]["exp"], rep["time"]["nbf"]

    def test_no_time_when_mp6_is_not_evaluated(self):
        res, rep = self.check("chain_one_hop.json", 1800000000)          # MP2 fails: MP3-MP7 are not evaluated
        self.assertEqual((res["MP2"], res["MP6"]), ("failed:chain_not_two_hops", "not_evaluated:chain_not_verified"))
        self.assertNotIn("time", rep)

    def test_the_report_carries_the_times_mp6_compares(self):
        exp, nbf = self.limits("base.json")
        self.assertIsInstance(exp, int)
        res, rep = self.check("base.json", exp)
        self.assertEqual(res["MP6"], "verified")
        import time
        self.assertEqual(rep["time"], {"block_time": exp, "block_time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                          time.gmtime(exp)),
                                       "exp": exp, "nbf": nbf})
        res, rep = self.check("base.json", exp + 1)
        self.assertEqual((res["MP6"], rep["time"]["block_time"]), ("failed:paid_after_mandate_expiry", exp + 1))

    def test_no_block_time(self):
        res, rep = self.check("base.json", None)
        self.assertEqual(res["MP6"], "not_evaluated:no_block_time")
        self.assertEqual((rep["time"]["block_time"], rep["time"]["block_time_utc"]), (None, None))

    def test_exp_and_nbf_are_the_ones_mp6_takes(self):
        """O with `exp` and `nbf` at the top level and in the Mandate Content: the report carries the earlier exp and
        the later nbf, whichever place holds them, and MP6 turns exactly there; one of them not a JSON integer: both
        null, MP6 failed:malformed."""
        from tests import test_mandate as tm
        now = tm.NOW

        def run(top, content, btime):
            oc = tm.open_content(tm.BASE, **content)
            if "exp" not in content:
                del oc["exp"]
            o = tm.issue(oc, top=top)
            hop, chain = tm.present(o, tm.closed_content(1250))
            doc = {"bundle_version": "apc-0.1", "payment_payload": tm.payload(chain, 1250 * 10000),
                   "mandate": {"profile": am.PROFILE, "chain": chain, "pack": tm.pack(
                       [("open_payment", o), ("closed_payment", hop)],
                       {"open_payment": tm.USER.jwk, "closed_payment": tm.AGENT.jwk})}}
            res, _notes, rep = tm.direct(doc, btime=btime)
            self.assertEqual((res["MP1"], res["MP2"]), ("verified", "verified"))
            return res["MP6"], rep["time"]["exp"], rep["time"]["nbf"]

        early, late = {"exp": now + 100, "nbf": now - 50}, {"exp": now + 3600, "nbf": now - 10}
        for top, content in ((early, late), (late, early)):
            with self.subTest(top=top):
                self.assertEqual(run(top, content, now + 100), ("verified", now + 100, now - 10))
                self.assertEqual(run(top, content, now + 101)[0], "failed:paid_after_mandate_expiry")
                self.assertEqual(run(top, content, now - 10)[0], "verified")
                self.assertEqual(run(top, content, now - 11)[0], "failed:paid_before_mandate_validity")
        self.assertEqual(run({}, {"exp": now + 100}, now), ("verified", now + 100, None))
        self.assertEqual(run({"nbf": now - 10}, {}, now), ("verified", None, now - 10))
        self.assertEqual(run({}, {}, None), ("verified", None, None))
        for top, content in (({"nbf": now - 10}, {"exp": True}), ({"nbf": now - 10}, {"exp": "soon"}),
                             ({"nbf": now - 10}, {"exp": now + 100, "nbf": None}), ({"nbf": False}, {"exp": now + 100})):
            with self.subTest(top=top, content=content):
                self.assertEqual(run(top, content, now), ("failed:malformed", None, None))

    def test_past_the_bound_is_no_block_time(self):
        for bt in (BOUND + 1, 2 ** 63, 2 ** 64 - 1):
            with self.subTest(bt):
                res, rep = self.check("base.json", bt)
                self.assertEqual(res["MP6"], "not_evaluated:no_block_time")
                self.assertIsNone(rep["time"]["block_time"])
        res, rep = self.check("base.json", BOUND)
        self.assertEqual((res["MP6"], rep["time"]["block_time_utc"]),
                         ("failed:paid_after_mandate_expiry", "9999-12-31T23:59:59Z"))

    def test_the_utc_text_does_not_need_the_platform_gmtime(self):
        # Windows: time.gmtime raises OSError past 3000-12-31T23:59:59Z (the CRT's _gmtime64_s); given that range here
        with windows_gmtime():
            for bt, text in ((32535215999, "3000-12-31T23:59:59Z"), (32535216000, "3001-01-01T00:00:00Z"),
                             (BOUND, "9999-12-31T23:59:59Z")):
                with self.subTest(bt):
                    self.assertEqual(self.check("base.json", bt)[1]["time"]["block_time_utc"], text)


class SyntheticBlockPastTheBound(unittest.TestCase):
    """The bundle that gave verdict `error` until 0.21.10: a synthetic block (31.8, on no chain) whose header B1
    verifies, its timestamp 2^63, and a payment.execution_date window in the mandate."""

    def test_no_block_time_and_no_error(self):
        import shutil
        import tempfile
        from unittest import mock
        from tests import test_mandate as tm       # inside the test: its preconditions skip this test only
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import synth_mandate_block as sb
        d = tempfile.mkdtemp(prefix="apc-bound-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        tsa = tm.LocalTSA(d)
        window = {"type": "payment.execution_date", "not_before": "2026-01-01", "not_after": "2099-12-31"}
        got = {}
        with mock.patch.object(tm, "BASE", tm.BASE + [window]), windows_gmtime():      # MP3 reads no time.gmtime either
            for label, bt in (("in_2027", 1800000000), ("at_bound", BOUND), ("past_bound", BOUND + 1), ("2e63", 2 ** 63)):
                with open(sb.make(d, bt, 2000, tsa, label, exp=4000000000), encoding="utf-8") as fh:
                    r = tm.run(av.strict_json(fh.read()))
                got[label] = (r["verdict"], r["checks"].get("B1"), r["checks"].get("MP3"), r["checks"].get("MP6"),
                              r["mandate"]["time"]["block_time"])
        self.assertEqual(got["in_2027"], ("chain_incomplete", "verified", "verified", "verified", 1800000000))
        self.assertEqual(got["at_bound"], ("chain_failed", "verified", "failed:execution_date_outside",
                                           "failed:paid_after_mandate_expiry", BOUND))
        for label in ("past_bound", "2e63"):
            self.assertEqual(got[label], ("chain_incomplete", "verified", "not_evaluated:no_execution_date_no_block_time",
                                          "not_evaluated:no_block_time", None), label)


class X7AndOffers(unittest.TestCase):
    """SPEC 32.20 (a): X7 (10.1) and the offer and receipt checks (section 13) get the block time B1 proves only within
    the bound, in apc_verify (apc-0.3, the synthetic block) and in apc_permit2 (apc-0.10: a real Permit2 payment whose
    header is given another timestamp and hashed again; skipped without the corpus)."""

    def seen(self, doc, mod):
        import copy
        from unittest import mock
        from tests import test_window_20261121 as tw
        d = copy.deepcopy(doc)
        pp = base64.b64encode(json.dumps(d["payment_payload"]).encode()).decode()
        d["exchange"] = {"request": tw.request(1800000000, None, paysig=pp)}
        got, real = [], mod.offer_receipt_checks

        def spy(dd, ctx, trust):
            got.append(ctx["block_time"])
            return real(dd, ctx, trust)
        with mock.patch.object(mod, "offer_receipt_checks", spy):
            r = av.verify_bundle(d, None, tw.KEYS)
        self.assertEqual(r["checks"]["B1"], "verified")
        self.assertEqual(len(got), 1)
        return r["exchange"]["block_time"], got[0]

    def both(self, make, mod):
        self.assertEqual(self.seen(make(BOUND), mod), (BOUND, BOUND))
        for ts in (BOUND + 1, 2 ** 63, 2 ** 64 - 1):
            with self.subTest(ts):
                self.assertEqual(self.seen(make(ts), mod), (None, None))

    def test_apc_verify_on_the_synthetic_block(self):
        import shutil
        import tempfile
        from tests import test_mandate as tm
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import synth_mandate_block as sb
        d = tempfile.mkdtemp(prefix="apc-bound-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        tsa = tm.LocalTSA(d)

        def make(ts):
            with open(sb.make(d, ts, 2000, tsa, "x%d" % ts, exp=4000000000), encoding="utf-8") as fh:
                return av.strict_json(fh.read())
        self.both(make, av)

    def test_apc_permit2_on_a_real_payment_given_another_timestamp(self):
        import copy
        import apc_block
        import apc_permit2
        from tests import test_window_20261121 as tw
        if not os.path.isfile(tw.REAL_P2):
            self.skipTest("bundles/real_permit2 is not here (SPEC section 33)")
        with open(tw.REAL_P2, encoding="utf-8") as fh:
            base = av.strict_json(fh.read())

        def rename(o, old, new):                 # the block hash wherever the bundle writes it
            for k, v in (o.items() if isinstance(o, dict) else enumerate(o)):
                if isinstance(v, (dict, list)):
                    rename(v, old, new)
                elif isinstance(v, str) and v.lower() == old:
                    o[k] = new

        def make(ts):
            d = copy.deepcopy(base)
            hdr = d["inclusion"]["block_header"]
            old = hdr["hash"].lower()
            hdr["timestamp"] = hex(ts)
            rename(d, old, apc_block.header_hash(hdr))
            return d
        self.both(make, apc_permit2)


if __name__ == "__main__":
    unittest.main()
