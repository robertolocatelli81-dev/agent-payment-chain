"""SPEC 32.24 (0.22.0): what exit 0 stands on.

(a) Without `--require-level` the level required is `settlement_record`: a bundle that carries a signed authorization
and no record of its execution is `chain_incomplete` (exit 2), where up to 0.21.14 it was `chain_verified` (exit 0)
whatever its validity window and whatever the server had asked. `--require-level signature` gives the old answer.
(b) `--payment-required FILE`: the PaymentRequired of the reader's own server. K4 reads the one the bundle carries,
which its maker wrote or left out.
(c) `apc_registry.py verify --head HASH`: a head the reader kept shows that whole lines were removed at the end.
Every bundle is built here with test keys (anvil's first two, public); the block is on no chain.
Run from the root: python3 -m unittest tests.test_amend0220"""
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_batch  # noqa: E402
import apc_block as ab  # noqa: E402
import apc_mcp  # noqa: E402
import apc_offer as ao  # noqa: E402
import apc_registry as rg  # noqa: E402
import apc_verify as av  # noqa: E402
from lib.secp256k1 import GX, GY, _mul, sign  # noqa: E402

USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
PAYER_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80      # anvil key 0, public
SETTLER_KEY = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d    # anvil key 1, public
PAY_TO = "0x209693bc6afc0c5328ba36faf03c514ef312287c"
URL = "https://shop.example/item/7"
SMALL_REPORT = {"verifier": "apc_verify 0.8.0", "verdict": "chain_verified", "checks": {}}


def addr(k):
    x, y = _mul(k, (GX, GY))
    return "0x" + av.keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[-20:].hex()


def word(x):
    return x.to_bytes(32, "big") if isinstance(x, int) else bytes(12) + bytes.fromhex(x[2:]) if len(x) == 42 \
        else bytes.fromhex(x[2:]).rjust(32, b"\0")


def low_s(dg, key, k):
    r, s, rec = sign(dg, key, k)
    return (r, av.SECP_N - s, rec ^ 1) if s > av.SECP_N // 2 else (r, s, rec)


def accepted(amount="10000", pay_to=PAY_TO):
    return {"scheme": "exact", "network": "eip155:8453", "amount": amount, "asset": USDC, "payTo": pay_to,
            "maxTimeoutSeconds": 60, "extra": {"name": "USD Coin", "version": "2"}}


def required(amount="10000", pay_to=PAY_TO, url=URL):
    return {"x402Version": 2, "resource": {"url": url}, "accepts": [accepted(amount, pay_to)]}


def signed(amount="10000", pay_to=PAY_TO, valid_before=1900000000, with_required=False):
    """A bundle with the payment payload alone: a signed EIP-3009 authorization, consistent with its own `accepted`."""
    au = {"from": addr(PAYER_KEY), "to": pay_to, "value": amount, "validAfter": "0", "validBefore": str(valid_before),
          "nonce": "0x" + "5a" * 32}
    dg = av.signing_digest({"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": USDC},
                           "TransferWithAuthorization", av.TYPES,
                           dict(au, value=int(amount), validAfter=0, validBefore=valid_before), av.DOMAIN4)
    r, s, rec = low_s(dg, PAYER_KEY, 7)
    doc = {"bundle_version": "apc-0.2",
           "payment_payload": {"x402Version": 2, "resource": {"url": URL}, "accepted": accepted(amount, pay_to),
                               "payload": {"signature": "0x" + (word(r) + word(s) + bytes([27 + rec])).hex(),
                                           "authorization": au}}}
    if with_required:
        doc["payment_required"] = required(amount, pay_to)
    return doc, (r, s, rec)


def settled(amount="10000", pay_to=PAY_TO):
    """The same with the settlement reply, the transaction and the token's two logs (RPC data made here, on no chain):
    evidence_level settlement_record. Adapted from tools/synth_mandate_block.py, without mandate and inclusion."""
    doc, (r, s, rec) = signed(amount, pay_to)
    au = doc["payment_payload"]["payload"]["authorization"]
    data = bytes.fromhex("e3ee160e") + b"".join(word(x) for x in (
        au["from"], au["to"], int(amount), 0, int(au["validBefore"]), au["nonce"], 27 + rec, r, s))
    body = [ab._int_bytes(0x2105), ab._int_bytes(0), ab._int_bytes(1), ab._int_bytes(0x3b9aca00), ab._int_bytes(0x186a0),
            bytes.fromhex(USDC[2:]), b"", data, []]
    tr, ts, trec = low_s(av.keccak256(b"\x02" + ab.rlp(body)), SETTLER_KEY, 11)
    th = "0x" + av.keccak256(b"\x02" + ab.rlp(body + [ab._int_bytes(trec), ab._int_bytes(tr), ab._int_bytes(ts)])).hex()
    meta = {"blockHash": "0x" + "b1" * 32, "blockNumber": "0x3200000", "transactionHash": th, "transactionIndex": "0x0",
            "removed": False}
    tx = dict({"type": "0x2", "chainId": "0x2105", "nonce": "0x0", "gas": "0x186a0", "maxFeePerGas": "0x3b9aca00",
               "maxPriorityFeePerGas": "0x1", "to": USDC, "value": "0x0", "accessList": [], "input": "0x" + data.hex(),
               "r": hex(tr), "s": hex(ts), "yParity": hex(trec), "v": hex(trec), "hash": th, "from": addr(SETTLER_KEY),
               "gasPrice": "0x2"}, blockHash=meta["blockHash"], blockNumber=meta["blockNumber"], transactionIndex="0x0")
    la = dict({"address": USDC, "topics": ["0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5",
                                           "0x" + word(au["from"]).hex(), au["nonce"]], "data": "0x"},
              logIndex="0x0", **meta)
    lt = dict({"address": USDC, "topics": ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                                           "0x" + word(au["from"]).hex(), "0x" + word(au["to"]).hex()],
               "data": "0x" + word(int(amount)).hex()}, logIndex="0x1", **meta)
    doc["settlement"] = {"success": True, "transaction": th, "network": "eip155:8453", "payer": au["from"]}
    doc["chain_tx"] = {"network": "eip155:8453", "tx": tx, "log_authorization_used": la, "log_transfer": lt}
    return doc


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="apc0220_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def put(self, obj, name="f.json"):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(obj if isinstance(obj, bytes) else json.dumps(obj).encode("utf-8"))
        return p

    def cli(self, doc, *opts):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = av.main(["apc_verify.py", self.put(doc, "bundle.json")] + list(opts))
        try:
            return code, json.loads(out.getvalue())
        except ValueError:
            return code, None


class DefaultLevel(Cli):
    """32.24 (a)"""

    def test_the_default_is_settlement_record_and_is_a_level(self):
        self.assertEqual(av.DEFAULT_LEVEL, "settlement_record")
        self.assertEqual(av.EVIDENCE_LEVELS.index(av.DEFAULT_LEVEL), 2)

    def test_a_signature_alone_is_not_exit_0_and_the_option_gives_the_old_answer(self):
        for with_required in (False, True):
            doc = signed(with_required=with_required)[0]
            code, r = self.cli(doc)
            self.assertEqual((code, r["verdict"], r["evidence_level"], r["evidence_required"]),
                             (2, "chain_incomplete", "signature", {"level": "settlement_record", "met": False}))
            self.assertEqual(r["failed"], [])
            notes = [n for n in r["notes"] if "below the required" in n]
            self.assertEqual(notes, ["evidence_level signature is below the required settlement_record (the default, "
                                     "SPEC 32.24 (a); `--require-level signature` accepts it): verdict chain_incomplete"])
            code, r = self.cli(doc, "--require-level", "signature")
            self.assertEqual((code, r["verdict"], r["evidence_level"], r["evidence_required"]),
                             (0, "chain_verified", "signature", {"level": "signature", "met": True}))
            self.assertEqual([n for n in r["notes"] if "below the required" in n], [])

    def test_an_authorization_with_any_window_and_no_execution_is_not_exit_0(self):
        # validBefore 1 (1970) and validBefore 2^255: no block time in the bundle, no clock read; neither is exit 0
        for vb in (1, 1 << 255):
            code, r = self.cli(signed(valid_before=vb)[0])
            self.assertEqual((code, r["verdict"], r["checks"]["K5"]), (2, "chain_incomplete", "verified"), vb)

    def test_a_settled_payment_is_exit_0_and_says_what_was_required(self):
        code, r = self.cli(settled())
        self.assertEqual((code, r["verdict"], r["evidence_level"], r["evidence_required"]),
                         (0, "chain_verified", "settlement_record", {"level": "settlement_record", "met": True}))
        self.assertEqual([n for n in r["notes"] if "below the required" in n], [])
        code, r = self.cli(settled(), "--require-level", "inclusion_proof")
        self.assertEqual((code, r["evidence_required"]), (2, {"level": "inclusion_proof", "met": False}))
        self.assertEqual(len([n for n in r["notes"] if "(--require-level, SPEC 30.3)" in n]), 1)

    def test_a_failure_stays_a_failure(self):
        doc = signed()[0]
        doc["payment_payload"]["accepted"]["amount"] = "9999"       # K2
        code, r = self.cli(doc)
        self.assertEqual((code, r["verdict"], r["evidence_level"], r["evidence_required"]),
                         (1, "chain_failed", "none", {"level": "settlement_record", "met": False}))
        self.assertEqual([n for n in r["notes"] if "below the required" in n], [])

    def test_the_function_and_every_tool_that_calls_it(self):
        doc = signed()[0]
        r = av.verify_bundle(copy.deepcopy(doc))
        self.assertEqual((r["verdict"], r["evidence_required"]), ("chain_incomplete",
                                                                  {"level": "settlement_record", "met": False}))
        self.assertEqual(av.verify_bundle(copy.deepcopy(doc), level="signature")["verdict"], "chain_verified")
        for bad in ("none", "", "Signature", 1, True, ["signature"]):
            with self.assertRaises(av.Refusal, msg=repr(bad)):
                av.verify_bundle(copy.deepcopy(doc), level=bad)
        text = json.dumps(doc)
        r, err = apc_mcp.call("verify_bundle", {"bundle_json": text})
        self.assertEqual((r["verdict"], err), ("chain_incomplete", False))
        r, err = apc_mcp.call("verify_bundle", {"bundle_json": text, "require_level": "signature"})
        self.assertEqual((r["verdict"], r["evidence_required"]), ("chain_verified", {"level": "signature", "met": True}))
        for bad in ("none", "", 2, None):
            if bad is None:
                continue
            with self.assertRaises(av.Refusal, msg=repr(bad)):
                apc_mcp.call("verify_bundle", {"bundle_json": text, "require_level": bad})
        self.assertEqual(apc_mcp.TOOLS["verify_bundle"]["inputSchema"]["properties"]["require_level"]["enum"],
                         ["signature", "settlement_record", "inclusion_proof", "finality_proven"])
        r = apc_mcp.call("apply_policy", {"bundle_json": text, "policy_json": '{"apc_policy": 1}'})[0]
        self.assertEqual(r["verdict"], "chain_incomplete")
        self.assertEqual(rg.rerun_verify(self.put(doc, "b.json"), None, None)["verdict"], "chain_incomplete")
        rep = apc_batch.check_set([("a", copy.deepcopy(doc))])
        self.assertEqual((rep["authorizations"], rep["refused"], rep["verdict"]), (1, [], "set_consistent"))


class ReaderRequired(Cli):
    """32.24 (b)"""

    def test_what_the_bundle_says_was_asked_is_not_what_the_reader_asked(self):
        # the payer paid 10000 to PAY_TO and it was executed; the reader's server had asked 20000, or another payee,
        # or another asset; the bundle's maker left payment_required out, or wrote one that agrees with the payment
        other = "0x" + "ee" * 20
        for doc in (settled(), dict(settled(), payment_required=required())):
            code, r = self.cli(doc)
            self.assertEqual((code, r["verdict"]), (0, "chain_verified"))
            self.assertNotIn("payment_required_given", r)
            good = self.put(required(), "good.json")
            code, r = self.cli(doc, "--payment-required", good)
            self.assertEqual((code, r["verdict"], r["evidence_level"], r["payment_required_given"]),
                             (0, "chain_verified", "settlement_record", {"met": True, "outcome": "verified"}))
            self.assertEqual([n for n in r["notes"] if "payment_required_given" in n], [])
            asset = required()
            asset["accepts"][0]["asset"] = other
            for name, pr, outcome in (("amount", required(amount="20000"), "failed:accepted_not_required_by_reader"),
                                      ("payee", required(pay_to=other), "failed:accepted_not_required_by_reader"),
                                      ("asset", asset, "failed:accepted_not_required_by_reader"),
                                      ("url", required(url=URL + "8"), "failed:resource_url_not_the_reader_s")):
                code, r = self.cli(doc, "--payment-required", self.put(pr, "pr.json"))
                self.assertEqual((code, r["verdict"], r["evidence_level"], r["payment_required_given"],
                                  r["evidence_required"]),
                                 (1, "chain_failed", "none", {"met": False, "outcome": outcome},
                                  {"level": "settlement_record", "met": False}), name)
                self.assertEqual(len([n for n in r["notes"] if n.startswith("payment_required_given " + outcome)
                                      and n.endswith("verdict chain_failed")]), 1, name)

    def test_one_of_several_accepts_and_a_payload_without_a_url(self):
        doc = settled()
        pr = required(amount="20000")
        pr["accepts"].append(accepted())
        self.assertEqual(self.cli(doc, "--payment-required", self.put(pr, "pr.json"))[0], 0)
        del doc["payment_payload"]["resource"]
        code, r = self.cli(doc, "--payment-required", self.put(required(url=URL + "8"), "pr.json"))
        self.assertEqual((code, r["payment_required_given"]), (0, {"met": True, "outcome": "verified"}))
        # deep equality as JSON values, as K4: true is not 1
        pr = required()
        pr["accepts"][0]["maxTimeoutSeconds"] = 60.0
        self.assertEqual(self.cli(settled(), "--payment-required", self.put(pr, "pr.json"))[0], 0)
        pr["accepts"][0]["extra"]["x"] = 1
        doc = settled()
        doc["payment_payload"]["accepted"]["extra"]["x"] = True
        self.assertEqual(self.cli(doc, "--payment-required", self.put(pr, "pr.json"))[0], 1)

    def test_with_a_signature_alone_and_the_level_accepted(self):
        doc = signed()[0]
        good, low = self.put(required(), "good.json"), self.put(required(amount="20000"), "low.json")
        self.assertEqual(self.cli(doc, "--payment-required", good, "--require-level", "signature")[0], 0)
        self.assertEqual(self.cli(doc, "--payment-required", good)[0], 2)
        code, r = self.cli(doc, "--require-level", "signature", "--payment-required", low)
        self.assertEqual((code, r["verdict"], r["evidence_required"]), (1, "chain_failed",
                                                                         {"level": "signature", "met": False}))

    def test_a_payload_that_names_no_accepted_is_not_evaluated(self):
        rep = {"verdict": "chain_verified", "evidence_level": "settlement_record", "notes": []}
        given = av.parse_reader_required(required())
        for pp in ({"x402Version": 1, "scheme": "exact"}, {"accepted": [accepted()]}, None):
            r = av.require_payment_required(copy.deepcopy(rep), {"payment_payload": pp}, given)
            self.assertEqual((r["verdict"], r["evidence_level"], r["payment_required_given"]),
                             ("chain_incomplete", "settlement_record",
                              {"met": False, "outcome": "not_evaluated:payload_names_no_accepted"}))
            self.assertEqual(len(r["notes"]), 1)
            for verdict in ("chain_failed", "chain_incomplete"):
                r = av.require_payment_required(dict(copy.deepcopy(rep), verdict=verdict), {"payment_payload": pp}, given)
                self.assertEqual(r["verdict"], verdict)

    def test_the_file_is_read_by_the_grammar_of_the_bundle_member(self):
        doc = settled()
        bad = lambda **kw: dict(required(), **kw)       # noqa: E731
        cases = [(b"not json", 3, "refused"), (b"\xff\xfe", 3, "refused"), (b"[1]", 3, "refused"), (b"null", 3, "refused"),
                 (b'{"x402Version":2,"x402Version":2,"resource":{"url":"u"},"accepts":[{}]}', 3, "refused"),
                 (bad(x402Version=1), 3, "unsupported"), (bad(x402Version=True), 3, "refused"),
                 (bad(x402Version="2"), 3, "refused"), (bad(accepts=[]), 3, "refused"), (bad(accepts={}), 3, "refused"),
                 (bad(accepts=5), 3, "refused"), (bad(accepts="ab"), 3, "refused"),
                 (bad(accepts=[accepted(), 1]), 3, "refused"), (bad(resource={}), 3, "refused"),
                 (bad(resource={"url": 1}), 3, "refused"), (bad(resource={"url": URL, "surplus": 1}), 3, "refused"),
                 (bad(error=1), 3, "refused"), (bad(extensions=[]), 3, "refused"),
                 ({"x402Version": 2, "accepts": [accepted()]}, 3, "refused"),
                 ({"x402Version": 2, "resource": {"url": URL}}, 3, "refused")]
        for i, (content, want, verdict) in enumerate(cases):
            code, r = self.cli(doc, "--payment-required", self.put(content, "pr%d.json" % i))
            self.assertEqual((code, r["verdict"]), (want, verdict), content)
            self.assertNotIn("checks", r)
        # a member of the PaymentRequired that x402 does not define: ignored and named (32.14), as in the bundle
        code, r = self.cli(doc, "--payment-required", self.put(bad(surplus=1, error="x", extensions={}), "s.json"))
        self.assertEqual((code, r["payment_required_given"]["met"]), (0, True))
        self.assertEqual(len([n for n in r["notes"] if n.startswith("--payment-required: member(s) the x402")
                              and n.endswith("['surplus']")]), 1)
        # not a regular file, absent
        for p in (self.tmp, os.path.join(self.tmp, "absent")):
            code, r = self.cli(doc, "--payment-required", p)
            self.assertEqual((code, r["verdict"]), (3, "refused"), p)
        if hasattr(os, "mkfifo"):
            fifo = os.path.join(self.tmp, "fifo")
            os.mkfifo(fifo)
            code, r = self.cli(doc, "--payment-required", fifo)
            self.assertEqual((code, r["verdict"]), (3, "refused"))
        # nested past the bound of 29.1
        deep = b'{"x402Version":2,"resource":{"url":"u"},"accepts":[{"a":' + b"[" * 70 + b"]" * 70 + b"}]}"
        code, r = self.cli(doc, "--payment-required", self.put(deep, "deep.json"))
        self.assertEqual((code, r["verdict"]), (3, "refused"))

    def test_usage(self):
        b = self.put(settled(), "bundle.json")
        good = self.put(required(), "good.json")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(av.main(["apc_verify.py", b, "--payment-required"]), 64)
            self.assertEqual(av.main(["apc_verify.py", b, "--payment-required", ""]), 64)
            self.assertEqual(av.main(["apc_verify.py", b, "--payment-required", "--drafts"]), 64)
            self.assertEqual(av.main(["apc_verify.py", b, "--payment-required", "-x"]), 64)
            self.assertEqual(av.main(["apc_verify.py", b, "--payment-required", good, "--payment-required", good]), 64)
            self.assertEqual(av.main(["apc_verify.py", "--payment-required", good]), 64)
            self.assertEqual(av.main(["apc_verify.py", "--payment-required", good, b]), 0)
        self.assertIn("--payment-required REQUIRED.json", av.__doc__)

    def test_the_function_takes_the_parsed_document(self):
        r = av.verify_bundle(settled(), payment_required=required(amount="20000"))
        self.assertEqual((r["verdict"], r["evidence_level"]), ("chain_failed", "none"))
        with self.assertRaises(av.Refusal):
            av.verify_bundle(settled(), payment_required=[])
        r = av.verify_bundle(settled(), drafts=True, payment_required=required())
        self.assertEqual((r["verdict"], r["payment_required_given"]["met"], "drafts" in r), ("chain_verified", True, True))


class ReaderRequiredElsewhere(Cli):
    """32.26 (e): the reader's own PaymentRequired in the other tools that give a verdict on ONE bundle (the MCP tools,
    apc_report.py policy, apc_registry.py record --bundle); apc_batch.py reads a set of bundles of many resources and
    takes none (README)"""

    def test_mcp_report_and_register(self):
        import apc_report
        doc, low = settled(), required(amount="20000")
        text, good, bad = json.dumps(doc), json.dumps(required()), json.dumps(low)
        for tool, more in (("verify_bundle", {}), ("apply_policy", {"policy_json": '{"apc_policy": 1}'})):
            args = dict(more, bundle_json=text)
            self.assertEqual(apc_mcp.call(tool, args)[0]["verdict"], "chain_verified")   # the control: what the bundle says
            r = apc_mcp.call(tool, dict(args, payment_required_json=good))[0]
            self.assertEqual((r["verdict"], r["payment_required_given"]), ("chain_verified", {"met": True, "outcome": "verified"}))
            r = apc_mcp.call(tool, dict(args, payment_required_json=bad))[0]
            self.assertEqual((r["verdict"], r["payment_required_given"]["outcome"]),
                             ("chain_failed", "failed:accepted_not_required_by_reader"), tool)
            for wrong in ("null", "[]", "{", 5):
                with self.assertRaises(av.Refusal, msg=(tool, wrong)):
                    r = apc_mcp.call(tool, dict(args, payment_required_json=wrong))
                    if r[0]["verdict"] == "refused":
                        raise av.Refusal(r[0]["reason"])
        pol, b = self.put({"apc_policy": 1}, "pol.json"), self.put(doc, "b.json")

        def report(*more):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = apc_report.main(["apc_report.py", "policy", pol, b] + list(more))
            try:
                return code, json.loads(out.getvalue())
            except ValueError:   # the usage text
                return code, None
        code, r = report()
        self.assertEqual((code, r["verdict"]), (0, "chain_verified"))
        code, r = report("--payment-required", self.put(low, "low.json"))
        self.assertEqual((r["verdict"], r["payment_required_given"]["outcome"]),
                         ("chain_failed", "failed:accepted_not_required_by_reader"))
        self.assertEqual(report("--payment-required", self.put(None, "null.json"))[0], 3)
        self.assertEqual(report("--payment-required")[0], 64)
        self.assertEqual(report("--other", self.put(low, "low.json"))[0], 64)
        reg = os.path.join(self.tmp, "reg.jsonl")
        rg.cmd_init(reg)
        for rq, verdict in ((None, "chain_verified"), (required(), "chain_verified"), (low, "chain_failed")):
            opts = ["--bundle", b] + (["--payment-required", self.put(rq, "rq.json")] if rq else [])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(rg.main(["apc_registry.py", "record", reg] + opts), 0)
            with open(reg, encoding="utf-8") as fh:
                last = json.loads(fh.read().splitlines()[-1])
            proven = last["body"]["proven"]
            self.assertEqual(proven["verdict"], verdict)
            self.assertEqual(proven["rerun"]["options"].get("payment_required_sha256"),
                             hashlib.sha256(json.dumps(rq).encode("utf-8")).hexdigest() if rq else None)
            self.assertEqual("payment_required_sha256" in proven["rerun"]["options"], rq is not None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with open(reg, encoding="utf-8") as fh:
                n = len(fh.read().splitlines())
            self.assertEqual(rg.main(["apc_registry.py", "record", reg, "--bundle", b, "--payment-required",
                                      self.put(None, "null.json")]), 0)   # recorded as refused: a null is no option
            with open(reg, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            self.assertEqual((len(lines), json.loads(lines[-1])["body"]["proven"]["verdict"]), (n + 1, "refused"))
            self.assertEqual(rg.main(["apc_registry.py", "verify", reg]), 0)
            self.assertEqual(rg.main(["apc_registry.py", "record", reg, "--report", self.put(SMALL_REPORT, "r.json"),
                                      "--payment-required", self.put(required(), "rq.json")]), 64)
            # an empty file is an option given: its sha256 is recorded with the refused report
            self.assertEqual(rg.main(["apc_registry.py", "record", reg, "--bundle", b, "--payment-required",
                                      self.put(b"", "empty.json")]), 0)
            with open(reg, encoding="utf-8") as fh:
                proven = json.loads(fh.read().splitlines()[-1])["body"]["proven"]
            self.assertEqual((proven["verdict"], proven["rerun"]["options"].get("payment_required_sha256")),
                             ("refused", hashlib.sha256(b"").hexdigest()))
            if hasattr(os, "mkfifo"):           # a FIFO is no regular file: refused, never a read that blocks
                fifo = os.path.join(self.tmp, "fifo")
                os.mkfifo(fifo)
                for opt in ("--payment-required", "--http-keys", "--bundle"):
                    args = ["--bundle", b, opt, fifo] if opt != "--bundle" else ["--bundle", fifo]
                    self.assertEqual(rg.main(["apc_registry.py", "record", reg] + args), 3, opt)

    def test_the_register_reads_the_sha256_of_the_reader_s_file_by_its_grammar(self):
        """the member proven.rerun.options.payment_required_sha256 (SPEC 32.26 (e)) is 64 lowercase hex digits; the
        entry re-hashed with another value is damage at its line (without the real corpus, which test_registry needs)"""
        reg = os.path.join(self.tmp, "g.jsonl")
        rg.cmd_init(reg)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rg.main(["apc_registry.py", "record", reg, "--bundle", self.put(settled(), "b.json"),
                                      "--payment-required", self.put(required(), "rq.json")]), 0)
        with open(reg, encoding="utf-8") as fh:
            lines = [json.loads(x) for x in fh.read().splitlines()]

        def write(v):
            e = copy.deepcopy(lines[-1])
            if v is not ...:
                e["body"]["proven"]["rerun"]["options"]["payment_required_sha256"] = v
            e.pop("hash")
            e["hash"] = hashlib.sha256(rg.canonical(e)).hexdigest()
            p = os.path.join(self.tmp, "g2.jsonl")
            with open(p, "wb") as fh:
                fh.write(b"".join(rg.canonical(x) + b"\n" for x in lines[:-1] + [e]))
            return p
        rg.read_register(write(...))                         # the control: re-hashed as it is, intact
        for v in ("A" * 64, "0" * 63, None, 1):
            with self.assertRaises(rg.Damaged, msg=v) as cm:
                rg.read_register(write(v))
            self.assertTrue(str(cm.exception).startswith("line %d" % len(lines)), cm.exception)


def declared():
    """the payment payload and the facilitator's settlement reply, no chain_tx: the settlement declared, not proven"""
    doc = signed()[0]
    doc["settlement"] = settled()["settlement"]
    return doc


class RecordInPlace(Cli):
    """32.27: (a) the fixed warning of `--require-level signature` at exit 0; (b) the note of exit 2 names what stands
    in place of the record of the execution. In every output that carries a report: apc_verify, the MCP tools,
    apc_report policy and sarif, apc_registry record --bundle"""
    WARN = ("evidence_level signature: the payment is not shown executed (accepted by --require-level signature; "
            "SPEC 32.27 (a))")
    ABSENT = "evidence_level signature: the record of the execution is absent (no settlement reply, no chain_tx) (SPEC 32.27 (b))"
    DECLARED = ("evidence_level signature: the record of the execution is declared, not proven (the facilitator's "
                "settlement reply, facilitator_reply verified; no chain_tx) (SPEC 32.27 (b))")

    def mine(self, r):
        return [n for n in r["notes"] if "32.27" in n]

    def test_apc_verify(self):
        for doc, note in ((signed()[0], self.ABSENT), (declared(), self.DECLARED)):
            code, r = self.cli(doc)
            self.assertEqual((code, r["verdict"], self.mine(r)), (2, "chain_incomplete", [note]))
            code, r = self.cli(doc, "--require-level", "signature")
            self.assertEqual((code, r["verdict"], self.mine(r)), (0, "chain_verified", [self.WARN]))
        for opts in ((), ("--require-level", "signature"), ("--require-level", "settlement_record")):   # the twin
            code, r = self.cli(settled(), *opts)
            self.assertEqual((code, r["verdict"], r["evidence_level"], self.mine(r)),
                             (0, "chain_verified", "settlement_record", []), opts)
        doc = declared()
        doc["chain_tx"] = settled()["chain_tx"]
        doc["chain_tx"]["log_transfer"]["data"] = "0x" + word(1).hex()   # chain data present, not proving: chain_failed
        code, r = self.cli(doc)
        self.assertEqual((code, self.mine(r)), (1, []))

    def test_the_other_outputs(self):
        import apc_report
        for doc, note in ((signed()[0], self.ABSENT), (declared(), self.DECLARED)):
            text = json.dumps(doc)
            r = apc_mcp.call("verify_bundle", {"bundle_json": text})[0]
            self.assertEqual((r["verdict"], self.mine(r)), ("chain_incomplete", [note]))
            r = apc_mcp.call("verify_bundle", {"bundle_json": text, "require_level": "signature"})[0]
            self.assertEqual((r["verdict"], self.mine(r)), ("chain_verified", [self.WARN]))
            r = apc_mcp.call("apply_policy", {"bundle_json": text, "policy_json": '{"apc_policy": 1}'})[0]
            self.assertEqual((r["verdict"], self.mine(r)), ("chain_incomplete", [note]))
            log = apc_report.sarif([("b.json", av.verify_bundle(copy.deepcopy(doc)))])
            self.assertEqual([(x["ruleId"], x["level"], x["message"]["text"]) for x in log["runs"][0]["results"]
                              if x["ruleId"] == "evidence_level"], [("evidence_level", "warning", note)])
            self.assertEqual(self.mine(rg.rerun_verify(self.put(doc, "b.json"), None, None)), [note])
        r = apc_mcp.call("verify_bundle", {"bundle_json": json.dumps(settled()), "require_level": "signature"})[0]
        self.assertEqual((r["verdict"], self.mine(r)), ("chain_verified", []))            # the twin
        log = apc_report.sarif([("b.json", av.verify_bundle(settled()))])
        self.assertEqual([x for x in log["runs"][0]["results"] if x["ruleId"] == "evidence_level"], [])


class RegisterHead(unittest.TestCase):
    """32.24 (c)"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="apc0220r_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.reg = os.path.join(self.tmp, "reg.jsonl")
        rg.cmd_init(self.reg)
        self.heads = [rg.cmd_record(self.reg, SMALL_REPORT, None, None, None, None, None)["head"] for _ in range(3)]

    def verify(self, *opts, reg=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rg.main(["apc_registry.py", "verify", reg or self.reg] + list(opts))
        try:
            return code, json.loads(out.getvalue())
        except ValueError:
            return code, None

    def cut(self, lines):
        with open(self.reg, "rb") as fh:
            rows = fh.read().splitlines(keepends=True)
        p = os.path.join(self.tmp, "cut%d.jsonl" % lines)
        with open(p, "wb") as fh:
            fh.write(b"".join(rows[:-lines]))
        return p

    def test_the_head_kept_shows_the_lines_removed_at_the_end(self):
        code, r = self.verify()
        self.assertEqual((code, r["intact"], r["entries"], r["head"], r["head_given"]), (0, True, 4, self.heads[2], None))
        code, r = self.verify("--head", self.heads[2])
        self.assertEqual((code, r["head_given"]), (0, {"seq": 3, "entries_after": 0}))
        code, r = self.verify("--head", self.heads[0].upper())            # an older head: the register grew
        self.assertEqual((code, r["head_given"]), (0, {"seq": 1, "entries_after": 2}))
        for lines in (1, 2):
            cut = self.cut(lines)
            code, r = self.verify(reg=cut)                                 # SPEC 11.3: a shorter valid register
            self.assertEqual((code, r["intact"], r["entries"], r["head"]), (0, True, 4 - lines, self.heads[2 - lines]))
            code, r = self.verify("--head", self.heads[2], reg=cut)
            self.assertEqual(code, 1)
            self.assertEqual(r, {"error": "register damaged: --head: no entry has this hash (entries removed at the "
                                          "end, or another register; SPEC 11.3)"})
            self.assertEqual(self.verify("--head", self.heads[0], reg=cut)[0], 0)
        self.assertEqual(self.verify("--head", "00" * 32)[0], 1)

    def test_usage(self):
        for opts in (["--head"], ["--head", ""], ["--head", "zz" * 32], ["--head", self.heads[0][:-1]],
                     ["--head", self.heads[0] + "0"], ["--head", "0x" + self.heads[0][2:]],
                     ["--head", self.heads[0], "--head", self.heads[0]], ["--head", "--public-key"]):
            self.assertEqual(self.verify(*opts)[0], 64, opts)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(rg.main(["apc_registry.py", "show", self.reg, "--head", self.heads[0]]), 64)
        self.assertIn("[--head HASH]", rg.__doc__)


class HeaderJwk(unittest.TestCase):
    """SPEC 32.24 (d): the optional `jwk` of an offer/receipt JWS header (x402 extension-offer-and-receipt.md at
    7a54055, 3.3 table and 4.5 / 5.5 step 4). ES256K with the two public anvil keys; `kid` a did:jwk."""
    PAYLOAD = {"version": 1, "resourceUrl": URL, "scheme": "exact", "network": "eip155:8453", "asset": USDC,
               "payTo": PAY_TO, "amount": "10000"}

    @staticmethod
    def enc(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    @classmethod
    def jwk(cls, key, **more):
        x, y = _mul(key, (GX, GY))
        return dict({"kty": "EC", "crv": "secp256k1", "x": cls.enc(x.to_bytes(32, "big")),
                     "y": cls.enc(y.to_bytes(32, "big"))}, **more)

    @classmethod
    def kid(cls, key):
        return "did:jwk:" + cls.enc(json.dumps(cls.jwk(key), separators=(",", ":")).encode())

    @classmethod
    def art(cls, header_jwk=None, signer=PAYER_KEY, kid_key=PAYER_KEY, **hdr):
        h = dict({"alg": "ES256K", "kid": cls.kid(kid_key)}, **hdr)
        if header_jwk is not None:
            h["jwk"] = header_jwk
        h64 = cls.enc(json.dumps(h, separators=(",", ":")).encode())
        p64 = cls.enc(json.dumps(cls.PAYLOAD, sort_keys=True, separators=(",", ":")).encode())
        r, s, _ = sign(hashlib.sha256((h64 + "." + p64).encode()).digest(), signer, 7)
        return {"format": "jws", "signature": "%s.%s.%s" % (h64, p64, cls.enc(r.to_bytes(32, "big") + s.to_bytes(32, "big")))}

    def result(self, a):
        notes = []
        info, res = ao._artifact(a, "offer", "offers[0]", None, notes)
        return ("verified" if info else res), notes

    def test_absent_or_the_key_of_kid_verifies(self):
        self.assertEqual(self.result(self.art()), ("verified", []))
        self.assertEqual(self.result(self.art(self.jwk(PAYER_KEY))), ("verified", []))       # no longer "ignored"
        # members outside the thumbprint input (RFC 7638 3.2) do not make two keys differ
        self.assertEqual(self.result(self.art(self.jwk(PAYER_KEY, use="sig", kid="a")))[0], "verified")
        res, notes = self.result(self.art(self.jwk(PAYER_KEY), typ="x"))                    # RFC 7515 4 for the rest
        self.assertEqual((res, notes), ("verified", ["offer: JWS header members ignored (RFC 7515 4): typ"]))

    def test_another_key_is_rejected(self):
        want = "failed:offer_jws_header_jwk_not_the_key_of_kid"
        mine = self.jwk(PAYER_KEY)
        other = self.jwk(SETTLER_KEY)
        cases = [other, dict(mine, x=other["x"]), dict(mine, y=other["y"]), dict(mine, crv="P-256"),
                 dict(mine, kty="OKP"), dict(mine, x=1), {k: v for k, v in mine.items() if k != "y"}, {}]
        for j in cases:
            self.assertEqual(self.result(self.art(j))[0], want, j)

    def test_the_key_that_verifies_is_that_of_kid(self):
        # the attacker signs, names the service's kid and carries its own key in `jwk`: never verified
        self.assertEqual(self.result(self.art(self.jwk(SETTLER_KEY), signer=SETTLER_KEY))[0],
                         "failed:offer_jws_header_jwk_not_the_key_of_kid")
        self.assertEqual(self.result(self.art(signer=SETTLER_KEY))[0], "failed:offer_signature_invalid")
        self.assertEqual(self.result(self.art(self.jwk(PAYER_KEY), signer=SETTLER_KEY))[0],
                         "failed:offer_signature_invalid")

    def test_not_an_object(self):
        for j in ("x", [], 1, True, [self.jwk(PAYER_KEY)]):
            self.assertEqual(self.result(self.art(j))[0], "failed:offer_jws_header_jwk_not_an_object", j)
        a = self.art(self.jwk(PAYER_KEY))                   # JSON null: a member that is present
        h64 = a["signature"].split(".")[0]
        h = json.loads(base64.urlsafe_b64decode(h64 + "=" * (-len(h64) % 4)))
        self.assertIn("jwk", h)
        h["jwk"] = None
        a["signature"] = self.enc(json.dumps(h, separators=(",", ":")).encode()) + a["signature"][len(h64):]
        self.assertEqual(self.result(a)[0], "failed:offer_jws_header_jwk_not_an_object")

    def test_private_member_is_refused(self):
        self.assertEqual(ao.JWK_PRIVATE, ("d", "p", "q", "dp", "dq", "qi", "oth", "k"))
        for m in ao.JWK_PRIVATE:
            with self.assertRaises(av.Refusal) as c:
                self.result(self.art(self.jwk(PAYER_KEY, **{m: "AQ"})))
            self.assertEqual(str(c.exception), "JWS header jwk carries a private key member " + m)
        with self.assertRaises(av.Refusal):                 # also when the key is another one
            self.result(self.art(self.jwk(SETTLER_KEY, d="AQ")))

    def test_the_other_key_types(self):
        self.assertEqual(ao._public_jwk("EdDSA", bytes(range(32))),
                         {"crv": "Ed25519", "kty": "OKP", "x": self.enc(bytes(range(32)))})
        self.assertEqual(ao._public_jwk("ES256", (1, 2)),
                         {"crv": "P-256", "kty": "EC", "x": self.enc((1).to_bytes(32, "big")),
                          "y": self.enc((2).to_bytes(32, "big"))})
        self.assertEqual(ao._public_jwk("ES256K", _mul(PAYER_KEY, (GX, GY))), self.jwk(PAYER_KEY))

    def test_the_pinned_source(self):
        d = os.path.join(ROOT, "sources", "x402_offer_receipt_20261223")
        with open(os.path.join(d, "SHA256SUMS")) as fh:
            want, name = fh.read().split()
        with open(os.path.join(d, name), "rb") as fh:
            raw = fh.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), want)
        self.assertIn(b"the two keys MUST match, and the verifier MUST reject the artifact if they differ", raw)
        with open(os.path.join(ROOT, "SOURCES.json")) as fh:
            pins = {e["id"]: e for e in json.load(fh)["sources"]}
        self.assertEqual((pins["x402-offer-receipt-spec"]["ref"], pins["x402-offer-receipt-spec"]["pinned"][:7]),
                         ("x402-foundation/x402@main:specs/extensions/extension-offer-and-receipt.md", "7a54055"))
        self.assertIn("x402 7a54055", ao.__doc__)


if __name__ == "__main__":
    unittest.main()
