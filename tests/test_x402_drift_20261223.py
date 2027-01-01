"""SPEC 32.26 (0.22.0): eight files of the x402 specification that apc read as of 4241d56 (2026-10-24) moved upstream;
each was read again at its last commit on main (2026-12-23) and each normative change measured on a bundle built here,
with its twin. What changed for apc:
(a) scheme_exact.md v1.3: a non-empty `extra.splits` (multi-payee) is `unsupported`, an `extra.splits` that is not an
    array refused; on 0.21.14 both were chain_verified with the whole amount paid to `payTo`.
(b) builder_code.md 361f9be: the payload's builder-code object is {info: {a?, s?}, schema?}; 0.21.14 refused it. The
    flat {a?, s?} of 4241d56 is still read; both at once is refused.
(c) x402-specification-v2.md 5.3.2: SettlementResponse.errorMessage, a string; 0.21.14 refused the reply.
(d) scheme_exact_svm.md 737fae0: `extra.transactionVersions` (the integers 0 and 1 only, the message version one of
    them), Lighthouse guards only assertions (first byte 2 to 17), `extra.ataCreationRequired` a boolean and the fee
    payer that funds a CreateIdempotent of the ATA program not a failure but not evaluated.
Run from the root: python3 -m unittest tests.test_x402_drift_20261223"""
import copy
import glob
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_verify as av  # noqa: E402
from tests import test_amend0220 as E  # noqa: E402
from tests import authcap_built, xrp_built  # noqa: E402
from tests.svm_built import Key, built, sol  # noqa: E402

OTHER = "0x" + "77" * 20


def run(d):
    """the report, or the verdict and reason the command line writes for an exception (apc_verify.main)"""
    try:
        return av.verify_bundle(copy.deepcopy(d), level="signature")
    except av.Unsupported as e:
        return {"verdict": "unsupported", "reason": str(e)}
    except av.Refusal as e:
        return {"verdict": "refused", "reason": str(e)}


def extra(d):
    return d["payment_payload"]["accepted"]["extra"]


class Splits(unittest.TestCase):
    def test_evm_and_svm(self):
        for base, leg in ((E.settled(), {"payTo": OTHER, "amount": "1000"}), (built(chain=True), {"payTo": Key(30).addr,
                                                                                                "amount": "100"})):
            self.assertEqual(run(base)["verdict"], "chain_verified")   # the control
            d = copy.deepcopy(base)
            extra(d)["splits"] = []                                    # the twin: empty is a single payee
            self.assertEqual(run(d)["verdict"], "chain_verified")
            extra(d)["splits"] = [leg]
            r = run(d)
            self.assertEqual(r["verdict"], "unsupported", r)
            self.assertIn("extra.splits: a multi-payee payment", r["reason"])  # classe-ok: C115 verdict too
            for bad in ("x", {}, None, 0):
                extra(d)["splits"] = bad
                self.assertEqual((run(d)["verdict"], run(d)["reason"]),  # classe-ok: C115 verdict too
                                 ("refused", "payment_payload.accepted.extra.splits: not an array"), bad)

    def test_transaction_proof_is_unsupported_as_before(self):
        d = E.settled()
        extra(d)["assetTransferMethod"] = "transaction-proof"
        self.assertEqual(run(d)["verdict"], "unsupported")


def permit2_built():
    """an apc-0.10 Permit2 payload signed by a TEST key (no chain_tx), as tests/test_permit2.built_permit2, which needs the corpus"""
    import apc_permit2 as p2
    from lib.eip712 import keccak256
    from lib.secp256k1 import GX, GY, _mul, public_key_to_address, sign
    key, usdc, to = int("46" * 32, 16), "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "0x209693bc6afc0c5328ba36faf03c514ef312287c"
    fr = public_key_to_address(_mul(key, (GX, GY)), keccak256)
    au = {"token": usdc, "amount": 10000, "from": fr, "spender": p2.EXACT_PROXY, "nonce": 7, "deadline": 2000, "to": to,
          "validAfter": 1000}
    r, s, rec = sign(p2.permit2_digest(8453, au), key, 0x1234567)
    acc = {"scheme": "exact", "network": "eip155:8453", "amount": "10000", "asset": usdc, "payTo": to, "maxTimeoutSeconds": 60,
           "extra": {"assetTransferMethod": "permit2"}}
    return {"bundle_version": "apc-0.10", "payment_payload": {"x402Version": 2, "accepted": acc, "payload": {
        "signature": "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([27 + rec]).hex(),
        "permit2Authorization": {"permitted": {"token": usdc, "amount": "10000"}, "from": fr, "spender": p2.EXACT_PROXY,
                                 "nonce": "7", "deadline": "2000", "witness": {"to": to, "validAfter": "1000"}}}}}


class SplitsPermit2(unittest.TestCase):
    def test_permit2(self):
        d = permit2_built()
        self.assertEqual(run(d)["verdict"], "chain_verified")   # the control
        extra(d)["splits"] = []
        self.assertEqual(run(d)["verdict"], "chain_verified")
        extra(d)["splits"] = [{"payTo": OTHER, "amount": "1000"}]
        r = run(d)
        self.assertEqual((r["verdict"], r["reason"]), ("unsupported", "payment_payload.accepted.extra.splits: a multi-payee "  # classe-ok: C115 verdict too
                                                                     "payment (x402 scheme_exact.md v1.3), not verified here"))
        extra(d)["splits"] = "x"
        self.assertEqual(run(d)["verdict"], "refused")


class BuilderCode(unittest.TestCase):
    def doc(self, cli):
        d = E.settled()
        d["payment_required"] = {"x402Version": 2, "resource": {"url": E.URL}, "accepts": [d["payment_payload"]["accepted"]],
                                 "extensions": {"builder-code": {"info": {"a": "my_app"}}}}
        d["payment_payload"]["extensions"] = {"builder-code": cli}
        return run(d)

    def test_the_two_forms_and_not_both(self):
        for cli, bc1 in (({"info": {"a": "my_app"}}, "not_evaluated:absent:no_builder_code_calldata"),
                         ({"info": {"a": "my_app", "s": ["base_mcp"]}, "schema": {}}, "not_evaluated:absent:no_builder_code_calldata"),
                         ({"a": "my_app"}, "not_evaluated:absent:no_builder_code_calldata"),
                         ({"info": {"a": "other_app"}}, "failed:builder_code_app_echo_mismatch"),
                         ({"a": "other_app"}, "failed:builder_code_app_echo_mismatch")):
            r = self.doc(cli)
            self.assertEqual(r["checks"]["BC1"], bc1, cli)
            self.assertEqual(r["builder_code"]["echoed"], cli.get("info", cli), cli)
        for cli in ({"info": {"a": "my_app"}, "a": "my_app"}, {"info": {"a": "my_app"}, "x": 1}, {"info": "my_app"},
                    {"info": {"a": "My_App"}}, {"info": {"w": "x"}}, {"info": {"a": "my_app"}, "schema": 1}):
            self.assertEqual(self.doc(cli)["verdict"], "refused", cli)


class ErrorMessage(unittest.TestCase):
    def test_evm_and_svm(self):
        failed = E.settled()
        failed["settlement"] = {"success": False, "transaction": "", "network": "eip155:8453",
                                "errorReason": "invalid_exact_evm_facilitator_insufficient_balance"}
        for d in (E.settled(), failed, built(chain=True)):
            want = run(d)
            self.assertNotEqual(want["verdict"], "refused")
            d["settlement"]["errorMessage"] = "free text"
            got = run(d)
            self.assertEqual((got["verdict"], got["checks"]), (want["verdict"], want["checks"]))
            d["settlement"]["errorMessage"] = 5
            self.assertEqual((run(d)["verdict"], run(d)["reason"]), ("refused", "settlement.errorMessage: not a string"))  # classe-ok: C115 verdict too

    def test_the_other_readers_on_the_real_corpus(self):
        """Stellar, XRPL, permit2 and auth-capture read the same SettlementResponse: on a real bundle of each, when the
        corpus is here (SPEC 33), the member changes nothing and a non-string is refused"""
        seen = 0
        for pattern in ("xlm_real_20261026/x*.json", "xrp_real_20261026/*.json", "real_permit2/p*.json",
                        "authcap_real_20261026/*.json"):
            for p in sorted(glob.glob(os.path.join(ROOT, "bundles", pattern))):
                with open(p, encoding="utf-8") as fh:
                    d = json.load(fh)
                if not isinstance(d, dict) or not isinstance(d.get("settlement"), dict):
                    continue
                want = run(d)
                if want["verdict"] in ("refused", "unsupported"):
                    continue
                d["settlement"]["errorMessage"] = "x"
                self.assertEqual(run(d)["verdict"], want["verdict"], p)
                d["settlement"]["errorMessage"] = []
                self.assertEqual(run(d)["verdict"], "refused", p)
                seen += 1
                break
        if not seen:
            self.skipTest("the real corpus is not here (SPEC 33)")
        self.assertEqual(seen, 4)


def xlm_built():
    """an apc-0.12 Stellar bundle with test values: the envelope is a transaction with no operation (G1 fails; the
    settlement reply is read all the same)"""
    import base64
    import apc_stellar as xs
    env = (2).to_bytes(4, "big") + bytes(4) + bytes(range(32)) + (100).to_bytes(4, "big") + (1).to_bytes(8, "big") + bytes(20)
    acc = {"scheme": "exact", "network": "stellar:testnet", "amount": "1000", "asset": xs.strkey_encode("C", b"\xcc" * 32),
           "payTo": xs.strkey_encode("G", b"\xbb" * 32), "maxTimeoutSeconds": 60, "extra": {"areFeesSponsored": True}}
    return {"bundle_version": "apc-0.12", "payment_payload": {"x402Version": 2, "accepted": acc, "payload": {
        "transaction": base64.b64encode(env).decode("ascii")}},
        "settlement": {"success": True, "transaction": "ab" * 32, "network": "stellar:testnet"}}


class ErrorMessageOtherReaders(unittest.TestCase):
    def test_stellar_xrpl_permit2_auth_capture_built(self):
        """the four readers that test_the_other_readers_on_the_real_corpus reaches only with the corpus, on bundles built
        here with test keys: errorMessage (x402 v2 5.3.2 at 2637197: an optional string) changes nothing, and a member
        that is not a string (null included: optional is absent, not null) is refused, after a settled and a failed reply.
        The four readers are x402 v2 only (apc-0.13, x402 v1, defines no errorMessage and is not read by any of them)."""
        bases = {"xlm": xlm_built(), "xrp": xrp_built.bundle(xrp_built.payment()[0]), "permit2": permit2_built(),
                 "authcap": authcap_built.charge_bundle()}
        for name, b in bases.items():
            net = b["payment_payload"]["accepted"]["network"]
            replies = [b["settlement"]] if "settlement" in b else []
            replies.append({"success": False, "transaction": "", "network": net, "errorReason": "unexpected_settle_error"})
            for st in replies:
                d = copy.deepcopy(b)
                d["settlement"] = copy.deepcopy(st)
                want = run(d)
                self.assertNotIn(want["verdict"], ("refused", "unsupported"), (name, want))   # the control
                d["settlement"]["errorMessage"] = "free text"
                got = run(d)
                self.assertEqual((got["verdict"], got["checks"]), (want["verdict"], want["checks"]), name)
                for bad in (5, 1.5, True, None, [], ["x"], {}, {"text": "x"}):
                    d["settlement"]["errorMessage"] = bad
                    got = run(d)
                    self.assertEqual((got["verdict"], got.get("reason")), ("refused", "settlement.errorMessage: not a string"),  # classe-ok: C115 verdict too
                                     (name, st["success"], bad))


class Balances0230(unittest.TestCase):
    def test_the_declared_balances_are_those_of_the_transfer(self):
        """0.23.0: up to 0.22.1 only a delta of at least the amount was asked"""
        both = ("preTokenBalances", "postTokenBalances")
        d = built(chain=True)
        m = d["chain_tx"]["meta"]
        for k, a in zip(both, ("5000", "4000")):        # the source, beside the destination of the fixture
            m[k][0].update(owner=Key(3).addr, programId=sol.SPL_TOKEN)
            m[k].append(dict(m[k][0], accountIndex=2, owner=Key(2).addr, uiTokenAmount={"amount": a, "decimals": 6}))
        self.assertEqual(run(d)["checks"]["C3"], "verified")
        n = 0
        for k in both:
            for i in (0, 1):
                for f in (lambda b: b.update(mint=Key(9).addr), lambda b: b.update(owner=Key(9).addr),
                          lambda b: b.update(programId=sol.TOKEN_2022), lambda b: b["uiTokenAmount"].update(decimals=7),
                          lambda b: b["uiTokenAmount"].update(amount=str(int(b["uiTokenAmount"]["amount"]) + 1))):
                    e = copy.deepcopy(d)
                    f(e["chain_tx"]["meta"][k][i])
                    self.assertTrue(run(e)["checks"]["C3"].startswith("failed:"), (k, i, e["chain_tx"]["meta"][k][i]))
                    n += 1
        self.assertEqual(n, 20)
        for k in both:
            e = copy.deepcopy(d)
            e["chain_tx"]["meta"][k].pop()
            self.assertEqual(run(e)["checks"]["C3"], "failed:balances_not_the_transfers")
        for i, f in ((1, {"mint": Key(9).addr}), (0, {"owner": Key(9).addr}), (0, {"programId": sol.TOKEN_2022})):
            e = copy.deepcopy(d)                        # the same false fact in both lists
            for k in both:
                e["chain_tx"]["meta"][k][i].update(f)
            self.assertEqual(run(e)["checks"]["C3"], "failed:balances_not_the_transfers", f)
        e = copy.deepcopy(d)                            # the source in neither list: not judged
        for k in both:
            e["chain_tx"]["meta"][k].pop()
        self.assertEqual(run(e)["checks"]["C3"], "verified")
        e = copy.deepcopy(d)                            # a token-2022 account the transaction names and does not touch
        for k in both:
            e["chain_tx"]["meta"][k].append(dict(m[k][0], accountIndex=1, programId=sol.TOKEN_2022, mint=Key(9).addr,
                                                 uiTokenAmount={"amount": "7", "decimals": 9}))
        self.assertEqual(run(e)["checks"]["C3"], "verified")
        e["chain_tx"]["meta"][both[1]][-1]["uiTokenAmount"]["amount"] = "8"
        self.assertEqual(run(e)["checks"]["C3"], "failed:balances_not_the_transfers")

    def test_where_the_balances_are_not_judged(self):
        """another program, or token-2022, can move the balances in ways the transfers do not show"""
        import apc_svm
        tx = {"keys": [sol.SPL_TOKEN, "src", "dst"], "instructions": [{"program": 0}]}
        t = {"program": sol.SPL_TOKEN, "accounts": [1, 0, 2, 1], "mint": "m", "decimals": 6, "amount": 5}

        def ask(inner=(), **kw):
            pre, post = ({2: ("m", a, 6, "other", None)} for a in (0, 9))
            return apc_svm._balances_disagree(pre, post, tx, list(inner), [dict(t, **kw)], "payee", 2)
        self.assertTrue(ask())
        self.assertFalse(ask(inner=[(0, {})]))
        self.assertFalse(ask(program=sol.TOKEN_2022))


class Svm737fae0(unittest.TestCase):
    def test_transaction_versions(self):
        for version, tv, want in (("legacy", None, "absent"), (0, None, "absent"), (0, [0], "verified"),
                                  (0, [0, 1], "verified"), (0, [1], "failed:transaction_version_not_advertised"),
                                  ("legacy", [1], "verified"), (0, [], "failed:transaction_version_not_advertised")):
            d = built(chain=True, version=version)
            if tv is not None:
                extra(d)["transactionVersions"] = tv
            r = run(d)
            self.assertEqual(r["checks"].get("S7", "absent"), want, (version, tv))
            self.assertEqual([n for n in r["notes"] if "transactionVersions" in n], [])   # read, not "not interpreted"
            if version == "legacy" and tv is not None:
                self.assertIn("S7: a legacy message", " ".join(r["notes"]))
        for bad in (["1"], ["legacy"], [None], [2], [-1], [True], [0.0], 0, "0", {}):
            d = built(chain=True, version=0)
            extra(d)["transactionVersions"] = bad
            r = run(d)
            self.assertEqual(r["verdict"], "refused", bad)
            self.assertIn("unsupported_transaction_version", r["reason"])  # classe-ok: C115 verdict too

    def test_lighthouse_guards_are_assertions(self):
        for guards, want in (([b"\x02"], "verified"), ([b"\x11\x00", b"\x05"], "verified"),
                             ([b"\x00\x01"], "failed:lighthouse_instruction_not_an_assertion"),   # MemoryWrite
                             ([b"\x01"], "failed:lighthouse_instruction_not_an_assertion"),       # MemoryClose
                             ([b""], "failed:lighthouse_instruction_not_an_assertion"),
                             ([b"\x12"], "failed:lighthouse_instruction_not_an_assertion"),
                             ([b"\x02", b"\x00"], "failed:lighthouse_instruction_not_an_assertion")):
            r = run(built(chain=True, guards=guards))
            self.assertEqual(r["checks"]["S7"], want, guards)
            self.assertEqual(r["verdict"], "chain_verified" if want == "verified" else "chain_failed")
        self.assertNotIn("S7", run(built(chain=True))["checks"])

    def test_ata_creation(self):
        d = built(chain=True, ata_create=True)
        self.assertEqual(run(d)["checks"]["S3"], "failed:fee_payer_in_an_instruction")   # unmarked: SVM 5.4 MUST NOT
        extra(d)["ataCreationRequired"] = True
        self.assertEqual(run(d)["checks"]["S3"], "not_evaluated:fee_payer_funds_ata_creation")
        self.assertEqual(run(d)["verdict"], "chain_incomplete")
        extra(d)["ataCreationRequired"] = False
        self.assertEqual(run(d)["checks"]["S3"], "failed:fee_payer_in_an_instruction")
        d = built(chain=True, ata_create=True, fee_payer_program=True)   # the fee payer elsewhere too: still a failure
        extra(d)["ataCreationRequired"] = True
        self.assertEqual(run(d)["checks"]["S3"], "failed:fee_payer_in_an_instruction")
        d = built(chain=True, ata_create=True, ata_inner=True)   # the rent paid by the fee payer under it: the same
        extra(d)["ataCreationRequired"] = True
        self.assertEqual(run(d)["checks"]["S3"], "not_evaluated:fee_payer_funds_ata_creation")
        d = built(chain=True, ata_create=True, ata_inner=True, ata_funder=1)   # funded by the client, the fee payer only as the program called under it
        ix = d["chain_tx"]["meta"]["innerInstructions"][0]["instructions"][0]
        ix["accounts"][0] = 1
        self.assertEqual(run(d)["checks"]["S3"], "verified")                    # control: the fee payer nowhere
        ix["programIdIndex"] = 0
        self.assertEqual(run(d)["checks"]["S3"], "failed:fee_payer_in_an_instruction")
        for data in (b"", b"\x00", b"\x02"):   # Create, RecoverNested: only CreateIdempotent (1) is the exception
            d = built(chain=True, ata_create=True, ata_data=data)
            extra(d)["ataCreationRequired"] = True
            self.assertEqual(run(d)["checks"]["S3"], "failed:fee_payer_in_an_instruction", data)
        d = built(chain=True)
        extra(d)["ataCreationRequired"] = True
        self.assertEqual(run(d)["checks"]["S3"], "verified")
        self.assertEqual([n for n in run(d)["notes"] if "ataCreationRequired" in n], [])   # read, so not "not interpreted"
        for bad in ("yes", 1, None):
            extra(d)["ataCreationRequired"] = bad
            self.assertEqual(run(d)["verdict"], "refused", bad)

    def test_settlement_payer(self):
        d = built(chain=True)
        d["settlement"]["payer"] = Key(2).addr
        r = run(d)
        self.assertEqual(r["checks"]["T1"], "verified")
        self.assertNotIn("settlement.payer is the fee payer", " ".join(r["notes"]))
        d["settlement"]["payer"] = Key(1).addr
        r = run(d)
        self.assertEqual(r["checks"]["T1"], "verified")
        self.assertIn("T1: settlement.payer is the fee payer", " ".join(r["notes"]))
        d["settlement"]["payer"] = Key(9).addr
        self.assertEqual(run(d)["checks"]["T1"], "failed:settlement_payer_mismatch")


class SvmAmount06279b2(unittest.TestCase):
    """SPEC 32.35: the amount is equal, unless a program that can be a smart wallet is at the top level."""
    MORE = "failed:the_transfer_is_more_than_the_amount"

    def test_below_equal_above_on_every_shape(self):
        import random
        r, seen = random.Random(4903), {}
        for _ in range(400):
            shape = {"inner": r.random() < 0.4, "chain": r.random() < 0.7, "ata_create": r.random() < 0.4, "memos": r.choice((0, 1, 2)),
                     "guards": r.choice(((), (b"\x02",))), "version": r.choice(("legacy", 0))}
            if shape["inner"]:
                shape["chain"] = True                       # what a program calls is read from chain_tx only
            paid = r.choice((1, 2, 1000, 10 ** 12))
            asked = max(0, paid + r.choice((-10 ** 6, -1, 0, 0, 1, 10 ** 6)))
            d = built(amount=paid, **shape)
            d["payment_payload"]["accepted"]["amount"] = str(asked)
            under = "failed:no_matching_transfer" if shape["chain"] or not shape["ata_create"] else "not_evaluated:transfer_may_be_inside_a_program_call"
            want = under if asked > paid else "not_evaluated:transfer_inside_a_program_call_declared" if shape["inner"] else "verified" if asked == paid else self.MORE
            got = run(d)
            self.assertEqual(got["checks"]["S2"], want, (shape, paid, asked))
            self.assertEqual(any("is not in the bundle" in n for n in got["notes"] if n.startswith("S2:")), asked < paid and shape["inner"])
            if want == self.MORE:
                self.assertEqual(got["verdict"], "chain_failed")
            k = (shape["inner"], shape["ata_create"], (asked > paid) - (asked < paid))
            seen[k] = seen.get(k, 0) + 1
        self.assertEqual(len(seen), 12, seen)               # every shape with every side of the amount

    def test_two_defects_at_once(self):
        d = built(chain=True, amount=1001)
        d["payment_payload"]["accepted"]["amount"] = "1000"
        d["settlement"]["payer"] = Key(9).addr
        d["payment_payload"]["accepted"]["extra"]["memo"] = "x"
        c = run(d)["checks"]
        self.assertEqual([c[k] for k in ("S2", "S5", "T1")], [self.MORE, "failed:memo_mismatch", "failed:settlement_payer_mismatch"])


class Sources(unittest.TestCase):
    def test_the_fourteen_files_are_pinned_and_copied(self):
        with open(os.path.join(ROOT, "SOURCES.json"), encoding="utf-8") as fh:
            src = {s["id"]: s for s in json.load(fh)["sources"]}
        d = os.path.join(ROOT, "sources", "x402_specs_20261223")
        with open(os.path.join(d, "SHA256SUMS"), encoding="utf-8") as fh:
            sums = dict(reversed(line.split()) for line in fh if line.strip())
        names = {"x402-scheme-exact-evm": "scheme_exact_evm.md", "x402-scheme-exact": "scheme_exact.md",
                 "x402-specification-v2": "x402-specification-v2.md", "x402-scheme-exact-svm": "scheme_exact_svm.md",
                 "x402-scheme-exact-stellar": "scheme_exact_stellar.md", "x402-builder-code": "builder_code.md",
                 "x402-transport-mcp": "mcp.md", "x402-transport-http": "http.md",
                 "x402-scheme-auth-capture-evm": "scheme_auth_capture_evm.md",
                 "x402-scheme-auth-capture": "scheme_auth_capture.md", "x402-scheme-exact-xrpl": "scheme_exact_xrpl.md",
                 "x402-payment-identifier": "payment_identifier.md", "x402-specification-v1": "x402-specification-v1.md",
                 "x402-transport-a2a": "a2a.md"}
        self.assertEqual(sorted(sums), sorted(names.values()))
        import hashlib
        with open(os.path.join(ROOT, "sources", "x402_specs_20261228", "SHA256SUMS"), encoding="utf-8") as fh:     # SPEC 32.35: moved since
            later = dict(reversed(line.split()) for line in fh)
        self.assertEqual(sorted(later), ["scheme_exact_hedera.md", "scheme_exact_svm.md"])
        for i, n in names.items():
            self.assertEqual(src[i]["kind"], "github-commit")
            self.assertTrue(src[i]["ref"].startswith("x402-foundation/x402@main:specs/") and src[i]["ref"].endswith("/" + n))
            for folder, listed in [(d, sums)] + [(d.replace("20261223", "20261228"), later)] * (n in later):
                with open(os.path.join(folder, n), "rb") as fh:
                    h = hashlib.sha256(fh.read()).hexdigest()
                self.assertEqual(h, listed[n], n)
            self.assertIn("sha256 %s...%s" % (h[:8], h[-4:]), src[i]["why"])

    def test_every_x402_file_the_code_cites_is_pinned(self):
        """the census: every specs/...md of x402 that a module apc_*.py cites, and the files it cites by name only
        (auth-capture as scheme_auth_capture{,_evm}.md, A2A as a2a.md), has a github-commit pin"""
        import glob
        import re
        with open(os.path.join(ROOT, "SOURCES.json"), encoding="utf-8") as fh:
            refs = {s["ref"] for s in json.load(fh)["sources"] if s["kind"] == "github-commit"}
        pinned = {r.split("@main:", 1)[1] for r in refs if r.startswith("x402-foundation/x402@main:")}
        cited = set()
        for f in glob.glob(os.path.join(ROOT, "apc_*.py")):
            with open(f, encoding="utf-8") as fh:
                t = fh.read()
            if "x402" in t:
                cited |= set(re.findall(r"\b(specs/[A-Za-z0-9_./-]+\.md)\b", t))
                if "scheme_auth_capture{,_evm}.md" in t:
                    cited |= {"specs/schemes/auth-capture/scheme_auth_capture.md",
                              "specs/schemes/auth-capture/scheme_auth_capture_evm.md"}
                if re.search(r"\ba2a\.md\b", t):
                    cited.add("specs/transports-v2/a2a.md")
        self.assertGreaterEqual(len(cited), 10)
        self.assertEqual(sorted(cited - pinned), [])


if __name__ == "__main__":
    unittest.main()
