"""SPEC 32.29 (g): tools/measure_assets.py against tokens simulated here, each wrong in its own way."""
import io
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_verify as av  # noqa: E402
from lib.eip712 import domain_separator  # noqa: E402
from lib.secp256k1 import public_key_to_address, recover_public_key  # noqa: E402
from tools import measure_assets as ma  # noqa: E402

ASSET = "0x" + "ab" * 20
NET = "eip155:5"
ok, revert = (lambda h: {"result": h}), {"error": {"code": 3, "message": "execution reverted"}}


def string(s):
    b = s.encode("utf-8")
    return ok("0x" + ((32).to_bytes(32, "big") + len(b).to_bytes(32, "big") + b.ljust(-(-len(b) // 32) * 32, b"\0")).hex())


def token(name="Coin", version="1", domain=None, high=False, any_sig=False, transfer=True, state=True, separator=True, limit=False):
    dom = {"name": domain or name, "version": version, "chainId": 5, "verifyingContract": ASSET}

    def ask(url, method, params):
        if method == "eth_chainId":
            return ok("0x5")
        if method == "eth_getCode":
            return ok("0x60")
        data = bytes.fromhex(params[0]["data"][2:])
        sel = {av.keccak256(k.encode())[:4]: k for k in ("symbol()", "name()", "version()", "decimals()", "DOMAIN_SEPARATOR()",
                                                         "authorizationState(address,bytes32)", ma.SIG.decode())}.get(data[:4])
        w = [data[4 + 32 * i:36 + 32 * i] for i in range(9)]
        if sel in ("symbol()", "name()"):
            return string(name)
        if sel == "version()":
            return string(version)
        if sel == "decimals()":
            return ok("0x" + (6).to_bytes(32, "big").hex())
        if sel == "DOMAIN_SEPARATOR()" and separator:
            return ok("0x" + domain_separator(dom, av.DOMAIN4).hex())
        if sel == "authorizationState(address,bytes32)" and state:
            return ok("0x" + "0" * 64)
        if sel == ma.SIG.decode() and transfer:
            if limit:
                return None
            v, r, s = (int.from_bytes(x, "big") for x in w[6:9])
            msg = {"from": "0x" + w[0][12:].hex(), "to": "0x" + w[1][12:].hex(), "value": 0, "validAfter": 0,
                   "validBefore": ma.UNTIL, "nonce": "0x" + w[5].hex()}
            dg = av.signing_digest(dom, "TransferWithAuthorization", av.TYPES, msg, av.DOMAIN4)
            try:
                good = public_key_to_address(recover_public_key(dg, r, s, v - 27), av.keccak256) == msg["from"]
            except (TypeError, ValueError):
                good = False
            return ok("0x") if any_sig or good and (high or s <= av.SECP_N // 2) else revert
        return revert
    return ask


class Measure(unittest.TestCase):
    def run_on(self, **kw):
        return ma.measure([NET, ASSET, "COIN", "test"], {NET: ["https://rpc.invalid"]}, ask=token(**kw))

    def test_measured(self):
        for kw in ({}, {"separator": False}, {"version": "2"}):
            r = self.run_on(**kw)
            self.assertEqual((r["outcome"], r["name"], r["version"], r["decimals"], r["high_s_refused"]),
                             ("measured", "Coin", kw.get("version", "1"), 6, True), kw)
        self.assertIs(self.run_on(high=True)["high_s_refused"], False)

    def test_a_high_s_signature_of_the_tool_is_sent_low(self):
        """Review of 2026-12-26: the tool signs with a random k, so half of its signatures have a high s; sent as it is,
        such a one is refused by a good token and the token would read `domain_not_found`."""
        real = ma.sign

        def high(digest, key, k):
            r, s, rec = real(digest, key, k)
            return (r, s, rec) if s > av.SECP_N // 2 else (r, av.SECP_N - s, rec ^ 1)
        with mock.patch.object(ma, "sign", high):
            r = self.run_on()
        self.assertEqual((r["outcome"], r["high_s_refused"]), ("measured", True))

    def test_every_other_outcome_has_its_name(self):
        for kw, want in (({"any_sig": True}, "control_failed"), ({"transfer": False, "state": False}, "not_eip3009"),
                         ({"domain": "Other"}, "domain_not_found"), ({"limit": True}, "no_reply")):
            r = self.run_on(**kw)
            self.assertEqual(r["outcome"], want, kw)
            self.assertNotIn("high_s_refused", r)
        row = [NET, ASSET, "COIN", "test"]
        self.assertEqual(ma.measure(row, {}, ask=token())["outcome"], "no_endpoint")
        self.assertEqual(ma.measure(row, {NET: ["u"]}, ask=lambda u, m, p: ok("0x6"))["outcome"], "no_endpoint")

    def whole(self, raw):
        r = io.BytesIO(raw)
        return mock.MagicMock(read=r.read, length=0, __enter__=lambda s: s)        # what http.client gives: `length`, the bytes still to come

    def test_only_a_revert_is_an_answer(self):
        self.assertTrue(ma.reverted(revert))
        self.assertTrue(ma.reverted({"error": {"code": -32000, "message": "execution reverted: x"}}))
        for d in ({"error": {"code": -32005, "message": "rate limit exceeded"}}, {"error": "revert"}, {}):
            self.assertFalse(ma.reverted(d), d)
        reply = {"error": {"code": -32005, "message": "rate limit exceeded"}}
        with mock.patch.object(ma.time, "sleep"), \
                mock.patch.object(ma.urllib.request, "urlopen", side_effect=lambda *a, **k: self.whole(json.dumps(reply).encode())):
            self.assertIsNone(ma.post("https://rpc.invalid", "eth_call", []))
            reply = revert
            self.assertEqual(ma.post("https://rpc.invalid", "eth_call", []), revert)


if __name__ == "__main__":
    unittest.main()
