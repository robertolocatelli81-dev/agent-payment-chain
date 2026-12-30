"""SPEC 32.60: the eleven checks of arXiv 2612.03456v1 (apc_profile.py), on mandates that apc_sample.py invents and on the public payments of tests/fixtures_spend."""
import contextlib
import copy
import io
import json
import os
import tempfile
import time
import unittest

from tests import test_mandate as T
import apc_guard as g
import apc_profile as p
import apc_sample as s
import apc_verify as av

NOW = int(time.time())
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures_spend")


def ask(doc, key):
    return {k: (v["result"], v["reason"]) for k, v in p.profile(copy.deepcopy(doc), key)["checks"].items()}


class Profile(unittest.TestCase):
    def test_what_the_user_signed_and_what_the_agent_wrote(self):
        """The same payment under four mandates: only what the user signed is an anchor, and an instrument is not matched by its id alone."""
        for kw, one, two in (({"price": 1250}, ("met", "the_user_s_mandate_names_the_address"), ("met", "the_user_s_mandate_states_the_amount")),
                             ({}, ("met", "the_user_s_mandate_names_the_address"), ("not_met", "a_cap_is_stated_and_not_an_amount")),
                             ({"address": False}, ("not_met", "only_the_agent_names_the_address"), ("not_met", "a_cap_is_stated_and_not_an_amount")),
                             ({"price": 1249}, ("met", "the_user_s_mandate_names_the_address"), ("not_met", "another_amount")), ({"top": 1249}, ("met", "the_user_s_mandate_names_the_address"), ("not_met", "another_amount"))):
            r = ask(*s.sample(NOW, **kw))
            self.assertEqual((r["O1"], r["O2"]), (one, two), kw)
            self.assertEqual((r["O3"][0], r["O4"][0], r["O5"][0], r["O8"][0]), ("not_met", "met", "not_met", "not_shown"))
            self.assertEqual({k for k, v in r.items() if v[0] == "out_of_scope"}, {"O6", "O7", "O9", "O10", "O11"})
        self.assertEqual(list(p.profile(*s.sample(NOW))["checks"]), ["O%d" % i for i in range(1, 12)])

    def test_the_address_that_the_user_signed_wins(self):
        """The user allows the instrument with one address, the agent pays with the same id and another: AP2's rule by `id` admits it (MP3 `verified`)."""
        other = "0x" + "11" * 20
        inst = dict(T.INSTRUMENT, payee_address=other)
        allow, theirs = [{"type": "payment.allowed_payment_instruments", "allowed": [inst]}], dict(T.INSTRUMENT, payee_address=T.PAYEE)
        for cons, agent, want in ((allow, theirs, "paid_to_another_address"), (allow, T.INSTRUMENT, "paid_to_another_address"), ([], theirs, "only_the_agent_names_the_address"), ([], T.INSTRUMENT, "no_address_is_named")):
            doc = T.scenario([T.BASE[0]] + cons, closed_kw={"payment_instrument": agent})[0]
            self.assertEqual((ask(doc, T.USER.jwk)["O1"], av.verify_bundle(copy.deepcopy(doc))["checks"]["MP3"]), (("not_met", want), "verified"))

        two = [{"type": "payment.allowed_payment_instruments", "allowed": [inst, dict(theirs, id="another")]}]          # the address paid is allowed, for another instrument
        self.assertEqual(ask(T.scenario([T.BASE[0]] + two, closed_kw={"payment_instrument": theirs})[0], T.USER.jwk)["O1"], ("not_met", "paid_to_another_address"))
        self.assertEqual(ask(T.scenario(nonce="0x" + "22" * 32)[0], T.USER.jwk)["O4"], ("not_met", "the_signature_is_not_of_this_mandate"))

    def test_no_anchor_without_the_user_s_key(self):
        doc, key = s.sample(NOW, price=1250)
        five = lambda r: {r["O%d" % i] for i in range(1, 6)}
        self.assertEqual(five(ask(doc, T.OTHER.jwk)), {("not_shown", "open_mandate_not_signed_by_the_user_key")})
        bare = {k: v for k, v in doc.items() if k != "mandate"}
        self.assertEqual(five(ask(bare, key)), {("not_shown", "no_ap2_mandate_that_verifies")})
        forged = copy.deepcopy(doc)
        forged["payment_payload"]["payload"]["authorization"]["value"] = "1"
        self.assertEqual(five(ask(forged, key)), {("not_shown", "the_signature_of_the_payer_is_not_verified")})
        asked = copy.deepcopy(doc)
        asked["payment_payload"]["accepted"]["payTo"] = "0x" + "11" * 20            # what was asked is not what was signed
        self.assertEqual(five(ask(asked, key)), {("not_shown", "a_check_of_the_payment_failed")})
        tied = copy.deepcopy(doc)
        tied["mandate"] = s.sample(NOW, price=1250)[0]["mandate"]
        self.assertEqual({x[0] for x in five(ask(tied, key))}, {"not_shown"})       # the mandate of another user

    def test_a_real_payment_and_the_program(self):
        user = os.path.join(D, "base_sepolia_user.json")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(p.main(["x", "--user-key", user, os.path.join(D, "base_sepolia_0.json")]), 1)
        r = json.loads(out.getvalue())
        self.assertEqual({k: v["result"] for k, v in r["checks"].items() if v["result"] != "out_of_scope"}, {"O1": "not_met", "O2": "not_met", "O3": "not_met", "O4": "met", "O5": "not_met", "O8": "not_shown"})
        for a in ([], ["--user-key", user], [user, "--user-key", user], ["--user-key", user, user, user], ["--user-key", os.path.join(D, "none"), user], ["--user-key", user, user], ["--user-key", os.path.join(D, "base_sepolia_0.json"), user]):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual((p.main(["x", *a]), out.getvalue()), (64, ""), a)


class Sample(unittest.TestCase):
    def test_what_it_writes(self):
        """The guard approves what is inside the terms and stops what is not; what is invented says so inside the signature; no private key is written; nothing is overwritten."""
        with tempfile.TemporaryDirectory() as t:
            for i, (a, want) in enumerate((([], "pay"), (["--budget", "20"], "pay"), (["--budget", "12"], "check_failed"), (["--amount", "5001"], "check_failed"), (["--price", "1250"], "pay"), (["--price", "1251"], "check_failed"), (["--no-address"], "pay"))):
                d = os.path.join(t, str(i))
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(s.main(["x", d, *a]), 0)
                self.assertIn("invented", out.getvalue())
                self.assertEqual(sorted(os.listdir(d)), ["bundle.json", "user.json"])
                doc, key = (av.strict_json(av.read_bundle_bytes(os.path.join(d, n)).decode()) for n in ("bundle.json", "user.json"))
                self.assertEqual(set(key), {"kty", "crv", "x", "y"})
                self.assertNotIn("settlement", doc)
                with contextlib.closing(g.open_state(os.path.join(d, "state.db"), True)) as db:
                    got = g.decide(doc, key, db, int(time.time()), "major")
                self.assertEqual(got["decision"] if want == "pay" else got["reason"].split(":")[0], want, a)
                text = av.strict_json(json.dumps(doc))["mandate"]["pack"]["artifacts"]
                self.assertTrue(all("invented" in json.dumps(p.apc_guard._hop(p.apc_mandate._load()[0], doc["mandate"], x["name"])[0]) for x in text))
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(s.main(["x", d]), 64)
            for a in ([], ["--amount", "1"], [t, "--amount"], [t, "--amount", "0"], [t, "--amount", "1.5"], [t, "--amount", "\u0661"], [t, "--amount", "1", "--amount", "1"], [t, "x"], [t, "--price", "1", "--max", "1"], [t, "--no-address", "--no-address"], [t, "--other"]):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(s.main(["x", *a]), 64, a)
            self.assertFalse(os.path.exists(os.path.join(t, "bundle.json")))
        one, two = (s.sample(NOW)[0] for _ in range(2))
        self.assertNotEqual(one["payment_payload"]["payload"]["authorization"]["from"], two["payment_payload"]["payload"]["authorization"]["from"])


if __name__ == "__main__":
    unittest.main()
