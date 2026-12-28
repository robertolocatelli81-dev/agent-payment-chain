"""SPEC 32.39: ML-DSA-65 beside Ed25519 on the guard's decisions and on the records of an accepted risk."""
import contextlib
import copy
import hashlib
import io
import itertools
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tests import test_decisions as D        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
from tests import test_risk as K
from tests import test_mandate as T
import apc_decisions as ad
import apc_guard as g
import apc_report as rep
import apc_risk as ar
import nucleo.mldsa

SEED, KEY, NOW = D.SEED, D.KEY, D.NOW
ML, ML2 = bytes(range(40, 72)), bytes(range(41, 73))
HERE = nucleo.mldsa.mldsa_private_class(65) is not None


def one(signed):
    return rep.canonical(signed).decode("utf-8")


@unittest.skipUnless(HERE, "no ML-DSA-65 in this Python (the package cryptography, 48 or later)")
class Two(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pk, cls.pk2 = rep.ml_dsa_public(ML), rep.ml_dsa_public(ML2)
        db = G.state()
        db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        docs = [G.listed(NOW - 10), G.listed(NOW - 301), G.listed(value=1), G.listed()]
        made = [g.decide(copy.deepcopy(d), T.USER.jwk, db, NOW, status_key=T.OTHER.jwk) for d in docs]
        cls.lines = [g.sign_next(db, SEED, o, ml) for o, ml in zip(made, (ML, None, ML, ML))]        # version 1 and version 3 in one file
        cls.report = json.loads(cls.lines[0])["report"]

    def both(self, seed=SEED, ml=ML):
        return rep.sign_two(self.report, seed, ml)

    def test_the_table(self):
        three, v1 = self.both(), rep.sign(self.report, SEED)
        for signed, given, says, want in ((v1, None, "absent", ("allowed", None)), (v1, self.pk, "absent", ("not_the_guard_s", "ml_dsa_65:absent")),
                                          (three, None, "key_not_given", ("allowed", None)), (three, self.pk, "verified", ("allowed", None)),
                                          (three, self.pk2, "failed:signed_by_another_key", ("not_the_guard_s", "ml_dsa_65:failed:signed_by_another_key")),
                                          (dict(three, ml_dsa_65_signature="00" * 3309), self.pk, "failed:signature_invalid", ("not_the_guard_s", "ml_dsa_65:failed:signature_invalid"))):
            out, good = ad.check([one(signed)], KEY, None, given)
            self.assertEqual((out[0]["verdict"], out[0]["reason"], out[0]["ml_dsa_65"], good), (*want, says, want[0] == "allowed"))
        out, good = ad.check(self.lines, KEY)                       # linked across the versions
        self.assertEqual(([(x["n"], x["verdict"], x["ml_dsa_65"]) for x in out], good),
                         ([(1, "allowed", "key_not_given"), (2, "refused", "absent"), (3, "refused", "key_not_given"), (4, "allowed", "key_not_given")], True))
        out, good = ad.check(self.lines, KEY, None, self.pk)
        self.assertEqual(([(x["verdict"], x["ml_dsa_65"]) for x in out], good), ([("allowed", "verified"), ("not_the_guard_s", "absent"), ("refused", "verified"), ("allowed", "verified")], False))

    def test_every_pair_of_defects(self):
        """Each signature sound, by another key, or broken; the reader's ML-DSA key given or not: the first reason is that of Ed25519."""
        for ed, ml, given in itertools.product(("ok", "other", "broken"), ("ok", "other", "broken", "swapped"), (None, self.pk)):
            s = self.both(D.OTHER if ed == "other" else SEED, ML2 if ml == "other" else ML)
            if ed == "broken":
                s["signature"] = s["signature"][:-1] + "01"[s["signature"][-1] == "0"]
            if ml == "broken":
                s["ml_dsa_65_signature"] = "%02x" % (int(s["ml_dsa_65_signature"][:2], 16) ^ 1) + s["ml_dsa_65_signature"][2:]
            if ml == "swapped":                                     # who forges only one signature puts his own beside the good one
                own = self.both(SEED, ML2)
                s.update(ml_dsa_65_key_sha256=own["ml_dsa_65_key_sha256"], ml_dsa_65_signature=own["ml_dsa_65_signature"])
            held, says = rep.verify_two(s, KEY, given)
            self.assertEqual(held, {"other": "failed:signed_by_another_key"}.get(ed, "failed:signature_invalid" if ed == "broken" or ml == "swapped" else "verified"), (ed, ml))
            self.assertEqual(says, "key_not_given" if given is None else {"ok": "verified", "broken": "failed:signature_invalid"}.get(ml, "failed:signed_by_another_key"), (ed, ml))
            out, good = ad.check([one(s)], KEY, None, given)
            why = held if held != "verified" else None if says in ("verified", "key_not_given") else "ml_dsa_65:" + says
            self.assertEqual((out[0]["verdict"], out[0]["reason"]), ("not_the_guard_s" if why else "allowed", why), (ed, ml))
            self.assertEqual(good, held == "verified" and says in ("verified", "key_not_given"), (ed, ml, given is None))

    def test_neither_signature_is_one_of_another_version(self):
        s = self.both()
        less = {k: v for k, v in s.items() if not k.startswith("ml_dsa")}
        self.assertEqual(rep.verify_two(dict(less, apc_signed_report=1), KEY), ("failed:signature_invalid", "absent"))
        for doc in (less, dict(s, apc_signed_report=1), dict(rep.sign(self.report, SEED), apc_signed_report=3), dict(s, apc_signed_report=2), dict(s, apc_signed_report=True),
                    dict(s, apc_signed_report=3.0), dict(s, apc_signed_report="3"), [], None, "x", {}):
            self.assertRaises(rep.Bad, rep.verify_two, doc, KEY, self.pk)
        crafted = {k: s[k] for k in ("report", "public_key", "ml_dsa_65_key_sha256")}         # a report of version 1 that reads as the bytes of version 3
        self.assertEqual(rep.verify_two(dict(s, signature=rep.sign(crafted, SEED)["signature"]), KEY, self.pk), ("failed:signature_invalid", "verified"))
        own = self.both(D.OTHER)                                    # another Ed25519 key beside the good ML-DSA signature
        moved = dict(s, public_key=own["public_key"], key_id=own["key_id"], signature=own["signature"])
        self.assertEqual(rep.verify_two(moved, own["public_key"], self.pk), ("verified", "failed:signature_invalid"))
        self.assertRaises(rep.Bad, rep.verify, s, KEY)              # `apc_report.py verify` reads 1 and 2
        self.assertEqual(rep.sign_two(self.report, SEED, None), rep.sign(self.report, SEED))
        self.assertEqual(rep.verify_two(dict(s, key_id="0" * 16), KEY, self.pk), ("failed:key_id_not_the_key", "verified"))

    def test_every_change_is_seen(self):
        """Generated: a member more, one less, another type, one digit changed, anywhere in the signed record."""
        r, good = random.Random(204), self.both()
        for k in good:
            self.assertRaises(rep.Bad, rep.verify_two, {x: v for x, v in good.items() if x != k}, KEY, self.pk)
            for w in (None, 1, True, [], {}, "", "zz", good["signature"][:-2], good["signature"].upper(), "0" * 6619):
                if k != "report":
                    self.assertRaises(rep.Bad, rep.verify_two, dict(good, **{k: w}), KEY, self.pk)
        self.assertRaises(rep.Bad, rep.verify_two, dict(good, more=1), KEY, self.pk)
        for _ in range(int(os.environ.get("APC_ML_CASES") or 60)):
            s = copy.deepcopy(good)
            k = r.choice(sorted(set(s) - {"apc_signed_report", "report"}))
            i = r.randrange(len(s[k]))
            s[k] = s[k][:i] + r.choice(sorted(set("0123456789abcdef") - {s[k][i]})) + s[k][i + 1:]
            self.assertNotEqual(rep.verify_two(s, KEY, self.pk), ("verified", "verified"), (k, i))
            s = copy.deepcopy(good)
            s["report"][r.choice(sorted(s["report"]))] = r.choice((None, 7, "x"))
            if s != good:
                self.assertEqual(rep.verify_two(s, KEY, self.pk), ("failed:signature_invalid",) * 2)

    def test_the_second_signature_changes_nothing_else(self):
        """The same decisions with one signature and with two: the same answers, but for the hash of the record and `ml_dsa_65`."""
        for ml, key in ((ML, None), (ML, self.pk)):
            two, last = [], None
            for x in self.lines:
                r = dict(json.loads(x)["report"], previous_sha256=last)
                two.append(one(rep.sign_two(r, SEED, ml)))
                last = hashlib.sha256(two[-1].encode("utf-8")).hexdigest()

            def bare(got):
                return [{k: v for k, v in x.items() if k not in ("record_sha256", "ml_dsa_65")} for x in got[0]], got[1]
            self.assertEqual(bare(ad.check(two, KEY, None, key)), bare(ad.check(self.lines, KEY)))

    def test_an_accepted_risk(self):
        ids = [hashlib.sha256(rep.canonical(json.loads(x))).hexdigest() for x in self.lines]
        r, key = K.record(ids[:1]), rep.sol.ed25519_public(K.SEED).hex()
        base = ad.check(self.lines, KEY)
        for ml, given, state in ((ML, self.pk, "accepted"), (ML, None, "accepted"), (ML, self.pk2, "not_signed_by_that_key"), (None, self.pk, "not_signed_by_that_key"), (None, None, "accepted")):
            with tempfile.TemporaryDirectory() as t:
                p = os.path.join(t, "r")
                with open(p, "w", encoding="utf-8") as f:
                    f.write(one(rep.sign_two(r, K.SEED, ml)))
                got = ad.check(self.lines, KEY, ar.records(p, key, given))
            self.assertEqual((got[0][0]["risk_acceptance"].get("reason", got[0][0]["risk_acceptance"]["state"]), [x["verdict"] for x in got[0]]), (state, [x["verdict"] for x in base[0]]))

    def test_the_command_lines(self):
        with tempfile.TemporaryDirectory() as t:
            def f(name, v):
                p = os.path.join(t, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(v if isinstance(v, str) else json.dumps(v))
                return p

            def run(main, *a):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(g.time, "time", return_value=NOW), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    return main(["p", *a]), out.getvalue(), err.getvalue()
            seed, ml, key = f("seed", SEED.hex()), f("ml", ML.hex()), f("key", self.pk.hex() + "\n")
            rc, out, _ = run(rep.main, "ml-dsa-key", ml)
            self.assertEqual((rc, out), (0, self.pk.hex() + "\n"))
            for a in ((), (ml, ml), ("--keys", ml)):
                self.assertEqual(run(rep.main, "ml-dsa-key", *a)[0], 64)
            db = os.path.join(t, "db")
            base = (f("d", G.listed()), "--user-key", f("u", T.USER.jwk), "--status-key", f("k", T.OTHER.jwk), "--state", db)
            for more, why in ((("--sign-ml-dsa", ml), "only beside --sign"), (("--sign", seed, "--sign-ml-dsa", seed), "one seed for both"), (("--sign", seed, "--sign-ml-dsa", key), "seed file")):
                rc, out, err = run(g.main, *base, "--new-state", *more)
                self.assertEqual((rc, out, why in err, os.path.exists(db)), (64, "", True, False), err)      # said before anything is decided
            with mock.patch.object(nucleo.mldsa, "mldsa_private_class", return_value=None):
                rc, out, err = run(g.main, *base, "--new-state", "--sign", seed, "--sign-ml-dsa", ml)
                self.assertEqual((rc, out, "needs the package cryptography" in err, os.path.exists(db)), (64, "", True, False))
            rc, out, _ = run(g.main, *base, "--new-state", "--sign", seed, "--sign-ml-dsa", ml)
            self.assertEqual((rc, json.loads(out)["apc_signed_report"], ML.hex() in out, SEED.hex() in out), (0, 3, False, False))
            lines, k2, v1 = f("lines", out), f("k2", self.pk2.hex()), f("v1", self.lines[1])
            for a, want in (((lines,), 0), ((lines, "--ml-dsa-key", key), 0), ((lines, "--ml-dsa-key", k2), 1), ((lines, "--ml-dsa-key", ml), 64), ((lines, "--ml-dsa-key", ""), 64), ((lines, "--ml-dsa-key"), 64),
                            ((lines, "--ml-dsa-key", os.path.join(t, "no")), 64), ((lines, "--ml-dsa-key", key, "--ml-dsa-key", key), 64), ((lines, "--risk-ml-dsa-key", key), 64), ((v1, "--ml-dsa-key", key), 1)):
                self.assertEqual(run(ad.main, KEY, *a)[0], want, a)
            import apc_http
            with mock.patch.object(apc_http, "_verify_sig", side_effect=apc_http.NoLibrary):         # asked to check it and unable: never as if it had not been asked
                self.assertEqual([run(ad.main, KEY, lines, *a)[0] for a in ((), ("--ml-dsa-key", key), ("--ml-dsa-key", k2))], [0, 64, 1])
            rid = json.loads(run(ad.main, KEY, lines)[1])["record_sha256"]
            fields = f("fields", {x: v for x, v in K.record([rid]).items() if x != "format"})
            rc, out, _ = run(ar.main, f("s3", K.SEED.hex()), fields, "--ml-dsa", ml)
            self.assertEqual((rc, json.loads(out)["apc_signed_report"]), (0, 3))
            risks, rk = f("risks", out), rep.sol.ed25519_public(K.SEED).hex()
            for a, state in (((), "accepted"), (("--risk-ml-dsa-key", key), "accepted"), (("--risk-ml-dsa-key", k2), "not_established")):
                rc, out, _ = run(ad.main, KEY, lines, "--risk", risks, "--risk-key", rk, *a)
                self.assertEqual((rc, json.loads(out)["risk_acceptance"]["state"]), (0, state))
            for a in (("--ml-dsa",), ("--ml-ds", ml), ("--ml-dsa", f("s4", K.SEED.hex())), ("--ml-dsa", ml, "x")):
                self.assertEqual(run(ar.main, f("s3", K.SEED.hex()), fields, *a)[:2], (64, ""), a)

    def test_openssl_reads_the_same_signature(self):
        """Another implementation: `openssl pkeyutl -verify` of OpenSSL 3.5 or later, on the public key in its SubjectPublicKeyInfo (RFC 9881)."""
        exe = next((p for p in (shutil.which("openssl"), "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl")
                    if p and os.path.exists(p) and (lambda m: m and (int(m[1]), int(m[2])) >= (3, 5))(
                        re.match(r"OpenSSL (\d+)\.(\d+)", subprocess.run([p, "version"], capture_output=True, text=True).stdout))), None)
        if exe is None:
            self.skipTest("no OpenSSL 3.5 or later")
        s = self.both()
        with tempfile.TemporaryDirectory() as t:
            def f(name, b):
                with open(os.path.join(t, name), "wb") as fh:
                    fh.write(b)
                return os.path.join(t, name)
            pub = f("pub", bytes.fromhex("308207b2300b0609608648016503040312038207a100") + self.pk)
            for msg, rc in ((rep._both(s), 0), (rep._both(s) + b" ", 1)):
                p = subprocess.run([exe, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", pub, "-rawin", "-in", f("m", msg), "-sigfile", f("sig", bytes.fromhex(s["ml_dsa_65_signature"]))],
                                   capture_output=True, text=True)
                self.assertEqual((p.returncode, "Verified Successfully" in p.stdout), (rc, rc == 0), p.stderr)


class Without(unittest.TestCase):
    def test_no_ml_dsa_here(self):
        with mock.patch.object(nucleo.mldsa, "mldsa_private_class", return_value=None):
            self.assertRaises(rep.Bad, rep.ml_dsa_public, ML)
            self.assertRaises(rep.Bad, rep.sign_two, {}, SEED, ML)
            self.assertEqual(rep.sign_two({}, SEED, None)["apc_signed_report"], 1)


if __name__ == "__main__":
    unittest.main()
