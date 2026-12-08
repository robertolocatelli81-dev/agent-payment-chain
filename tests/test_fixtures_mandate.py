"""SPEC 31.8: the synthetic mandate fixtures distributed with the public tree (tests/fixtures_mandate, made by
tools/gen_mandate_fixtures.py) give, through the command a reader runs, the MP outcomes MANIFEST.json declares, and
each file has the sha256 MANIFEST.json pins. Until 0.21.10 only base.json was read by a public test; the others ran
only beside the private corpus. Run from the root: python3 -m unittest tests.test_fixtures_mandate"""
import hashlib
import json
import os
import unittest

from tests.test_amend0212 import PACK, env, needs_pack, verify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures_mandate")
with open(os.path.join(FIX, "MANIFEST.json"), "rb") as _fh:
    MANIFEST = json.loads(_fh.read().decode("utf-8"))


class TestFixturesMandate(unittest.TestCase):

    def test_manifest_names_every_file(self):
        on_disk = sorted(f[:-5] for f in os.listdir(FIX) if f.endswith(".json") and f != "MANIFEST.json")
        self.assertEqual(on_disk, sorted(MANIFEST["cases"]))

    def test_each_file_has_its_pinned_hash(self):
        for case, d in MANIFEST["cases"].items():
            with open(os.path.join(FIX, case + ".json"), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), d["sha256"], case)

    @needs_pack
    def test_each_case_gives_its_outcomes(self):
        e = env(APC_AP2EV=PACK)
        for case, d in sorted(MANIFEST["cases"].items()):
            with self.subTest(case=case):
                r = verify(os.path.join(FIX, case + ".json"), e)
                checks = json.loads(r.stdout.decode("utf-8"))["checks"]
                self.assertEqual({k: checks.get(k) for k in d["expect"]}, d["expect"])


if __name__ == "__main__":
    unittest.main()
