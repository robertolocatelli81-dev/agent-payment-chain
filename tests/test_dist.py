"""The PyPI package without installing it: tools/build_dist.py writes its tree, tools/check_dist.py runs it from there."""
import ast
import contextlib
import glob
import io
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import check_dist  # noqa: E402

try:
    import cryptography  # noqa: F401
    CRYPTO = True
except ImportError:
    CRYPTO = False
SIGLIB, AP2 = os.environ.get("APC_SIGLIB"), os.environ.get("APC_AP2EV")


class Usage(unittest.TestCase):
    def test_a_printed_docstring_is_ascii(self):
        """Windows writes a piped text in the code page of the system, where another character changes byte or cannot be written."""
        for p in sorted(glob.glob(os.path.join(ROOT, "apc_*.py"))):
            with open(p, encoding="utf-8") as fh:
                text = fh.read()
            if "print(__doc__" in text:
                self.assertTrue(ast.get_docstring(ast.parse(text)).isascii(), p)


    @unittest.skipUnless(SIGLIB, "needs APC_SIGLIB")
    def test_a_case_id_that_is_not_ascii_is_printed_in_any_code_page(self):
        with tempfile.TemporaryDirectory() as t:
            cases = os.path.join(t, "cases.json")
            with open(cases, "w", encoding="utf-8") as fh:
                fh.write('{"cases": [{"id": "caf\u00e9 \u2026 USD\u20ae"}]}')
            for enc in ("cp1252", "cp437", "ascii", "utf-8"):
                r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "apc_ap2.py"), cases], capture_output=True,
                                   env=dict(os.environ, PYTHONIOENCODING=enc))
                self.assertNotIn(b"Traceback", r.stderr, enc)
                self.assertEqual((r.returncode, r.stdout.isascii()), (1, True), enc)
                self.assertIn(b"caf\\xe9 \\u2026 USD\\u20ae", r.stdout, enc)


@unittest.skipUnless(SIGLIB and AP2 and CRYPTO, "needs APC_SIGLIB, APC_AP2EV and cryptography")
class Package(unittest.TestCase):
    def test_the_built_tree_runs_its_example_and_refuses_the_altered_copies(self):
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "pkg")
            r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_dist.py"), out, "--siglib", SIGLIB, "--ap2", AP2],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.isfile(os.path.join(out, "agent_payment_chain", "sources", "xrpl_js_f8c5c72", "definitions.json")))
            self.assertFalse(os.path.exists(os.path.join(out, "LICENSES")))
            run = "import sys; sys.path.insert(0, %r); from agent_payment_chain.__main__ import main; sys.exit(main())" % out
            log = io.StringIO()
            with contextlib.redirect_stdout(log):
                rc = check_dist.main([sys.executable, "-c", run])
            self.assertEqual(rc, 0, log.getvalue())
            self.assertEqual(log.getvalue().count("\nok "), 20, log.getvalue())      # 21 lines, none BAD

    def test_a_library_that_is_not_the_pinned_one_stops_the_build(self):
        with tempfile.TemporaryDirectory() as t:
            fake = os.path.join(t, "ap2")
            os.makedirs(fake)
            r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_dist.py"), os.path.join(t, "pkg"), "--siglib", SIGLIB, "--ap2", fake],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
