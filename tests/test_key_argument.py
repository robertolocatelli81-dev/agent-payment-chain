"""SPEC 32.70: a private key given on the command line by mistake is refused, exit 64, before a file is read or written, and is not repeated.
Every program, every option and every place. The keys are invented here: hashes of a word. Up to 0.27.0, 18 programs of 21 repeated them."""
import ast
import base64
import contextlib
import glob
import hashlib
import importlib
import io
import json
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_arguments as A  # noqa: E402

HEX = hashlib.sha256(b"an invented key").hexdigest()
B64 = base64.b64encode(hashlib.sha384(b"an invented key").digest()).decode()
KEYS = {"hex": HEX, "0x": "0x" + HEX, "base64": B64[:43] + "=", "groups": " ".join(HEX[i:i + 8] for i in range(0, 64, 8)),
        "pem": "\n".join(["-----BEGIN " + "PRIVATE KEY-----", B64, "-----END " + "PRIVATE KEY-----"]),
        "solana": json.dumps(list(hashlib.sha512(b"an invented key").digest())),
        "stellar": "S" + base64.b32encode(hashlib.sha384(b"an invented key").digest()).decode()[:55]}
PROGRAMS = sorted({p.split()[0] for p in A.PUBLIC})
# the options whose value never has the form of a key: a key there is refused. A new option is written here or in apc_arguments.PUBLIC.
OTHER = set("""--admin --amount --ap2-tsa-cert --bank-key --baud --budget --budget-unit --bundle --cancelled --clock-tolerance --closure --closure-acts
    --closure-acts-ml-dsa-key --closure-ml-dsa-key --closure-stamps --evidence --first-block --gps --gpsd --gpsd-json --http-clock-skew --http-keys
    --issuer-key --key --keys --last-block --max --ml-dsa --ml-dsa-key --nmea --payer-keys --payment-required --period-cap --presentation --price --proof
    --receipt --receipt-key --release --report --require-level --response --risk --risk-ml-dsa-key --risk-stamps --seconds --sign --sign-ml-dsa
    --signed-at --signer-trust --state --state-read --statement --status-key --status-max-age --transaction-data --tsa-ca --tzdb --user-key""".split())
NAMED = {"apc_closure": {"--closure-key", "--closure-acts-key"}, "apc_risk": {"--risk-key"}, "apc_nonce_proof": {"--final-block", "--cancel-block"}}   # of another program, in the text only
NO_VALUE = {"--help", "--json", "--drafts", "--require-http-signature", "--new-state", "--stop-cancels-signed", "--no-address"}


def said(program, args):
    out, module = io.StringIO(), importlib.import_module(program)
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = module.main(args if program == "apc_vi" else [program + ".py", *args])
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


def secret(name):
    return "".join((B64 if name == "pem" else KEYS[name].strip("[]")).split())


class KeyArgument(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(t.name)
        for n in range(5):
            with open("%d.json" % n, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("{}\n")

    def options(self, program):
        """every --name in the text of the program: its docstring, its tables, its calls of argparse"""
        with open(os.path.join(ROOT, program + ".py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        text = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        once = re.findall(r'"([a-z_]+)"', ast.unparse(next(n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
                          and getattr(n.targets[0], "id", "") == "once")).replace("'", '"')) if program == "apc_sca" else []
        return {o for t in text for o in re.findall(r"(?<![\w-])--[a-z][a-z0-9-]*[a-z0-9]", t)} | {"--" + k.replace("_", "-") for k in once}

    def test_every_program_asks(self):
        for path in glob.glob(os.path.join(ROOT, "apc_*.py")):
            name = os.path.basename(path)[:-3]
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if re.search(r"^def main\(argv\)", text, re.M):
                self.assertIn('    if apc_arguments.refused("%s", argv' % name, text)
                self.assertIn(name, A.PUBLIC)

    def test_every_option_is_sorted(self):
        for p in PROGRAMS:
            public = {x for k, v in A.PUBLIC.items() if k.split()[0] == p for x in v if isinstance(x, str)}
            with self.subTest(program=p):
                self.assertEqual(self.options(p) - public - OTHER - NO_VALUE - NAMED.get(p, set()), set())
                self.assertEqual(public - self.options(p), set())

    def test_a_key_in_every_option(self):
        for p in PROGRAMS:
            public = {x for v in (A.PUBLIC[p],) for x in v if isinstance(x, str)}
            for o in sorted(self.options(p) - public):
                for name, k in KEYS.items():
                    for args in (["0.json", o, k], [o + "=" + k, "0.json"]):
                        self.refused(p, args, name)
            for o in sorted(public):
                self.refused(p, ["0.json", o, KEYS["pem"]], "pem")
                for name in ("hex", "base64"):      # taken, for it may be public; here it is out of place, and no error repeats it
                    for args in (["0.json", o, KEYS[name]], ["0.json", o + "=" + KEYS[name]], ["0.json", o, KEYS[name], o, KEYS[name]]):
                        with self.subTest(program=p, args=args):
                            code, text = said(p, args)
                            self.assertNotEqual(code, 0)
                            self.assertNotIn(KEYS[name][:20], text)

    def test_a_key_in_every_place(self):
        for p in PROGRAMS:
            for command in {(), *(tuple(k.split()[1:]) for k in A.PUBLIC if k.split()[0] == p)}:
                public = {*A.PUBLIC[p], *A.PUBLIC.get(" ".join([p, *command]), ())}
                for at in range(len(command), 6):
                    for name, k in KEYS.items():
                        if at in public and name != "pem":
                            continue
                        args = [*command, *("%d.json" % n for n in range(5))][:5]
                        self.refused(p, args[:at] + [k] + args[at:], name)
                        self.refused(p, args[:at] + [k], name)
                        if at in public:
                            continue
                        self.refused(p, args[:at] + ["0.json " + k], name)
                        if name in ("pem", "groups", "solana") and not (p == "apc_nonce_proof" and name != "pem"):   # its places from 2 on are the addresses of nodes
                            self.refused(p, args[:at] + ["x", *k.split()], name)     # $(cat key) without its quotes

    def refused(self, program, args, name):
        before = sorted(os.listdir("."))
        with self.subTest(program=program, args=[a[:12] for a in args], key=name):
            code, text = said(program, args)
            self.assertEqual(code, 64)
            self.assertIn("nothing done: an argument has the form of a private key", text)
            flat, k = "".join(text.split()), secret(name)
            self.assertEqual([k[i:i + 20] for i in range(len(k) - 19) if k[i:i + 20] in flat], [])
            self.assertEqual(sorted(os.listdir(".")), before)

    def test_an_error_of_gap_loss_does_not_repeat_it(self):
        """reached only when every other argument of the guard is right (SPEC 32.70 (e))"""
        for k in (HEX, B64[:43]):
            code, text = said("apc_guard", ["0.json", "--user-key", "1.json", "--state", "s.db", "--gap-loss", k])
            self.assertEqual(code, 64)
            self.assertIn("argument --gap-loss: not_stated, no_rule_found or rule:NAME", text)
            self.assertNotIn(k[:20], text)

    def test_public_values_are_taken(self):
        mint, account = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"     # USDC on Solana, and a public address
        for p, args in (("apc_decisions", [HEX, "r.jsonl", "--head", HEX, "--risk", "f", "--risk-key", HEX, "--closure-key", HEX, "--closure-acts-key", HEX]),
                        ("apc_log", ["check", HEX, "h.json", "r.json", "p.json", "--ml-dsa-key", "f"]), ("apc_log", ["grown", HEX, "h", "r", "p"]),
                        ("apc_report", ["verify", "s.json", HEX]), ("apc_report", ["verify", "s.json", "--keys", "k.json", HEX]), ("apc_report", ["verify", "--keys", "k.json", "s.json", HEX]),
                        ("apc_guard", ["b.json", "--final-block", "0x" + HEX, "--cancel-block=0x" + HEX]), ("apc_unpaid", ["p.json", "--final-block", HEX]),
                        ("apc_statement", ["https://node.example/v2/" + HEX, "node", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", mint, account, "1700000000", "1700000001"]),
                        ("apc_nonce_proof", ["http://localhost:8545/" + B64[:43], "p.json", "http://localhost:8546/" + B64[:43], "--cancelled", "0x" + HEX]),
                        ("apc_klobos", ["state", "http://localhost:8545/" + B64[:43], "node", "e.json", "b.json"]), ("apc_klobos", ["--asked", HEX, "e.json", "b.json"]),
                        ("apc_witness", ["--user-key", HEX, "--last-hash", "0x" + HEX, "m.json", "b.witness"]), ("apc_verify", ["b.json", "--l1-checkpoint", "0x" + HEX]),
                        ("apc_registry", ["verify", "r", "--public-key", HEX, "--head", HEX]), ("apc_spend", ["--asked", HEX, "b.json"])):
            with self.subTest(program=p, args=args):
                self.assertFalse(A.refused(p, args))
        for p, args in (("apc_report", ["verify", HEX]), ("apc_report", ["verify", "s.json", "--keys", HEX]), ("apc_report", ["sign", "s.json", HEX]),
                        ("apc_log", ["head", HEX, "r"]), ("apc_klobos", ["e.json", HEX]), ("apc_registry", ["record", "r", "--key", HEX])):
            with self.subTest(program=p, args=args), contextlib.redirect_stderr(io.StringIO()):
                self.assertTrue(A.refused(p, args))


if __name__ == "__main__":
    unittest.main()
