"""Ten payments made on Base Sepolia on 2027-01-01 under two mandates, read again offline: what each program says of them is what expected.json says (TRIAL.md).
python3 tests/test_trial.py --show prints one line for each answer."""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_mandate  # noqa: E402
try:
    apc_mandate._load()
except Exception as e:
    if os.environ.get("APC_REQUIRE_DEPS"):
        raise
    raise unittest.SkipTest("the ap2-evidence-pack clone is not there: %s" % e)
import apc_decisions  # noqa: E402
import apc_spend  # noqa: E402
import apc_unpaid  # noqa: E402
import apc_verify  # noqa: E402

DIR = os.path.join(ROOT, "tests", "fixtures_trial")
SHOW = []


def at(name):
    return os.path.join(DIR, name + ".json")


def load(name):
    with open(at(name), encoding="utf-8") as fh:
        return json.load(fh)


def run(module, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = module.main([module.__name__ + ".py", *args])
    return rc, out.getvalue(), err.getvalue()


WANT = load("expected")
PAID = [n for n in WANT["verify"] if n != "payment_8_list_after_the_stop"]


class Trial(unittest.TestCase):
    def verify(self, doc):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            return run(apc_verify, p)

    def test_each_payment(self):
        for name, want in WANT["verify"].items():
            with self.subTest(name):
                rc, out, err = run(apc_verify, at(name))
                self.assertEqual([rc, json.loads(out)["checks"]["MP2"]], want, err)
                SHOW.append("%-32s exit %d, mandate %s" % (name, rc, want[1]))

    def test_each_payment_changed(self):
        """Another amount, another payee, a mandate for another purchase, or the block of another payment of the same amount: exit 1 each time.
        The tenth payment, settled after the end of its mandate, is exit 1 before any change: it shows nothing here."""
        self.assertEqual((len(PAID), [n for n in PAID if WANT["verify"][n][0] != 2]), (10, ["second_mandate_2_late"]))
        for i, name in enumerate(PAID):
            if WANT["verify"][name][0] != 2:
                continue
            doc, other = load(name), load(PAID[(i + 1) % 10])
            changes = {"amount": ("value", "20000"), "payee": ("to", "0x" + "11" * 20)}
            for what, (k, v) in changes.items():
                d = copy.deepcopy(doc)
                d["payment_payload"]["payload"]["authorization"][k] = v
                with self.subTest(name, change=what):
                    self.assertEqual(self.verify(d)[0], 1)
            with self.subTest(name, change="the mandate of another payment"):
                self.assertEqual(self.verify(dict(doc, mandate=other["mandate"]))[0], 1)
            with self.subTest(name, change="the block of another payment"):
                self.assertEqual(self.verify(dict(doc, **{k: other[k] for k in ("settlement", "chain_tx", "inclusion")}))[0], 1)
        SHOW.append("36 changed copies of nine payments, exit 2 before the change: exit 1")

    def spend(self, c):
        args = ["--user-key", at("user_key"), "--status-key", at("status_key"), "--budget-unit", "minor"]
        for n in c["asked"]:
            args += ["--asked", WANT["nodes"][n - 1]]
        for n in c["given"]:
            args += ["--statement", at("statement_%s_node%d" % (c["statements"], n))]
        return run(apc_spend, *args, *c["options"], *map(at, c["files"]))

    def test_the_whole_mandate(self):
        for c in WANT["spend"]:
            with self.subTest(c["case"]):
                rc, out, err = self.spend(c)
                r = json.loads(out)
                self.assertEqual({"exit": rc, **{k: r.get(k) for k in ("verdict", "reason", "also", "total", "held")}}, {k: c[k] for k in ("exit", "verdict", "reason", "also", "total", "held")}, err)
                SHOW.append("%s: %s, exit %d" % (c["case"], c["verdict"], rc))

    def test_the_guard(self):
        rc, out, err = run(apc_decisions, WANT["guard_signer"], os.path.join(DIR, "decisions.jsonl"))
        self.assertEqual(rc, 0, err)
        with open(os.path.join(DIR, "decisions.jsonl"), encoding="utf-8") as fh:
            said = [json.loads(x)["report"] for x in fh]
        self.assertEqual([r.get("reason") or r["decision"] for r in said], WANT["guard"])
        self.assertEqual([x["verdict"] for x in map(json.loads, out.splitlines())], ["refused" if r["decision"] == "stop" else "allowed" for r in said])
        SHOW.append("the guard: %d decisions, %d stops: %s" % (len(said), sum(r["decision"] == "stop" for r in said), ", ".join(r["reason"] for r in said if r["decision"] == "stop")))

    def test_never_paid(self):
        for name, (want, outcome, block) in WANT["unpaid"].items():
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "x.json")
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(load(name)["payment_payload"], fh)
                rc, out, err = run(apc_unpaid, p, "--proof", at("number_" + name), "--final-block", block)
                self.assertEqual((rc, json.loads(out)["outcome"]), (want, outcome), err)
                SHOW.append("%s: %s, exit %d" % (name, outcome, rc))

    def test_the_day_of_the_reader_changes_nothing(self):
        import time
        later = time.time() + 20 * 365 * 86400
        with mock.patch("time.time", lambda: later):
            self.test_each_payment()
            self.test_the_whole_mandate()
            self.test_the_guard()


if __name__ == "__main__":
    show = "--show" in sys.argv
    if show:
        sys.argv.remove("--show")
    end = unittest.main(exit=False).result
    if show:
        print("\n".join(dict.fromkeys(SHOW)))
    sys.exit(not end.wasSuccessful())
