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
from tests import test_mandate  # noqa: E402,F401  (skips with its reason when the pack, cryptography or openssl is absent)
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
    def verify(self, doc, *more):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            return run(apc_verify, *more, p)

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

    def test_hedera_each_payment(self):
        """The USDC payments on Hedera testnet under a mandate; then each with another amount, payee or text of the record."""
        want = load("hedera/expected")["verdict"]
        self.assertEqual(len(want), 23)
        keys, changed = ["--payer-keys", at("hedera/payer_keys")], 0
        for name, verdict in want.items():
            rc, out, err = run(apc_verify, *keys, at("hedera/" + name))
            r = json.loads(out)
            with self.subTest(name):
                self.assertEqual((rc, r["verdict"], r["failed"]), (0 if verdict == "chain_verified" else 2, verdict, []), err)
            doc = load("hedera/" + name)
            for path, v in ((("payment_payload", "accepted", "amount"), "1"), (("payment_payload", "accepted", "payTo"), "0.0.98"), (("chain_tx", "memo_base64"), "AAAA"), (("chain_tx", "result"), "INVALID_SIGNATURE")):
                d = copy.deepcopy(doc)
                x = d
                for k in path[:-1]:
                    x = x[k]
                x[path[-1]] = v
                with self.subTest(name, change=path[-1]):
                    self.assertEqual(self.verify(d, *keys)[0], 1)
                    changed += 1
        SHOW.append("Hedera testnet: %d USDC payments under a mandate read, none failed; %d changed copies: exit 1" % (len(want), changed))

    def test_hedera_the_whole_mandate(self):
        """We know one public mirror node of the testnet, so the answer is never yes. To try the rule, its answer is also given under a second name: that one is made up here."""
        for r, files, nodes, rc, verdict, reason, total in load("hedera/expected")["spend"]:
            with self.subTest(r, files=files, nodes=nodes), tempfile.TemporaryDirectory() as d:
                args = ["--asked", "mirror", "--statement", at("hedera/%s_statement" % r)]
                if nodes == 2:
                    p = os.path.join(d, "second.json")
                    with open(p, "w", encoding="utf-8") as fh:
                        json.dump(dict(load("hedera/%s_statement" % r), source="made up"), fh)
                    args += ["--asked", "made up", "--statement", p]
                got = run(apc_spend, "--user-key", at("hedera/%s_user_key" % r), "--status-key", at("hedera/%s_status_key" % r), "--payer-keys", at("hedera/payer_keys"), "--budget-unit", "minor",
                          *args, *(at("hedera/%s_%s" % (r, n)) for n in files))
                said = json.loads(got[1])
                self.assertEqual((got[0], said["verdict"], said.get("reason"), said["total"]), (rc, verdict, reason, total), got[2])
                SHOW.append("Hedera testnet, mandate %s, %d payments, %s: %s, exit %d" % (r, len(files), "one node" if nodes == 1 else "a second node made up", verdict, rc))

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
