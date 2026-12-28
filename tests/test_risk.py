"""SPEC 32.38: who accepted a risk, in a record of its own (apc_risk.py), beside the guard's decision and never inside its verdict."""
import copy
import hashlib
import io
import contextlib
import itertools
import json
import os
import random
import sys
import tempfile
import unittest
from unittest import mock

from tests import test_decisions as D        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
import apc_decisions as ad
import apc_report as rep
import apc_risk as ar

SEED, OTHER, NOW = bytes(range(2, 34)), bytes(range(3, 35)), D.NOW
KEY = rep.sol.ed25519_public(SEED).hex()
CASES = int(os.environ.get("APC_RISK_CASES") or 250)        # more of them by hand: a signature here is some milliseconds of Python
NO, APART = "not_established", ("risk_acceptance", "loss_allocation")


def who(n):
    return {"organisation": "Example Bank %d" % n, "role": "head of payment risk %d" % n}


def record(payments, at=NOW, **change):
    return dict({"format": ar.FORMAT, "bearer": who(0), "authority": {"act": "Board resolution 12", "act_sha256": "ab" * 32},
                 "decision": {"risk": "The status was older than our bound.", "payments": list(payments), "accepted_at": at, "conditions": ["At most 100 EUR a day."]},
                 "limits": {"suspend": who(1), "restrict": who(2), "approve_beyond": who(3)}, "review": {"review": who(4), "disputes": who(5), "close": who(6)},
                 "loss": "contract:Framework agreement, clause 7"}, **change)


def places(v, at=()):
    """The path of every value of a JSON document, the whole first."""
    yield at
    for k, x in v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ():
        yield from places(x, at + (k,))


def put(doc, at, value):
    if not at:
        return value
    doc = copy.deepcopy(doc)
    x = doc
    for k in at[:-1]:
        x = x[k]
    x[at[-1]] = value
    return doc


def get(doc, at):
    for k in at:
        doc = doc[k]
    return doc


class Risk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [G.listed(NOW - 300), G.listed(NOW - 301), G.listed(value=1), G.listed()]
        cls.lines = D.Decisions.records(None, docs)                                        # allowed, refused (too old), refused (revoked), allowed
        r = json.loads(cls.lines[0])["report"]
        cls.lines.append(D.signed(dict(r, n=5, previous_sha256=cls.sha(cls.lines[3]), status=[dict(r["status"][0], status_as_of=NOW - 301)])))        # stale
        cls.lines.append(D.signed(dict(r, n=6, previous_sha256=cls.sha(cls.lines[4]), status=[dict(r["status"][0], status_as_of=None)])))              # unresolved
        cls.lines.append(D.signed(dict(r, n=7, previous_sha256=cls.sha(cls.lines[5])), D.OTHER))                                                        # not the guard's
        cls.ids = [cls.sha(x) for x in cls.lines]
        cls.dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.dir.cleanup)
        cls.path = os.path.join(cls.dir.name, "records.jsonl")
        with open(cls.path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(cls.lines) + "\n")

    @staticmethod
    def sha(line):
        return hashlib.sha256(rep.canonical(json.loads(line))).hexdigest()

    def run_it(self, text=None, key=KEY, more=()):
        """(exit code, the answers, standard error) of the command, with a --risk file that holds `text`."""
        args = ["apc_decisions.py", D.KEY, self.path]
        if text is not None:
            p = os.path.join(self.dir.name, "risks.jsonl")
            with open(p, "wb") as f:
                f.write(text if isinstance(text, bytes) else text.encode("utf-8"))
            args += ["--risk", p, "--risk-key", key]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ad.main(args + list(more))
        return rc, [json.loads(x) for x in out.getvalue().splitlines()], err.getvalue()

    def apart(self, got):
        """The answers without the two members of 32.38, and those two."""
        return [{k: v for k, v in x.items() if k not in APART} for x in got], [(x["risk_acceptance"].get("reason", x["risk_acceptance"]["state"]), x["loss_allocation"]) for x in got]

    def test_an_acceptance_beside_every_verdict(self):
        rc, plain, err = self.run_it()
        base, two = self.apart(plain)
        self.assertEqual([x["verdict"] for x in base], ["allowed", "refused", "refused", "allowed", "stale", "unresolved", "not_the_guard_s"])
        self.assertEqual((rc, err, two), (1, "", [("no_risk_record_given", NO)] * 7))         # absent is said, not left out
        r = record(self.ids)
        rc2, got, err = self.run_it(D.signed(r, SEED) + "\n")
        self.assertEqual((rc2, self.apart(got)[0], err), (rc, base, ""))                      # stale stays stale, refused stays refused
        self.assertEqual(self.apart(got)[1], [("accepted", r["loss"])] * 6 + [("the_decision_is_not_the_guard_s", NO)])
        want = {"state": "accepted", "risk_record_sha256": self.sha(D.signed(r, SEED)), **{k: v for k, v in r.items() if k not in ("format", "loss")}}
        self.assertTrue(all(x["risk_acceptance"] == want for x in got[:6]))
        for loss in ("rule:Directive (EU) 2015/2366, Article 73", "contract:x", NO):
            self.assertEqual(self.run_it(D.signed(record(self.ids[:1], loss=loss), SEED))[1][0]["loss_allocation"], loss)

    def test_every_set_of_lines(self):
        """Every table row of 32.38 (b) and every set of up to three lines, against the table read again here."""
        mine = self.ids[4]
        kinds = {"good": D.signed(record([mine]), SEED), "good_too": D.signed(record([mine, self.ids[0]], loss=NO), SEED), "early": D.signed(record([mine], NOW - 1), SEED),
                 "another_key": D.signed(record([mine]), OTHER), "another_payment": D.signed(record([self.ids[1]]), SEED), "not_a_record": D.signed(dict(record([mine]), more=1), SEED),
                 "broken": "{", "empty": "", "changed": D.signed(record([mine]), SEED).replace("Board", "board")}
        rc, plain, _ = self.run_it()
        base, seen = self.apart(plain)[0], set()
        for n in range(4):
            for names in itertools.permutations(kinds, n):
                if n == 3 and sum(map(ord, "".join(names))) % 4:                               # one in four of the 504 of three
                    continue
                held = [x for x in names if x in ("good", "good_too", "early")]
                want = "more_than_one_risk_record" if len(held) > 1 else {"early": "accepted_before_the_decision"}.get(held[0], "accepted") if held else \
                    "not_signed_by_that_key" if {"another_key", "changed"} & set(names) else \
                    "a_risk_record_cannot_be_read" if {"not_a_record", "broken", "empty"} & set(names) or not names else "no_risk_record_names_this_decision"
                rc2, got, err = self.run_it("".join(kinds[x] + "\n" for x in names))
                technical, two = self.apart(got)
                self.assertEqual((rc2, technical), (rc, base), names)
                self.assertEqual(two[4], (want, {"good": record([])["loss"]}.get(held[0], NO) if want == "accepted" else NO), names)
                self.assertEqual(err.count("no verdict depends on it"), len({"not_a_record", "broken", "empty"} & set(names)) or int(not names), names)
                seen.add(want)
        self.assertEqual(len(seen), 6)

    def test_nothing_in_the_file_changes_a_verdict(self):
        """Generated bytes: cut, changed and joined records, not UTF-8, nested, of another program; and no file at all."""
        rng, good = random.Random(20261228), D.signed(record(self.ids), SEED).encode("ascii")
        rc, plain, _ = self.run_it()
        base, accepted = self.apart(plain)[0], 0
        for n in range(CASES):
            b = bytearray(good)
            for _ in range(rng.randrange(4)):
                i = rng.randrange(len(b))
                b[i:i + rng.randrange(3)] = rng.choice([b"", b"\n", b"\r\n", b"\xff", b"{", b"\x00", b'"', bytes([rng.randrange(256)]), good[:rng.randrange(len(good))]])
            rc2, got, _ = self.run_it(bytes(b))
            technical, two = self.apart(got)
            self.assertEqual((rc2, technical), (rc, base), bytes(b))
            if two[0][0] == "accepted":
                accepted += 1
                self.assertEqual(got[0]["risk_acceptance"]["risk_record_sha256"], self.sha(good), bytes(b))      # a changed one is never accepted as another
        self.assertTrue(0 < accepted < CASES * .6, accepted)
        for text in (b"[" * 100000, b"null", self.lines[0].encode(), json.dumps(rep.sign(record(self.ids), SEED)).encode() * 2, b"\n" * 5, b" "):
            rc2, got, err = self.run_it(text)
            self.assertEqual((rc2, *self.apart(got)), (rc, base, [("a_risk_record_cannot_be_read", NO)] * 6 + [("the_decision_is_not_the_guard_s", NO)]))
            self.assertNotEqual(err, "")
        two = json.dumps(rep.sign(record(self.ids), SEED, signed_at="2026-12-28T00:00:00Z"))                      # version 2 of the signed report is not this record
        self.assertEqual(self.apart(self.run_it(two)[1])[1][0], ("a_risk_record_cannot_be_read", NO))
        spaced = json.dumps(json.loads(good), indent=None, separators=(" , ", " : ")) + "\r\n"                          # the hash is of the record, not of its line
        self.assertEqual(self.run_it(spaced)[1][0]["risk_acceptance"]["risk_record_sha256"], self.sha(good))
        for p in (os.path.join(self.dir.name, "absent"), self.dir.name, "\0"):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(ad.main(["x", D.KEY, self.path, "--risk", p, "--risk-key", KEY]), rc)
            self.assertEqual(self.apart([json.loads(x) for x in out.getvalue().splitlines()]), (base, [("a_risk_record_cannot_be_read", NO)] * 6 + [("the_decision_is_not_the_guard_s", NO)]))

    def test_every_decision_with_and_without_a_record(self):
        """Generated decisions, sound and not, each read without a record, with a good one and with a bad one: `check` says the same."""
        rng, r = random.Random(92), json.loads(self.lines[0])["report"]
        seen = {}
        for _ in range(CASES):
            lines, last = [], (rng.randrange(1, 3), None)
            for i in range(rng.randrange(1, 4)):
                n = last[0]
                x = dict(r, n=n, previous_sha256=None if n == 1 else last[1] or "cd" * 32, evaluated_at=NOW + rng.randrange(-1, 2),
                         status=[{"artifact": str(j), "status_as_of": rng.choice([None, NOW, NOW - 299, NOW - 302, NOW + 9]),
                                  "status_snapshot_sha256": rng.choice(["ab" * 32] * 3 + [None])} for j in range(rng.randrange(3))])
                if rng.random() < .3:
                    x = {k: v for k, v in x.items() if k not in ad.MORE["pay"]}
                    x.update(decision="stop", reason="budget")
                lines.append(D.signed(x, rng.choice([D.SEED] * 5 + [D.OTHER])))
                last = (n + rng.choice([1] * 6 + [2]), self.sha(lines[-1]))
            ids = [self.sha(x) for x in lines]
            base, good = ad.check(lines, D.KEY)
            for given in (([(record(ids), True, "ef" * 32)], []), ([(record(ids[:1], 0), True, "ef" * 32)], []), ([(record(ids), False, "ef" * 32)], ["x"]), ([], ["x"]), ([], [])):
                got, same = ad.check(lines, D.KEY, given)
                self.assertEqual((self.apart(got)[0], same), (self.apart(base)[0], good))
                for x, line in zip(got, lines):
                    k = (x["verdict"], x["risk_acceptance"]["state"])
                    seen[k] = seen.get(k, 0) + 1
                    self.assertEqual(x["loss_allocation"] if k[1] == NO else NO, NO)
                    if k[1] == "accepted":
                        self.assertGreaterEqual(x["risk_acceptance"]["decision"]["accepted_at"], json.loads(line)["report"]["evaluated_at"])
        for v in ("allowed", "refused", "stale", "unresolved", "a_record_is_missing_or_changed_before_this_one"):
            for state in ("accepted", NO):
                self.assertGreater(seen.get((v, state), 0), 0, (v, state))
        self.assertNotIn(("not_the_guard_s", "accepted"), seen)

    def test_the_record_is_closed(self):
        """Every place of the record: a member more, one less, and every value of another kind."""
        good, tried = record(["ab" * 32, "cd" * 32]), 0
        self.assertEqual(ar.read(copy.deepcopy(good)), good)
        texts = [p for p in places(good) if isinstance(get(good, p), str) and p[0] not in ("format", "loss") and p[-1] != "act_sha256" and "payments" not in p]
        self.assertEqual(len(texts), 17)
        for p in places(good):
            v, wrong = get(good, p), [None, True, 0, 1.0, -1, "", " x", "x ", "x\n", "\u200b", "x" * 301, [], {}, [None], {"organisation": "x"}, "AB" * 32, "ab" * 31]
            fine = ["x", "x" * 300, "Società di pagamento", "AB" * 32, "ab" * 31] if p in texts else [None] if p[-1:] == ("act_sha256",) else [0] if p[-1:] == ("accepted_at",) else \
                [[]] if p[-1:] == ("conditions",) else []
            for w in wrong + fine:
                doc = put(good, p, w)
                if any(type(w) is type(f) and w == f for f in fine):
                    self.assertEqual(ar.read(doc), doc, (p, w))
                else:
                    with self.assertRaises(ValueError, msg=(p, w)):
                        ar.read(doc)
                tried += 1
            if isinstance(v, dict):
                for doc in [put(good, p, dict(v, name="A Person"))] + [put(good, p, {k: x for k, x in v.items() if k != gone}) for gone in v]:
                    with self.assertRaises(ValueError):
                        ar.read(doc)
                    tried += 1
        self.assertGreater(tried, 600)
        for change in ({"loss": "rule:"}, {"loss": "contract:"}, {"loss": "rule: x"}, {"loss": "contract:x "}, {"loss": "law:x"}, {"loss": "Not_established"}, {"loss": "rule:" + "x" * 296}, {"format": "apc-risk-acceptance/2"},
                       {"decision": dict(good["decision"], payments=["ab" * 32] * 2)}, {"decision": dict(good["decision"], payments=[])}):
            with self.assertRaises(ValueError, msg=change):
                ar.read(dict(good, **change))
        self.assertTrue(ar.read(dict(good, loss="rule:" + "x" * 295)))

    def test_the_command_lines(self):
        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return ar.main(["apc_risk.py", *args]), out.getvalue(), err.getvalue()
        seed, fields = (os.path.join(self.dir.name, x) for x in ("seed", "fields.json"))
        with open(seed, "w", encoding="ascii") as f:
            f.write(SEED.hex() + "\n")
        r = record(self.ids[:1], bearer={"organisation": "Società Esempio", "role": "rischi"})

        def write(doc):
            with open(fields, "w", encoding="utf-8") as f:
                f.write(doc if isinstance(doc, str) else json.dumps(doc))
        write({k: v for k, v in r.items() if k != "format"})
        rc, line, err = run(seed, fields)
        self.assertEqual((rc, err, line.count("\n"), line.isascii()), (0, "", 1, True))
        got = self.run_it(line)[1]
        self.assertEqual((got[0]["risk_acceptance"]["bearer"], self.apart(got)[1][1]), (r["bearer"], ("no_risk_record_names_this_decision", NO)))
        for doc in (r, [], None, "{", dict(r, x=1), {"loss": NO}, {k: v for k, v in dict(r, loss="x").items() if k != "format"}, '{"loss":"%s","loss":"%s"}' % (NO, NO)):
            write(doc)
            rc, out, err = run(seed, fields)
            self.assertEqual((rc, out, err.startswith("apc_risk: nothing signed: ")), (64, "", True))
        write({k: v for k, v in r.items() if k != "format"})
        for args in ((), (seed,), (seed, fields, "x"), (fields, seed), (fields, fields), (seed, self.dir.name), (seed, "absent")):
            self.assertEqual(run(*args)[:2], (64, ""))
        self.assertEqual((run("--help")[0], run("-h")[1].startswith("apc_risk.py: ")), (0, True))
        p, h = os.path.join(self.dir.name, "risks.jsonl"), self.ids[0]
        good = D.KEY, self.path
        for args, want in (((*good, "--risk", p, "--risk-key", KEY, "--head", h), 1), ((*good, "--head", h, "--risk-key", KEY, "--risk", p), 1), ((*good, "--risk", p), 64), ((*good, "--risk-key", KEY), 64),
                           ((*good, "--risk", "", "--risk-key", KEY), 64), ((*good, "--risk", p, "--risk-key", ""), 64), ((*good, "--risk", p, "--risk-key", KEY[:-1]), 64), ((*good, "--risk", p, "--risk", p, "--risk-key", KEY), 64),
                           ((*good, "--risk", p, "--risk-key"), 64), ((*good, "--ris", p, "--risk-key", KEY), 64), ((*good, "--head", ""), 64), ((*good, "--head"), 64), ((D.KEY,), 64), ((D.KEY, self.path, p), 64), ((), 64)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ad.main(["apc_decisions.py", *args]), want, args)
        one = os.path.join(self.dir.name, "one.jsonl")
        with open(one, "w", encoding="utf-8") as f:
            f.write(self.lines[0])
        for more in ((), ("--risk", p, "--risk-key", KEY), ("--risk", "absent", "--risk-key", KEY)):                     # exit 0 stays 0
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ad.main(["apc_decisions.py", D.KEY, one, *more]), 0)
        with mock.patch.object(sys, "argv", ["x"]), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ar.main(sys.argv), 64)


if __name__ == "__main__":
    unittest.main()
