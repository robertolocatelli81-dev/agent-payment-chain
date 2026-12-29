"""SPEC 32.38: who accepted a risk, in a record of its own (apc_risk.py), beside the guard's decision and never inside its verdict."""
import copy
import hashlib
import io
import base64
import contextlib
import itertools
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tests import test_decisions as D        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
import apc_decisions as ad
import apc_registry
import apc_report as rep
import apc_risk as ar

SEED, OTHER, NOW = bytes(range(2, 34)), bytes(range(3, 35)), D.NOW
KEY = rep.sol.ed25519_public(SEED).hex()
CASES = int(os.environ.get("APC_RISK_CASES") or 250)        # more of them by hand: a signature here is some milliseconds of Python
NO, APART = "not_established", ("risk_acceptance", "loss_allocation")


BY_NAME, BEFORE, AFTER = {"finding": "after_the_decision", "shown_by": "the_record_it_names"}, *({"finding": x + "_the_decision", "shown_by": "accepted_at_only"} for x in ("before", "after"))
SAME, NO_TIME = ({"finding": NO, "reason": x} for x in ("the_same_second", "no_time_given"))
TIMINGS = (BY_NAME, BEFORE, AFTER, SAME, NO_TIME)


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
        want = {"state": "accepted", "risk_record_sha256": self.sha(D.signed(r, SEED)), "timing": BY_NAME, **{k: v for k, v in r.items() if k not in ("format", "loss")}}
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
                want = "more_than_one_risk_record" if len(held) > 1 else {"early": "accepted_before_the_record_it_names"}.get(held[0], "accepted") if held else \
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
                        self.assertEqual(x["risk_acceptance"]["timing"], BY_NAME)
        for v in ("allowed", "refused", "stale", "unresolved", "a_record_is_missing_or_changed_before_this_one"):
            for state in ("accepted", NO):
                self.assertGreater(seen.get((v, state), 0), 0, (v, state))
        self.assertNotIn(("not_the_guard_s", "accepted"), seen)

    def test_when_it_was_accepted(self):
        """32.38 (c). The three cases of FG-TIDA/use-cases 92 (veritaschain, 2026-12-28): one second before, one after, no time; the verdict, the age and gap_loss do not move."""
        r = dict(json.loads(self.lines[0])["report"], gap_loss="no_rule_found", previous_sha256=None, n=1)
        r["status"] = [dict(r["status"][0], status_as_of=NOW - 300)]
        line, bundle = D.signed(r), r["bundle_sha256"]
        name, (base,) = self.sha(line), ad.check([line], D.KEY)[0]
        self.assertEqual((base["verdict"], base["status"][0]["age"], base["gap_loss"]), ("allowed", 300, "no_rule_found"))
        for named in ([bundle], [name], [name, bundle], ["ab" * 32, bundle]):
            for at, by_bundle in ((NOW - 1, BEFORE), (NOW + 1, AFTER), (None, NO_TIME), (NOW, SAME), (0, BEFORE), (2 ** 60, AFTER)):
                with mock.patch("time.time", return_value=NOW + 5):                             # when it is read, or received, is not a time of the acceptance
                    (got,), good = ad.check([line], D.KEY, ([(ar.read(record(named, at)), True, "ef" * 32)], []))
                self.assertEqual((self.apart([got])[0], good), (self.apart([base])[0], True))
                if name in named and at is not None and at < NOW:
                    self.assertEqual((got["risk_acceptance"], got["loss_allocation"]), ({"state": NO, "reason": "accepted_before_the_record_it_names"}, NO))
                else:
                    self.assertEqual((got["risk_acceptance"]["state"], got["risk_acceptance"]["timing"]), ("accepted", BY_NAME if name in named else by_bundle), (named, at))
        # a bundle decided twice: one acceptance, before the second decision and after the first
        two = D.signed(dict(r, n=2, previous_sha256=name, evaluated_at=NOW + 9))
        got = ad.check([line, two], D.KEY, ([(record([bundle], NOW + 1), True, "ef" * 32)], []))[0]
        self.assertEqual([x["risk_acceptance"]["timing"] for x in got], [AFTER, BEFORE])
        got = ad.check([line], D.KEY, ([(record([bundle], NOW - 1), False, "ef" * 32)], []))[0]
        self.assertEqual(got[0]["risk_acceptance"], {"state": NO, "reason": "not_signed_by_that_key"})     # no time of a record that is not of that key

    def test_the_record_is_closed(self):
        """Every place of the record: a member more, one less, and every value of another kind."""
        good, tried = record(["ab" * 32, "cd" * 32]), 0
        self.assertEqual(ar.read(copy.deepcopy(good)), good)
        texts = [p for p in places(good) if isinstance(get(good, p), str) and p[0] not in ("format", "loss") and p[-1] != "act_sha256" and "payments" not in p]
        self.assertEqual(len(texts), 17)
        for p in places(good):
            v, wrong = get(good, p), [None, True, 0, 1.0, -1, "", " x", "x ", "x\n", "\u200b", "x" * 301, [], {}, [None], {"organisation": "x"}, "AB" * 32, "ab" * 31]
            fine = ["x", "x" * 300, "Società di pagamento", "AB" * 32, "ab" * 31] if p in texts else [None] if p[-1:] == ("act_sha256",) else [0, None] if p[-1:] == ("accepted_at",) else \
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
        self.assertEqual((rc, err, line.count("\n"), line.isascii()), (0, "apc_risk: sha256 %s\n" % self.sha(line), 1, True))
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


class NotAFile(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFO on this system; a folder in the place of a file is tried in Stamps")
    def test_a_register_that_is_a_fifo(self):
        """apc_registry.read_register waited for ever for a writer (up to 0.25.0): refused, as the file of --tsa-ca is."""
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(os.path.join(d, "f"))
            with self.assertRaises(OSError) as e:
                apc_registry.read_register(os.path.join(d, "f"))
            self.assertEqual(e.exception.strerror, "not a regular file")


OPENSSL = shutil.which("openssl")
TSA_CNF = """[ tsa ]
default_tsa = tsa_config1
[ tsa_config1 ]
serial = ./serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
[ v3_tsa ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
[ v3_ca ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
"""


def _ossl(*a, cwd):
    subprocess.run([OPENSSL] + list(a), cwd=cwd, check=True, capture_output=True, timeout=60)


def _make_ca(d, name):
    os.makedirs(d)
    with open(os.path.join(d, "tsa.cnf"), "w", encoding="utf-8") as fh:
        fh.write(TSA_CNF)
    with open(os.path.join(d, "serial"), "w", encoding="utf-8") as fh:
        fh.write("01\n")
    _ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
          "-out", "ca.pem", "-days", "3650", "-subj", "/CN=%s root" % name, "-addext",
          "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    _ossl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "tsa.key", "-out",
          "tsa.csr", "-subj", "/CN=%s tsa" % name, cwd=d)
    _ossl("x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tsa.pem",
          "-days", "3650", "-extfile", "tsa.cnf", "-extensions", "v3_tsa", cwd=d)
    return d

@unittest.skipUnless(OPENSSL, "no openssl here")
class Stamps(unittest.TestCase):
    """32.38 (c): RFC 3161 stamps over the risk records, by an authority made here with openssl; its clock is this computer's, so the decision's time moves instead."""
    @classmethod
    def setUpClass(cls):
        t = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, t, True)
        cls.t, cls.ca, cls.other = t, _make_ca(os.path.join(t, "ca"), "apc risk"), _make_ca(os.path.join(t, "other"), "apc other")
        cnf = os.path.join(cls.ca, "tsa.cnf")
        with open(cnf, encoding="utf-8") as f:
            text = f.read()
        with open(os.path.join(cls.ca, "none.cnf"), "w", encoding="utf-8") as f:
            f.write(text.replace("accuracy = secs:1\n", ""))
        cls.bundle = "cd" * 32

    def stamp(self, digest, ca=None, cnf="tsa.cnf"):
        ca, q, r = ca or self.ca, os.path.join(self.t, "q"), os.path.join(self.t, "r")
        _ossl("ts", "-query", "-digest", digest, "-sha256", "-cert", "-out", q, cwd=ca)
        _ossl("ts", "-reply", "-queryfile", q, "-config", cnf, "-section", "tsa_config1", "-signer", "tsa.pem", "-inkey", "tsa.key", "-chain", "ca.pem", "-out", r, cwd=ca)
        with open(r, "rb") as f:
            return f.read()

    def f(self, name, data):
        p = os.path.join(self.t, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def ask(self, risk, lines, evaluated_at, by_record=False, ca=None):
        """(exit code, risk_acceptance, standard error) for a decision taken at `evaluated_at` and stamps given as lines.
        by_record: the risk record is made here, over the hash of the decision's own record, and stamped now; `risk` and `lines` are not read."""
        rec = {"format": "apc-guard-decision/2", "n": 1, "previous_sha256": None, "decision": "stop", "reason": "x", "bundle_sha256": self.bundle, "evaluated_at": evaluated_at,
               "mandate_sha256": None, "status": [], "status_max_age": 300, "gap_loss": "no_rule_found"}
        decision = D.signed(rec)
        if by_record:
            risk = D.signed(record([hashlib.sha256(rep.canonical(json.loads(decision))).hexdigest()], None), SEED)
            lines = [base64.b64encode(self.stamp(hashlib.sha256(rep.canonical(json.loads(risk))).hexdigest()))]
        args = [D.KEY, self.f("d", decision.encode()), "--risk", self.f("k", risk.encode()), "--risk-key", KEY]
        got = []
        for more in ([], ["--risk-stamps", self.f("s", b"\n".join(lines)), "--tsa-ca", ca or os.path.join(self.ca, "ca.pem")]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = ad.main(["x", *args, *more])
            got.append((rc, json.loads(out.getvalue()), err.getvalue()))
        for x in got:
            x[1]["risk_acceptance"].pop("timing", None) if x is got[0] else None
        plain, full = got[0][1], dict(got[1][1], risk_acceptance={k: v for k, v in got[1][1]["risk_acceptance"].items() if k != "timing"})
        self.assertEqual((got[0][0], plain), (got[1][0], full))                                      # a stamp moves `timing` and nothing else
        return got[1][1]["risk_acceptance"].get("timing"), got[1][2]

    def test_a_stamp_before_the_decision(self):
        shown, against = {"finding": "before_the_decision", "shown_by": "a_time_stamp"}, {"finding": NO, "reason": "the_time_stamp_contradicts_the_record"}
        for at in (None, 5, 2 ** 40):
            risk = D.signed(record([self.bundle], at), SEED)
            name = hashlib.sha256(rep.canonical(json.loads(risk))).hexdigest()
            der = self.stamp(name)
            line, latest = base64.b64encode(der), ar.stamps(self.f("one", base64.b64encode(der)), os.path.join(self.ca, "ca.pem"))[0][name]
            second = -(-latest // 10 ** 6)                                                              # the first whole second not before the stamped time
            word = ar.timing(False, at, second)
            for when, want in ((second + 1, against if at == 2 ** 40 else shown), (latest // 10 ** 6, ar.timing(False, at, latest // 10 ** 6)), (second - 5, ar.timing(False, at, second - 5))):
                self.assertEqual(self.ask(risk, [line], when), (want, ""), (at, when - second))
            # not one of these is a stamp of this record by that authority with a stated accuracy: each is said, and the word of who signed is left
            changed = bytearray(der)
            changed[-5] ^= 1
            for bad, why in ((base64.b64encode(self.stamp(name, self.other)), None), (base64.b64encode(self.stamp(name, cnf="none.cnf")), "it states no accuracy"), (base64.b64encode(bytes(changed)), None),
                             (b"", None), (b"!", None), (line[:-8], None), (b"\xff", None), (base64.b64encode(der + b"\0"), None), (base64.b64encode(b"0" * 70000), "longer than")):
                got, err = self.ask(risk, [bad], second + 1)
                self.assertEqual((got, err.count("\n"), (why or "") in err), (ar.timing(False, at, second + 1), 1, True), (bad[:20], err))
                if bad != b"\xff":                                                                        # a bad one beside a good one takes nothing away
                    self.assertEqual(self.ask(risk, [bad, line], second + 1)[0], against if at == 2 ** 40 else shown)
            self.assertEqual(self.ask(risk, [base64.b64encode(self.stamp("ab" * 32))], second + 1), (ar.timing(False, at, second + 1), ""))       # a good stamp of something else
            self.assertEqual(self.ask(risk, [line], second + 1, ca=os.path.join(self.t, "absent"))[0], word if at is None else ar.timing(False, at, second + 1))

    def test_a_record_that_names_the_decision(self):
        """It was made after the decision it names: a stamp of before the decision contradicts it, one of after it adds nothing."""
        now = int(time.time())
        self.assertEqual(self.ask(None, None, now + 3600, by_record=True), ({"finding": NO, "reason": "the_time_stamp_contradicts_the_record"}, ""))
        self.assertEqual(self.ask(None, None, now - 3600, by_record=True), (BY_NAME, ""))

    def test_what_a_line_is(self):
        """One reply in base64 and nothing else, granted, of at most 64 KiB, of this record; and a file of certificates that is a file."""
        shown, risk = {"finding": "before_the_decision", "shown_by": "a_time_stamp"}, D.signed(record([self.bundle], None), SEED)
        name, ca, word = hashlib.sha256(rep.canonical(json.loads(risk))).hexdigest(), os.path.join(self.ca, "ca.pem"), ar.timing(False, None, 0)
        before = int(time.time())
        der = self.stamp(name)
        after, line = int(time.time()), base64.b64encode(der)
        latest = ar.stamps(self.f("one", line), ca)[0][name]
        self.assertTrue((before + 1) * 10 ** 6 <= latest <= (after + 1) * 10 ** 6, (before, latest, after))       # genTime, in whole seconds of this clock, plus the accuracy of one second: not minus
        far = latest // 10 ** 6 + 3600                                                                  # a decision an hour after every stamp made here
        self.assertEqual(self.ask(risk, [line], far), (shown, ""))
        self.assertEqual(self.ask(risk, [base64.b64encode(self.stamp("ab" * 32))], far), (word, ""))       # a good stamp of something else, from before the decision
        i = der.index(b"\x30\x03\x02\x01\x00")                                                     # PKIStatusInfo, outside what the authority signs
        self.assertLess(i, 8)
        for status in range(6):
            b = bytearray(der)
            b[i + 4] = status
            self.assertEqual(self.ask(risk, [base64.b64encode(bytes(b))], far),
                             (shown, "") if status < 2 else (word, "apc_decisions: --risk-stamps: line 1: not granted; no verdict depends on it\n"), status)
        for bad in (b"!" + line, line[:40] + b" " + line[40:], line + b"=", line[:40] + b"\t" + line[40:]):       # base64 with something else in it is not read through
            got, err = self.ask(risk, [bad], far)
            self.assertEqual((got, err.count("\n"), "line 1: " in err), (word, 1, True), bad[:8])
        got, err = self.ask(risk, [b"\xff", line], far)                                              # a byte that is not ASCII: the file is not read at all
        self.assertEqual((got, err.count("\n"), "--risk-stamps: the file: " in err), (word, 1, True))
        for n, long in ((apc_registry.MAX_TOKEN, False), (apc_registry.MAX_TOKEN + 1, True)):
            (why,) = ar.stamps(self.f("long", base64.b64encode(b"0" * n)), ca)[1]
            self.assertEqual("longer than" in why, long, n)
        other = base64.b64encode(self.stamp(name, self.other))
        self.assertIn("erif", self.ask(risk, [other], far)[1])                                        # openssl's own words: the path does not verify
        self.assertEqual(self.ask(risk, [other], far, ca=os.path.join(self.other, "ca.pem")), (shown, ""))
        places = [self.t] + ([os.path.join(self.t, "fifo")] if hasattr(os, "mkfifo") else [])        # no FIFO on Windows: the folder is tried there
        if hasattr(os, "mkfifo"):
            os.mkfifo(places[1])
        for p in places:
            got, err = self.ask(risk, [line], far, ca=p)
            self.assertEqual((got, err.count("\n"), "the certificates: cannot read" in err), (word, 1, True), err)

    def test_lines_without_end(self):
        """Lines that cannot be read are said up to a hundred, then counted: the file changes no answer, however long."""
        ca = os.path.join(self.ca, "ca.pem")
        for n in (99, 100, 101, 5000):
            for bad in (ar.stamps(self.f("n", b"\n" * n), ca)[1], ar.records(self.f("n", b"\n" * n), KEY)[1]):
                self.assertEqual(len(bad), min(n, 101), n)
                self.assertEqual(bad[:100], ["line %d: an empty line" % i for i in range(1, min(n, 100) + 1)])
                self.assertEqual(bad[100:], ["%d more lines cannot be read" % (n - 100)] if n > 100 else [])

    def test_the_times_around_the_decision(self):
        """`timing` against the tables of 32.38 (c), read again here, on every order of the three times."""
        at, seen = 100, set()
        for by_record in (False, True):
            for accepted in (None, 98, 99, 100, 101):
                for stamped in (None, 97_000_000, 98_000_000, 98_999_999, 99_000_000, 99_999_999, 100_000_000, 100_000_001, 200_000_000):
                    if stamped is not None and stamped < 100_000_000:
                        fits = not by_record and (accepted is None or accepted * 10 ** 6 <= stamped)
                        want = {"finding": "before_the_decision", "shown_by": "a_time_stamp"} if fits else {"finding": NO, "reason": "the_time_stamp_contradicts_the_record"}
                    else:
                        want = BY_NAME if by_record else NO_TIME if accepted is None else BEFORE if accepted < 100 else SAME if accepted == 100 else AFTER
                    self.assertEqual(ar.timing(by_record, accepted, at, stamped), want, (by_record, accepted, stamped))
                    seen.add(tuple(sorted(want.items())))
        self.assertEqual(len(seen), 7)

    def test_the_earliest_stamp_counts(self):
        name, ca = "ef" * 32, os.path.join(self.ca, "ca.pem")
        two = [base64.b64encode(self.stamp(name))]
        time.sleep(1.1)
        two.append(base64.b64encode(self.stamp(name)))
        one, later = (ar.stamps(self.f("e", x), ca)[0][name] for x in two)
        self.assertLess(one, later)
        for x in (two, two[::-1]):
            self.assertEqual(ar.stamps(self.f("e", b"\r\n".join(x) + b"\r\n"), ca), ({name: one}, []))

    def test_the_options(self):
        p = self.f("o", b"")
        for more in (["--risk-stamps", p], ["--tsa-ca", p], ["--risk-stamps", p, "--tsa-ca", p], ["--risk", p, "--risk-key", KEY, "--risk-stamps", p], ["--risk", p, "--risk-key", KEY, "--tsa-ca", p]):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(ad.main(["x", D.KEY, p, *more]), 64)
            self.assertIn("usage", err.getvalue())



if __name__ == "__main__":
    unittest.main()
