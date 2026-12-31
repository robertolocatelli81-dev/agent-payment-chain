"""SPEC 32.44: js/apc_read.mjs gives the lines and the exit codes of apc_decisions.py and of apc_log.py check and grown. Skips without Node 20 or later."""
import base64
import contextlib
import copy
import glob
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import unittest

from tests import test_risk as K         # skips with its reason when the pack or openssl is absent
import apc_decisions as ad
import apc_guard as g
import apc_log as al
import apc_report as rep
import apc_verify as av
import nucleo.ed25519_order as order
import nucleo.mldsa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READER, BATCH = os.path.join(ROOT, "js", "apc_read.mjs"), os.path.join(ROOT, "tests", "js_batch.mjs")
NODE = shutil.which("node")
VERSION = subprocess.run([NODE, "--version"], capture_output=True, text=True).stdout if NODE else ""
SEED, OTHER, ML, ML2 = bytes(range(32)), bytes(range(1, 33)), bytes(range(40, 72)), bytes(range(41, 73))
KEY, KEY2 = (rep.sol.ed25519_public(s).hex() for s in (SEED, OTHER))
ML_HERE = nucleo.mldsa.mldsa_private_class(65) is not None
ML_NODE = bool(NODE) and subprocess.run([NODE, "-e", "const [a, b] = process.versions.openssl.split('.'); process.exit(a > 3 || a == 3 && b >= 5 ? 0 : 1)"]).returncode == 0
NOW, H = 1790000000, "ab" * 32
if os.environ.get("APC_REQUIRE_DEPS") and not VERSION:
    raise RuntimeError("APC_REQUIRE_DEPS: Node is not there")


def one(doc):
    return json.dumps(doc, separators=(",", ":"))


def record(r, n, previous):
    """A record as the guard writes it, of either format, sound or not in its times."""
    hop = {"artifact": r.choice(["mandate", "chain[0]", "società \U0001f600"]), "status_as_of": r.choice([NOW - 300, NOW - 301, NOW, NOW + 1, None]), "status_snapshot_sha256": r.choice([H, H, None])}
    out = {"format": g.RECORD, "n": n, "previous_sha256": previous, "decision": "pay", "bundle_sha256": "cd" * 32, "evaluated_at": NOW, "mandate_sha256": H,
           "status": r.choice([[], [hop], [hop, dict(hop, artifact="agent", status_as_of=NOW - 5)]]), "status_max_age": 300, "gap_loss": r.choice(["not_stated", "no_rule_found", "rule:Règle 7"])}
    out.update({"amount": 5, "currency": "EUR", "executable_until": r.choice([None, NOW - 1, NOW, NOW + 60])} if r.random() < .7 else {"decision": "stop", "reason": "mandate_status_invalid"})
    fit = {"record": "acceptance", "record_sha256": "ef" * 32, "source": "register", "method": "policy 3", "verifier": "risk office", "outcome": r.choice(["verified", "failed", "not_checked", "incomplete_or_conflicting"]), "observed_at": r.choice([0, NOW]),
           "time_token_sha256": r.choice(["none", H]), "payment_sha256": r.choice(["none", "0d" * 32])}
    out.update({"budget_unit": r.choice(["major", "minor", "not_given"]), "payment_sha256": "0d" * 32, "evidence": r.choice(["not_looked", "not_stated", {"authorization_nonce": r.choice([None, "0x" + H]), "records": r.choice([
        [fit], [fit, dict(fit, record="société \U0001f600"), dict(fit, record_sha256="none", outcome=r.choice(g.NOTHING_READ))]])}])})
    if r.random() < .4:
        out["format"] = r.choice(sorted(ad.OLD))
        for k in ad.OLD[out["format"]]:
            del out[k]
    return out


def chain(r, size, ml=None):
    lines, previous = [], None
    for n in range(1, size + 1):
        signed = rep.sign_two(record(r, n, previous), SEED, ml if r.random() < .8 else None)
        previous = hashlib.sha256(rep.canonical(signed)).hexdigest()
        lines.append(one(signed) if r.random() < .5 else rep.canonical(signed).decode("utf-8"))
    return lines


VALUES = (None, True, False, 0, -1, 1, 2, 3, 2 ** 53 - 1, 2 ** 53, 10 ** 30, 1.0, 1.5, 1e300, "", " ", "x", "x ", "é", "\u00a0x", "a\u200bb", "a\nb", "\x7f", "\u2028", "\U0001f600", "x" * 300, "x" * 301,
          "\U0001f600" * 300, "b", "rule:", "rule: x", "rule:x", "contract:x", "not_established", "not_stated", H, H.upper(), KEY, KEY2, "0" * 128, [], [H], [H, H], ["x"], {}, {"organisation": "x", "role": "y"}, "pay", "stop", 300, NOW, NOW - 1)


def spoil(r, doc):
    """The document with one place changed: another value, a member more, one less."""
    at = r.choice(list(K.places(doc)))
    v, how = K.get(doc, at), r.randrange(4)
    if isinstance(v, dict) and how:
        v = dict(v)
        if how == 1 or not v:
            v[r.choice(["x", "é", "__proto__", "constructor", "gap_loss", "signed_at"])] = r.choice(VALUES)
        else:
            del v[r.choice(sorted(v))]
        return K.put(doc, at, v)
    return K.put(doc, at, copy.deepcopy(r.choice(VALUES)))


def scratch(r, text):
    """The text with one edit that JSON readers may take differently."""
    i = r.randrange(len(text) + 1)
    return r.choice([lambda: text[:i] + text[i + 1:], lambda: text[:i] + r.choice(['"', "\\", "{", "]", ",", " ", "\t", "\x0b", "\x00", "\u00a0", "\ufeff", "0", "-", ".0", "e1", "\\u00e9", "\\ud800", "\n", "\r\n", "\u2028", "NaN"]) + text[i:],
                     lambda: re.sub(r":(\d)", r":-\1", text, count=1), lambda: re.sub(r"(\d)([,}])", r.choice([r"\1.0\2", r"\1e0\2", r"\1E+2\2"]), text, count=1),
                     lambda: text.replace('{"', '{"n":1,"', 1), lambda: re.sub(r'"([a-z])', lambda m: '"\\u%04x' % ord(m.group(1)), text, count=r.randrange(1, 9)), lambda: text + r.choice(["x", " ", "{}", "\ufeff"]),
                     lambda: text.replace(":", " : \t", 3), lambda: "[" * 70 + text, lambda: text.replace(":300", ":-0", 1)])()


@unittest.skipUnless(re.match(r"v[2-9][0-9]\.", VERSION), "no Node 20 or later here: %r" % VERSION)
class Js(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.dir, cls.files = t.name, 0
        if ML_HERE:
            cls.mk, cls.mk2 = (cls.f(cls, rep.ml_dsa_public(s).hex() + "\n") for s in (ML, ML2))

    def f(self, v):
        self.files += 1
        p = os.path.join(self.dir, str(self.files))
        with open(p, "wb") as fh:
            fh.write(v if isinstance(v, bytes) else (v if isinstance(v, str) else json.dumps(v)).encode("utf-8", "surrogatepass"))
        return p

    def ask(self, questions):
        got = subprocess.run([NODE, BATCH], input=json.dumps(questions).encode("ascii"), capture_output=True)
        self.assertEqual((got.returncode, got.stderr), (0, b""))
        out = json.loads(got.stdout.decode("utf-8"))
        self.assertEqual(len(out), len(questions))
        return out

    @staticmethod
    def python(argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = ad.main(["apc_decisions.py", *argv[1:]]) if argv[0] == "decisions" else al.main(["apc_log.py", *argv])
        return [rc, out.getvalue()]

    def same(self, commands):
        """Both readers on every command line; what Python said of each."""
        want = [self.python(c) for c in commands]
        for c, w, got in zip(commands, want, self.ask([["run", c] for c in commands])):
            if got != w:
                texts = []
                for x in c[1:]:
                    if os.path.isfile(x):
                        with open(x, "rb") as fh:
                            texts.append(fh.read()[:3000])
                self.fail("%s\npython %s\njs     %s\n%s" % (c, w, got, texts))
        return want

    def test_generated_records(self):
        r = random.Random(3244)
        commands = []
        for i in range(int(os.environ.get("APC_JS_CASES") or 250)):
            ml = ML if ML_HERE and ML_NODE and r.random() < .3 else None
            lines = chain(r, r.randint(1, 3), ml)
            ids = [hashlib.sha256(rep.canonical(json.loads(x))).hexdigest() for x in lines]
            risks = []
            for _ in range(r.randint(0, 2)):
                risk = K.record([r.choice(ids + [H, "cd" * 32, "cd" * 32])], at=r.choice([NOW, NOW, NOW - 1, NOW + 1, None]))
                if r.random() < .4:
                    risk = spoil(r, risk)
                try:
                    risks.append(one(rep.sign_two(risk, r.choice([OTHER, OTHER, SEED]), ml)))
                except rep.Bad:
                    risks.append(one(dict(rep.sign(1, OTHER), report=risk)))
            if risks and r.random() < .25:
                risks.append(risks[0])
            for _ in range(r.choice([0, 0, 1, 1, 2])):
                n, how = r.randrange(len(lines)), r.randrange(6)
                try:
                    if how == 0:                       # a record outside its grammar, signed by the guard all the same
                        lines[n] = one(rep.sign_two(spoil(r, json.loads(lines[n])["report"]), r.choice([SEED, SEED, OTHER]), ml))
                    elif how == 1:
                        lines[n] = one(spoil(r, json.loads(lines[n])))
                    elif how == 2:
                        lines[n] = scratch(r, lines[n])
                    elif how == 3:
                        lines.insert(n, r.choice(lines + [""]))
                    elif how == 4:
                        lines[n] = re.sub(r'("status_as_of":)\d+', r"\g<1>7", lines[n])
                    elif risks:
                        risks[-1] = r.choice([scratch(r, risks[-1]), one(spoil(r, json.loads(risks[-1])))])
                    else:
                        del lines[n]
                except (rep.Bad, ValueError):
                    pass
                if not lines:
                    break
            text = r.choice(["\n", "\n", "\r\n"]).join(lines) + r.choice(["\n", "", "\n\n"][:2 + (r.random() < .1)])
            data = text.encode("utf-8", "surrogatepass") + (b"\xff" if r.random() < .01 else b"")
            c = ["decisions", r.choice([KEY] * 9 + [KEY2]), self.f(data)]
            more = [["--head", r.choice(ids + [H])]] if r.random() < .3 else []
            if risks or r.random() < .1:
                more += [["--risk", self.f(r.choice(["\n", "\r\n"]).join(risks) + r.choice(["", "\n"]))], ["--risk-key", KEY2]]
                if ml and r.random() < .5:
                    more.append(["--risk-ml-dsa-key", r.choice([self.mk, self.mk2])])
            if ml and r.random() < .7:
                more.append(["--ml-dsa-key", r.choice([self.mk, self.mk, self.mk2])])
            r.shuffle(more)
            commands.append(c + sum(more, []))
        want = self.same(commands)
        self.assertEqual({w[0] for w in want}, {0, 1, 64})
        rows = [json.loads(x) for _, out in want for x in out.splitlines()]
        self.assertEqual({x["verdict"] for x in rows}, {"allowed", "refused", "stale", "unresolved", "not_the_guard_s", "a_record_is_missing_or_changed_before_this_one"})
        self.assertLessEqual({"accepted", "no_risk_record_given", "the_decision_is_not_the_guard_s", "more_than_one_risk_record", "accepted_before_the_record_it_names", "not_signed_by_that_key", "a_risk_record_cannot_be_read",
                              "no_risk_record_names_this_decision"}, {x["risk_acceptance"].get("reason", x["risk_acceptance"]["state"]) for x in rows})
        self.assertEqual({tuple(sorted(x["risk_acceptance"]["timing"].items())) for x in rows if "timing" in x["risk_acceptance"]}, {tuple(sorted(t.items())) for t in K.TIMINGS})

    def test_generated_proofs(self):
        r = random.Random(9162)
        commands = []
        ml = ML if ML_HERE and ML_NODE else None
        for size in range(1, 10):
            lines = chain(r, size, ml)
            leaves = [al.leaf_hash(rep.canonical(json.loads(x))) for x in lines]

            def head(n, seed=SEED):
                return rep.sign_two({"format": al.HEAD, "size": n, "root_sha256": al.root(leaves[:n]).hex(), "at": NOW}, seed, ml)

            for i in range(int(os.environ.get("APC_JS_CASES") or 250) // 9):
                n = r.randint(1, size)
                m = r.randint(1, n)
                proof = {"format": al.PROOF, "size": n}
                if i % 2:
                    args = [head(n), json.loads(lines[m - 1]), dict(proof, kind="inclusion", leaf_index=m - 1, path=[x.hex() for x in al.inclusion_path(m - 1, leaves[:n])])]
                else:
                    args = [head(m), head(n), dict(proof, kind="consistency", old_size=m, path=[x.hex() for x in al.consistency_path(m, leaves[:n])])]
                for _ in range(r.choice([0, 1, 1, 2])):
                    k = r.choice([0, 1, 2, 2])
                    args[k] = r.choice([lambda: spoil(r, args[k]), lambda: head(r.randint(1, size), r.choice([SEED, OTHER])), lambda: json.loads(r.choice(lines)), lambda: dict(proof, size=r.randint(1, size))])() if k != 2 or r.random() < .3 \
                        else dict(args[2], **{r.choice(["size", "path", "leaf_index", "old_size", "kind"]): r.choice([1, 0, 10 ** 30, [], [H], ["ab" * 32] * 65, args[2].get("path", [])[1:] if isinstance(args[2], dict) and isinstance(args[2].get("path"), list) else 7, "inclusion"])}) \
                        if isinstance(args[2], dict) else args[2]
                if isinstance(args[2], dict) and isinstance(args[2].get("path"), list) and r.random() < .3:
                    args[2] = dict(args[2], path=r.choice([args[2]["path"][1:], args[2]["path"] + [H], [H] * len(args[2]["path"])]))
                texts = [scratch(r, json.dumps(x)) if r.random() < .03 else x for x in args]
                commands.append(["check" if i % 2 else "grown", r.choice([KEY] * 9 + [KEY2]), *map(self.f, texts), *(["--ml-dsa-key", r.choice([self.mk, self.mk, self.mk2])] if ml and r.random() < .5 else [])])
        want = self.same(commands)
        self.assertEqual({w[0] for w in want}, {0, 1, 64})
        self.assertLessEqual({"in_the_log", "grown", "the_proof_is_of_another_place", "the_path_does_not_give_the_root", "the_first_list_is_not_the_start_of_the_second", "head:failed:signed_by_another_key",
                              "old_head:failed:signed_by_another_key"}, {json.loads(o)[k] for _, o in want if o for k in ("verdict", "reason")})

    def test_a_bare_none_is_not_evidence(self):
        """SPEC 32.57 (a): `none` did not say whether anyone had looked. A signed record that holds it, or a word close to one of the two, is not a record for either reader."""
        base = {"format": g.RECORD, "n": 1, "previous_sha256": None, "decision": "stop", "reason": "x", "bundle_sha256": "cd" * 32, "evaluated_at": NOW, "mandate_sha256": H, "status": [],
                "status_max_age": 300, "gap_loss": "not_stated", "budget_unit": "minor", "payment_sha256": H}
        words = {"not_looked": 0, "not_stated": 0, "none": 64, "not_found": 64, "Not_looked": 64, "not_looked ": 64, "": 64}
        want = self.same([["decisions", KEY, self.f(one(rep.sign(dict(base, evidence=v), SEED)))] for v in words])
        self.assertEqual([w[0] for w in want], list(words.values()))
        entry = {"record": "a", "source": "b", "method": "c", "verifier": "d", "observed_at": 5, "time_token_sha256": "none", "payment_sha256": "none"}
        cases = [(o, h) for o in ("verified", "failed", "not_checked", "incomplete_or_conflicting", "not_found", "source_not_reached", "unreachable") for h in (H, "none")]
        want = self.same([["decisions", KEY, self.f(one(rep.sign(dict(base, evidence={"authorization_nonce": None, "records": [dict(entry, outcome=o, record_sha256=h)]}), SEED)))] for o, h in cases])
        self.assertEqual([w[0] for w in want], [0, 64] * 4 + [64, 0] * 2 + [64, 64])          # a hash when something was read, and only then
        lost = dict(entry, outcome="not_found", record_sha256="none")
        pairs = [(dict(lost, outcome="source_not_reached", source="x"), 0), (dict(lost, outcome="source_not_reached"), 64), (dict(lost, record="ab", source=""), 64), (dict(lost, record="x"), 0), (dict(lost, observed_at=4), 64)]
        want = self.same([["decisions", KEY, self.f(one(rep.sign(dict(base, evidence={"authorization_nonce": None, "records": [lost, x]}), SEED)))] for x, _ in pairs])
        self.assertEqual([w[0] for w in want], [n for _, n in pairs])          # one entry for each source
        apart = [[dict(lost, source="B"), lost], [dict(lost, record="A"), lost], [dict(lost, source="noneb"), dict(lost, record="anone")], [dict(lost, source="\u00e9"), dict(lost, source="e\u0301")],
                 [dict(lost, record="\ufb01"), dict(lost, record="fi")], [dict(lost, record="a\",\"none", source="x"), dict(lost, source="none\",\"x")]]
        want = self.same([["decisions", KEY, self.f(one(rep.sign(dict(base, evidence={"authorization_nonce": None, "records": x}), SEED)))] for x in apart])
        self.assertEqual([w[0] for w in want], [0] * len(apart))          # the three texts as written: no case folded, no normal form, no two fields read as one

    def test_every_record_and_proof_with_one_change(self):
        """Every place of a decision, of a risk record, of a head and of a proof, under every value of VALUES, signed again."""
        r = random.Random(1)
        base = record(r, 1, None)
        base.update(status=[{"artifact": "a", "status_as_of": NOW, "status_snapshot_sha256": H}, {"artifact": "b", "status_as_of": NOW, "status_snapshot_sha256": H}])
        base = {k: v for k, v in base.items() if k != "reason"}
        entry = {"record": "a", "record_sha256": H, "source": "b", "method": "c", "verifier": "d", "outcome": "failed", "observed_at": 5, "time_token_sha256": H, "payment_sha256": H}
        base.update(payment_sha256=H, budget_unit="minor", evidence={"authorization_nonce": "0x" + H, "records": [entry, dict(entry, record="e", record_sha256="none", outcome="not_found")]})
        base.update(format=g.RECORD, gap_loss="rule:x", decision="pay", amount=5, currency="EUR", executable_until=NOW)
        stop = {k: v for k, v in base.items() if k not in ("amount", "currency", "executable_until")}
        stop.update(decision="stop", reason="x")
        good = self.f(one(rep.sign(base, SEED)))
        name = hashlib.sha256(rep.canonical(rep.sign(base, SEED))).hexdigest()
        self.assertEqual(self.python(["decisions", KEY, good])[0], 0)
        commands, share, bare = [], .1 if os.environ.get("APC_JS_CASES") is None else 1, dict(rep.sign(1, SEED), key_id="0" * 16)

        def lines(doc, seed):
            """Each change beside a key id that is not the key's (no signature is computed: the grammar alone decides 1 or 64); and a sample of them signed."""
            for at in K.places(doc):
                for v in VALUES:
                    changed = K.put(doc, at, v)
                    yield one(dict(bare, report=changed))
                    if r.random() < share:
                        with contextlib.suppress(rep.Bad):
                            yield one(rep.sign(changed, seed))
        for doc in (base, stop, dict(stop, n=2, previous_sha256=H)):
            commands += [["decisions", KEY, self.f(x)] for x in lines(doc, SEED)]
        for x in lines(K.record([name]), OTHER):
            commands.append(["decisions", KEY, good, "--risk", self.f(x), "--risk-key", KEY2])
        leaf = al.leaf_hash(rep.canonical(rep.sign(base, SEED)))
        head = {"format": al.HEAD, "size": 1, "root_sha256": leaf.hex(), "at": NOW}
        signed = self.f(rep.sign(head, SEED))
        proofs = {"check": {"format": al.PROOF, "kind": "inclusion", "leaf_index": 0, "size": 1, "path": []}, "grown": {"format": al.PROOF, "kind": "consistency", "old_size": 1, "size": 1, "path": []}}
        heads = [self.f(x) for x in lines(head, SEED)]
        for cmd, proof in proofs.items():
            first = [good] if cmd == "check" else [signed]
            pair = (lambda x: [x, *first]) if cmd == "check" else (lambda x: [*first, x])
            self.assertEqual(self.python([cmd, KEY, *pair(signed), self.f(proof)])[0], 0)
            commands += [[cmd, KEY, *pair(x), self.f(proof)] for x in heads]
            commands += [[cmd, KEY, *pair(signed), self.f(K.put(proof, at, v))] for at in K.places(dict(proof, path=[H])) for v in VALUES if at != ("path", 0)]
        foreign = rep.sign(base, OTHER)                 # a record that is not the guard's, in a list the guard signed; and a proof of the other kind with the same numbers
        holds = self.f(rep.sign(dict(head, root_sha256=al.leaf_hash(rep.canonical(foreign)).hex()), SEED))
        odd = [["check", KEY, holds, self.f(foreign), self.f(proofs["check"])], ["check", KEY, signed, good, self.f({"format": al.PROOF, "kind": "consistency", "old_size": 0, "size": 1, "path": []})],
               ["grown", KEY, signed, signed, self.f({"format": al.PROOF, "kind": "inclusion", "leaf_index": 1, "size": 1, "path": []})]]
        said = [json.loads(self.python(x)[1]) for x in odd]
        self.assertEqual([(x["verdict"], x["reason"]) for x in said], [("not_shown", "record:failed:signed_by_another_key")] + [("not_shown", "the_proof_is_of_another_place")] * 2)
        commands += odd
        for i, w in enumerate((rep.sign(base, SEED), rep.sign(head, SEED))):                # the outer object: every member, every value
            for at in K.places(dict(w, report=1)):
                for v in VALUES:
                    p = self.f(one(K.put(w, at, v)))
                    commands.append(["decisions", KEY, p] if i == 0 else ["check", KEY, p, good, self.f(proofs["check"])])
        first, second = rep.sign(base, SEED), dict(base, n=2)
        for change in ({}, {"n": 3}, {"n": 1}, {"previous_sha256": H}, {"n": 3, "previous_sha256": H}):         # what follows a record: its number and its hash, one at a time
            commands.append(["decisions", KEY, self.f(one(first) + "\n" + one(rep.sign(dict(second, **{"previous_sha256": name, **change}), SEED)))])
        self.assertEqual({w[0] for w in self.same(commands)}, {0, 1, 64})

    def test_the_command_lines(self):
        r = random.Random(5)
        lines = chain(r, 2)
        p = self.f("\n".join(lines))
        crlf, empty, blank, bom = self.f("\r\n".join(lines) + "\r\n"), self.f(""), self.f("\n"), self.f("\ufeff" + lines[0])
        o = ["--head", H]
        cases = [[KEY, p], [KEY, crlf], [KEY, empty], [KEY, blank], [KEY, bom], [KEY.upper(), p], [KEY[:-1], p], [KEY + "\n", p], [KEY], [], [KEY, p, *o, *o], [KEY, p, "--head"], [KEY, p, "--head", ""], [KEY, p, "--head", H.upper()], [KEY, p, "--hea", H],
                 [KEY, p, p], [KEY, "absent"], [KEY, self.dir], [KEY, ""], [KEY, p, "--risk", p], [KEY, p, "--risk-key", KEY], [KEY, p, "--risk", p, "--risk-key", KEY], [KEY, p, "--risk", "absent", "--risk-key", KEY],
                 [KEY, p, "--risk", empty, "--risk-key", KEY], [KEY, p, "--risk-ml-dsa-key", p], [KEY, p, "--ml-dsa-key", p], [KEY, p, "--ml-dsa-key", "absent"], [KEY, p, "--ml-dsa-key", self.f("ab" * 1952)],
                 [KEY, p, "--ml-dsa-key", self.f(" \t" + "ab" * 1952 + "\x0b\r\n")], [KEY, p, "--ml-dsa-key", self.f("\u00a0" + "ab" * 1952)], [KEY, p, "--ml-dsa-key", self.f("AB" * 1952)]]
        replaced = one(rep.sign(dict(record(r, 1, None), status=[{"artifact": "\ufffd", "status_as_of": NOW, "status_snapshot_sha256": H}]), SEED))
        raw = self.f(json.dumps(json.loads(replaced), ensure_ascii=False).encode("utf-8").replace(b"\xef\xbf\xbd", b"\xff"))       # not UTF-8, where a lenient reader would put the very character that was signed
        cases += [[KEY, raw], [KEY, p, "--risk", "", "--risk-key", KEY], [KEY, p, "--risk", p, "--risk-key", KEY[:-1]], [KEY, p, "--risk-ml-dsa-key", self.f("ab" * 1952)]]
        commands = [["decisions", *c] for c in cases] + [["check"], ["grown", KEY], ["check", KEY, p, p, p], ["check", KEY, p, p, p, p], ["grown", KEY, p, p, p, "--ml-dsa", p], ["grown", KEY, p, p, p, "--ml-dsa-key"]]
        self.same(commands)
        for argv in ([], ["head"], ["constructor"], ["decisions"], ["--help", "x"]):                 # what only this reader is asked
            got = subprocess.run([NODE, READER, *argv], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual((got.returncode, got.stdout, got.stderr[:27]), (64, "", "apc_read: nothing decided: "))
        got = subprocess.run([NODE, READER, "--help"], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual((got.returncode, got.stdout.split(":")[0], got.stdout.count("\n") > 9), (0, "apc_read.mjs", True))
        for want, argv in ((0, ["decisions", KEY, p]), (1, ["decisions", KEY, p, "--head", H]), (64, ["decisions", KEY, empty])):
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(one(rep.sign({"format": "apc-guard-decision/1", "n": 1, "previous_sha256": None, "decision": "stop", "bundle_sha256": H, "evaluated_at": 1, "mandate_sha256": None,
                                                                                                                     "status": [], "status_max_age": 1, "reason": "é"}, SEED)))
            got = subprocess.run([NODE, READER, *argv], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual((got.returncode, got.stdout), (want, self.python(argv)[1]))
        if hasattr(os, "mkfifo"):
            fifo = os.path.join(self.dir, "fifo")
            os.mkfifo(fifo)
            self.assertEqual(subprocess.run([NODE, READER, "decisions", KEY, fifo], capture_output=True, timeout=20).returncode, 64)

    def test_lines_without_end(self):
        """As apc_risk.py: the lines of --risk that cannot be read are said up to a hundred, then counted, and the answer is the same."""
        with tempfile.TemporaryDirectory() as d:
            rec, risk = os.path.join(d, "r.jsonl"), os.path.join(d, "k.jsonl")
            with open(rec, "w", encoding="utf-8", newline="\n") as f:
                f.write(one(rep.sign(record(random.Random(1), 1, None), SEED)) + "\n")
            for n in (100, 101, 5000):
                with open(risk, "wb") as f:
                    f.write(b"\n" * n)
                args = [KEY, rec, "--risk", risk, "--risk-key", KEY2]
                js = subprocess.run([NODE, READER, "decisions", *args], capture_output=True, text=True, encoding="utf-8", timeout=120)
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = ad.main(["apc_decisions.py", *args])
                self.assertEqual((js.returncode, js.stdout), (rc, out.getvalue()), n)
                said = [x.split(": ", 2)[2] for x in js.stderr.splitlines()]
                self.assertEqual(said, [x.split(": ", 2)[2] for x in err.getvalue().splitlines()], n)       # here the words are the same too
                self.assertEqual((len(said), said[-1]), (min(n, 101), "%d more lines cannot be read; no verdict depends on it" % (n - 100) if n > 100 else "line 100: an empty line; no verdict depends on it"))

    @unittest.skipUnless(ML_HERE, "no ML-DSA-65 in this Python (the package cryptography, 48 or later)")
    def test_ml_dsa(self):
        line = self.f(one(rep.sign_two(record(random.Random(2), 1, None), SEED, ML)))
        argv = ["decisions", KEY, line, "--ml-dsa-key", self.mk]
        self.assertIn('"ml_dsa_65": "verified"', self.python(argv)[1])
        self.assertEqual(self.ask([["run", argv]])[0], self.python(argv) if ML_NODE else [64, ""])        # an older Node says so, and gives no answer
        self.same([argv[:3], argv[:4] + [self.mk2]])

    def test_the_signature_rule(self):
        """RFC 8032 with the refusals of 32.29 (a): the Wycheproof cases, the points of small order as key and as R, a key of mixed order."""
        with open(glob.glob(os.path.join(ROOT, "sources", "*", "ed25519_test.json"))[0], encoding="utf-8") as fh:
            asked = [(bytes.fromhex(t["publicKey"]["pk"]), bytes.fromhex(x["msg"]), bytes.fromhex(x["sig"])) for t in json.load(fh)["testGroups"] for x in t["tests"]]
        asked = [x for x in asked if len(x[2]) == 64]
        t = order.decode(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
        small = [order.encode(order.scalar_mul(i, t)) for i in range(8)] + [(order.p + i).to_bytes(32, "little") for i in range(3)] + [bytes([1] + [0] * 30 + [128])]
        pub, zero = bytes.fromhex(KEY), bytes(32)
        for s in small:
            for m in range(9):
                asked += [(s, b"%d" % m, k + zero) for k in small]
            asked += [(pub, b"m", s + rep.sol.ed25519_sign(SEED, b"m")[32:])]
        a = rep.sol._expand(SEED)[0]
        for i in range(1, 8):            # A + T: the equation holds for some messages, and the key is refused
            mixed = order.encode(order.add(order.decode(pub), order.scalar_mul(i, t)))
            for m in range(16):
                rb = order.encode(order.scalar_mul(7, rep.sol.G))
                k = int.from_bytes(hashlib.sha512(rb + mixed + b"%d" % m).digest(), "little") % order.L
                asked.append((mixed, b"%d" % m, rb + ((7 + k * a) % order.L).to_bytes(32, "little")))
        asked += [(pub, b"%d" % m, k + (int.from_bytes(hashlib.sha512(k + pub + b"%d" % m).digest(), "little") * a % order.L).to_bytes(32, "little")) for k in small for m in range(3)]     # R of small order
        r = random.Random(8032)
        for i in range(60):
            m = bytes(r.randrange(256) for _ in range(i))
            s = rep.sol.ed25519_sign(SEED, m)
            i = r.randrange(64)
            asked += [(pub, m, s), (pub, m, s[:i] + bytes([s[i] ^ 1 << r.randrange(8)]) + s[i + 1:]), (pub, m, s[:32] + (int.from_bytes(s[32:], "little") + order.L).to_bytes(32, "little"))]
        want = [rep.sol.ed25519_verify(*x) for x in asked]
        self.assertGreater(min(want.count(True), want.count(False)), 100)
        self.assertEqual(self.ask([["ed25519", *(x.hex() for x in q)] for q in asked]), want)

    def test_the_public_vectors_of_the_tree(self):
        asked, want = [], []
        for name in ("inclusion", "consistency"):
            with open(os.path.join(ROOT, "sources", "transparency_merkle_5362033", name + ".json"), encoding="utf-8") as fh:
                for v in json.load(fh).values():
                    path = [base64.b64decode(x).hex() for x in v["proof"] or []]
                    a, b = (base64.b64decode(v[k]).hex() for k in (("leafHash", "root") if name == "inclusion" else ("root1", "root2")))
                    asked.append(["includes", str(v["leafIdx"]), str(v["treeSize"]), a, path, b] if name == "inclusion" else ["extends", str(v["size1"]), str(v["size2"]), path, a, b])
                    want.append(not v["wantErr"])
        self.assertEqual((len(want), want.count(True)), (196, 12))
        asked.append(["includes", "0", "1", H, [H], hashlib.sha256(b"\1" + bytes.fromhex(H * 2)).hexdigest()])         # a path longer than the tree is deep, whose hash is the root
        want.append(al.includes(0, 1, bytes.fromhex(H), [bytes.fromhex(H)], bytes.fromhex(asked[-1][-1])))
        self.assertIs(want[-1], False)
        a, b = b"\x01" * 31, b"\x01" * 33               # not 32 bytes each, and joined they read the same
        asked.append(["extends", "1", "2", [b.hex()], a.hex(), hashlib.sha256(b"\1" + a + b).hexdigest()])
        want.append(al.extends(1, 2, [b], a, hashlib.sha256(b"\1" + a + b).digest()))
        self.assertIs(want[-1], False)
        for n in range(1, 10):                          # each small tree, right and with each of the two roots wrong
            leaves = [al.leaf_hash(b"%d" % i) for i in range(n)]
            for m in range(1, n + 1):
                old, top, path = al.root(leaves[:m]), al.root(leaves), al.consistency_path(m, leaves)
                for x, y in ((old, top), (old[::-1], top), (old, top[::-1])):
                    asked.append(["extends", str(m), str(n), [p.hex() for p in path], x.hex(), y.hex()])
                    want.append((x, y) == (old, top))
        self.assertEqual(self.ask(asked), want)

    def test_every_json_file_here_and_the_real_corpus(self):
        """The two JSON readers take and refuse the same files, and write the same canonical bytes; each corpus bundle signed as a report, sound and changed."""
        files = sorted(glob.glob(os.path.join(ROOT, "tests", "fixtures*", "*.json")) + glob.glob(os.path.join(ROOT, "bundles", "**", "*.json"), recursive=True))
        r = random.Random(4)
        texts = ["1e400", "-0", "-0.0", "01", "1.", "[1,]", '{"a":1,}', '{"a":1,"\\u0061":2}', '"\\ud83d\\ude00"', '"\\ud83d"', '"\\ude00\\ud83d"', "[" * 64 + "]" * 64, "[" * 65 + "]" * 65, '"' + "[" * 99 + '"', "9" * 4300, "9" * 4301, "-" + "9" * 4300,
                 "9007199254740991", "9007199254740992", "-9007199254740991", "-9007199254740992", '"\\u00zz"', '"\\u00E9"', '"\\x"', "\x0b1", "\ufeff1", "nul", "true false", "", " ", '"a', '"\x1f"', '"\x7f\u2028"', '{"é":1}', "Infinity", "-", '{"b":1,"a":{"__proto__":2}}']
        some = [x for x in files if os.path.getsize(x) < 20000]
        for _ in range(int(os.environ.get("APC_JS_CASES") or 250)):
            with open(r.choice(some), encoding="utf-8") as fh:
                texts.append(scratch(r, fh.read()))
        paths = files + [self.f(x) for x in texts]
        want, signed, held = [], [], []
        for i, p in enumerate(paths):
            with open(p, "rb") as fh:
                data = fh.read()
            try:
                doc = av.strict_json(data.decode("utf-8"))
            except (av.Refusal, ValueError):
                want.append("refused")
                continue
            try:
                want.append(hashlib.sha256(rep.canonical(doc)).hexdigest())
            except rep.Bad:
                want.append("not canonical")
                continue
            if i < len(files) and len(data) < 200000:
                s = rep.sign(doc, SEED)
                for x in (s, dict(s, report=[doc])):
                    signed.append(["signed", self.f(one(x)), KEY])
                    held.append(list(rep.verify_two(x, KEY)))
        self.assertEqual({len(w) == 64 or w for w in want}, {True, "refused", "not canonical"})
        got = self.ask([["json", p] for p in paths])
        self.assertEqual([(p, a, b) for p, a, b in zip(paths, want, got) if a != b], [])
        self.assertEqual(self.ask(signed), held)
        self.assertEqual({x[0] for x in held}, {"verified", "failed:signature_invalid"})
        self.seen = len(files)


if __name__ == "__main__":
    unittest.main()
