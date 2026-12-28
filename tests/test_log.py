"""SPEC 32.40: one decision of the guard shown among all, without the others (apc_log.py; RFC 9162 2.1)."""
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import random
import sqlite3
import tempfile
import unittest
from unittest import mock

from tests import test_decisions as D        # skips with its reason when the pack or openssl is absent
from tests import test_guard as G
import apc_log as al
import apc_report as rep
import nucleo.mldsa

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "sources", "transparency_merkle_5362033")
SEED, KEY, NOW, ML = D.SEED, D.KEY, D.NOW, bytes(range(40, 72))


def h(b):
    return hashlib.sha256(b).digest()


def level_by_level(leaves):
    """{(first, last + 1): hash} of every node of the tree, built upwards and not by the recursion of the RFC: pairs, an odd last one goes up as it is."""
    level, nodes = [((i, i + 1), x) for i, x in enumerate(leaves)], {}
    while True:
        nodes.update(level)
        if len(level) == 1:
            return nodes
        up = [((a[0], b[1]), h(b"\1" + x + y)) for (a, x), (b, y) in zip(level[::2], level[1::2])]
        level = up + level[len(up) * 2:]


class Vectors(unittest.TestCase):
    def load(self, name):
        with open(os.path.join(VECTORS, name), "rb") as f:
            data = f.read().replace(b"\r\n", b"\n")
        with open(os.path.join(VECTORS, "SHA256SUMS"), encoding="ascii") as f:
            self.assertIn("%s  %s" % (hashlib.sha256(data).hexdigest(), name), f.read())
        got = json.loads(data)
        self.assertEqual((len(got), sum(v["wantErr"] for v in got.values())), (98, 92))
        return got

    def test_inclusion(self):
        for name, v in self.load("inclusion.json").items():
            leaf, top, path = base64.b64decode(v["leafHash"]), base64.b64decode(v["root"]), [base64.b64decode(x) for x in v["proof"] or []]
            self.assertEqual(al.includes(v["leafIdx"], v["treeSize"], leaf, path, top), not v["wantErr"], name)

    def test_consistency(self):
        for name, v in self.load("consistency.json").items():
            a, b, path = base64.b64decode(v["root1"]), base64.b64decode(v["root2"]), [base64.b64decode(x) for x in v["proof"] or []]
            self.assertEqual(al.extends(v["size1"], v["size2"], path, a, b), not v["wantErr"], name)


class Tree(unittest.TestCase):
    def test_every_small_tree(self):
        """Every size up to 33 and every place: the paths against a tree built another way, and only the right place, path and root pass."""
        r = random.Random(9162)
        a, b = b"\x01" * 31, b"\x01" * 33                          # a hash that is not 32 bytes is no hash, even where the join of two reads the same
        self.assertFalse(al.includes(0, 2, a, [b], h(b"\1" + a + b)) or al.extends(1, 2, [b], a, h(b"\1" + a + b)))
        self.assertFalse(al.includes(0, 2, a, [h(a)], h(b"\1" + a + h(a))))
        self.assertEqual((al.leaf_hash(b"").hex(), al.root([al.leaf_hash(b""), al.leaf_hash(b"\0")]).hex()),        # the first two of the Certificate Transparency test tree
                         ("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"))
        for n in range(1, 34):
            leaves = [al.leaf_hash(b"%d" % i) for i in range(n)]
            nodes = level_by_level(leaves)
            top = al.root(leaves)
            self.assertEqual(top, nodes[0, n])
            for m in range(n):
                path = al.inclusion_path(m, leaves)
                self.assertTrue(set(path) <= set(nodes.values()) and len(path) <= (n - 1).bit_length())
                self.assertEqual([i for i in range(-1, n + 1) if al.includes(i, n, leaves[m], path, top)], [m])
                self.assertFalse(al.includes(m, n, al.leaf_hash(b"x"), path, top) or al.includes(m, n, leaves[m], path + [top], top) or al.includes(m, n, leaves[m], path, leaves[m][::-1]))
                for i in range(len(path)):
                    self.assertFalse(al.includes(m, n, leaves[m], path[:i] + path[i + 1:], top) or al.includes(m, n, leaves[m], path[:i] + [h(path[i])] + path[i + 1:], top))
            for m in range(1, n + 1):
                old, path = al.root(leaves[:m]), al.consistency_path(m, leaves)
                self.assertTrue(al.extends(m, n, path, old, top))
                self.assertEqual([k for k in range(-1, n + 2) if al.extends(k, n, path, old, top)], [m])
                self.assertFalse(al.extends(m, n, path + [top], old, top) or al.extends(m, n, path, h(old), top) or al.extends(m, n, path, old, h(top)))
                for i in range(len(path)):
                    self.assertFalse(al.extends(m, n, path[:i] + path[i + 1:], old, top) or al.extends(m, n, path[:i] + [h(path[i])] + path[i + 1:], old, top))
                other = list(leaves)                                    # one leaf of the first list written again: no path makes the two agree
                other[r.randrange(m)] = al.leaf_hash(b"rewritten")
                self.assertFalse(al.extends(m, n, al.consistency_path(m, other), old, al.root(other)))

    def test_generated_paths(self):
        r = random.Random(6962)
        for _ in range(int(os.environ.get("APC_LOG_CASES") or 1500)):
            n = r.randint(1, 300)
            leaves = [h(b"%d" % r.randrange(9)) for _ in range(n)]      # leaves that repeat: the place still counts for the shape of the path
            m = r.randrange(n)
            path, top = al.inclusion_path(m, leaves), al.root(leaves)
            self.assertTrue(al.includes(m, n, leaves[m], path, top))
            junk = [r.choice(path + leaves + [top]) for _ in range(r.randint(0, 11))]
            if junk != path:
                self.assertFalse(al.includes(m, n, leaves[m], junk, top) and junk != path)
            k = r.randint(1, n)
            self.assertTrue(al.extends(k, n, al.consistency_path(k, leaves), al.root(leaves[:k]), top))
            if junk != al.consistency_path(k, leaves):
                self.assertFalse(al.extends(k, n, junk, al.root(leaves[:k]), top))


class Program(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [G.listed(NOW - 300), G.listed(NOW - 301), G.listed(value=1), G.listed(), G.listed(NOW - 9)]
        cls.lines = D.Decisions.records(None, docs)
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.dir = t.name

    def f(self, name, v):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(v if isinstance(v, str) else json.dumps(v))
        return p

    def run_it(self, *a):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(al.time, "time", return_value=NOW + 5), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = al.main(["apc_log.py", *a])
        self.assertEqual(out.getvalue().count("\n"), int(rc != 64), err.getvalue())
        return rc, json.loads(out.getvalue()) if rc != 64 else err.getvalue()

    def test_a_record_shown_alone(self):
        all_, seed = self.f("all", "\n".join(self.lines) + "\n"), self.f("seed", SEED.hex())
        rc, head = self.run_it("head", all_, seed)
        self.assertEqual((rc, head["report"]["size"], head["report"]["at"], head["public_key"]), (0, 5, NOW + 5, KEY))
        hp = self.f("head", head)
        for n, want in enumerate(("allowed", "refused", "refused", "allowed", "allowed"), 1):
            rc, proof = self.run_it("inclusion", all_, str(n))
            got = self.run_it("check", KEY, hp, self.f("rec", self.lines[n - 1]), self.f("proof", proof))
            self.assertEqual((rc, got[0], got[1]["verdict"], got[1]["reason"], got[1]["decision"]["verdict"], got[1]["decision"]["n"]), (0, 0, "in_the_log", None, want, n))
            others = [x for i, x in enumerate(self.lines) if i != n - 1]
            self.assertFalse(any(json.loads(x)["signature"] in json.dumps(proof) or json.loads(x)["report"]["bundle_sha256"] in json.dumps(proof) for x in others))
        for k, (doc, why) in {"another record": (self.lines[0], "the_proof_is_of_another_place"),
                              "another key": (D.signed(json.loads(self.lines[4])["report"], D.OTHER), "record:failed:signed_by_another_key"),
                              "another record of that place": (D.signed(dict(json.loads(self.lines[4])["report"], amount=1)), "the_path_does_not_give_the_root")}.items():
            rc, got = self.run_it("check", KEY, hp, self.f("rec", doc), self.f("proof", proof))
            self.assertEqual((rc, got["verdict"], got["reason"]), (1, "not_shown", why), k)
        stale = json.loads(self.lines[0])["report"]                     # in the log, and still not relied on: the proof says nothing of the decision
        stale = D.signed(dict(stale, status=[dict(stale["status"][0], status_as_of=NOW - 301)]))
        one = self.f("one", stale)
        _, h1 = self.run_it("head", one, seed)
        _, p1 = self.run_it("inclusion", one, "1")
        rc, got = self.run_it("check", KEY, self.f("h1", h1), one, self.f("p1", p1))
        self.assertEqual((rc, got["verdict"], got["decision"]["verdict"]), (1, "in_the_log", "stale"))

    def test_every_pair_of_defects(self):
        """Head, record, proof, each sound or wrong in its ways: the first reason of the table, and never `in_the_log`."""
        all_ = self.f("all", "\n".join(self.lines))
        head = self.run_it("head", all_, self.f("seed", SEED.hex()))[1]
        proof, rec = self.run_it("inclusion", all_, "2")[1], json.loads(self.lines[1])
        r = rec["report"]
        heads = {"ok": head, "key": rep.sign(head["report"], D.OTHER), "size": rep.sign(dict(head["report"], size=4), SEED), "root": rep.sign(dict(head["report"], root_sha256="ab" * 32), SEED)}
        recs = {"ok": rec, "key": rep.sign(r, D.OTHER), "n": rep.sign(dict(r, n=3), SEED), "word": rep.sign(dict(r, reason="budget_exceeded"), SEED)}
        proofs = {"ok": proof, "index": dict(proof, leaf_index=2), "size": dict(proof, size=4), "path": dict(proof, path=proof["path"][::-1]), "short": dict(proof, path=proof["path"][:-1]),
                  "kind": self.run_it("consistency", all_, "2")[1]}
        for a, x in heads.items():
            for b, y in recs.items():
                for c, z in proofs.items():
                    got = al.check(KEY, x, y, z)
                    want = "head:failed:signed_by_another_key" if a == "key" else "record:failed:signed_by_another_key" if b == "key" else \
                        "the_proof_is_of_another_place" if c == "kind" or (c == "size") != (a == "size") or (c == "index") != (b == "n") else \
                        None if (a, b, c) == ("ok", "ok", "ok") else "the_path_does_not_give_the_root"
                    self.assertEqual((got["verdict"], got["reason"]), ("in_the_log" if want is None else "not_shown", want), (a, b, c))

    def said(self, old, head, proof):
        got = al.grown(KEY, old, head, proof)
        return got["verdict"], got["reason"]

    def test_two_heads(self):
        seed, all_ = self.f("seed", SEED.hex()), self.f("all", "\n".join(self.lines))
        heads = {n: self.run_it("head", self.f("part", "\n".join(self.lines[:n])), seed)[1] for n in range(1, 6)}
        for a in heads:
            for b in range(a, 6):
                rc, proof = self.run_it("consistency", all_, str(a), str(b))
                self.assertEqual(self.run_it("grown", KEY, self.f("a", heads[a]), self.f("b", heads[b]), self.f("p", proof)), (0, {"verdict": "grown", "reason": None, "old_size": a, "size": b}))
                if a < b:
                    self.assertEqual(self.said(heads[b], heads[a], proof), ("not_shown", "the_proof_is_of_another_place"))
        proof = self.run_it("consistency", all_, "3")[1]
        for z in (dict(proof, old_size=2), dict(proof, size=4), {"format": al.PROOF, "kind": "inclusion", "leaf_index": 3, "size": 5, "path": proof["path"]}):
            self.assertEqual(self.said(heads[3], heads[5], z), ("not_shown", "the_proof_is_of_another_place"))
        self.assertEqual(al.check(KEY, heads[4], json.loads(self.lines[1]), self.run_it("inclusion", all_, "2", "4")[1])["verdict"], "in_the_log")      # a proof for a head of before
        again = self.lines[:1] + [D.signed(dict(json.loads(self.lines[1])["report"], reason="budget_exceeded"))]          # the second decision written again, and the rest after it
        for x in self.lines[2:]:
            again.append(D.signed(dict(json.loads(x)["report"], previous_sha256=hashlib.sha256(rep.canonical(json.loads(again[-1]))).hexdigest())))
        self.assertTrue(D.ad.check(again, KEY)[1])                      # sound in itself
        other = self.f("again", "\n".join(again))
        two = self.run_it("head", other, seed)[1]
        for p in (proof, self.run_it("consistency", other, "3")[1]):
            rc, got = self.run_it("grown", KEY, self.f("a", heads[3]), self.f("b", two), self.f("p", p))
            self.assertEqual((rc, got["verdict"], got["reason"]), (1, "not_shown", "the_first_list_is_not_the_start_of_the_second"))
        same = self.run_it("consistency", other, "5")[1]                # one size, two lists: a guard that shows each reader his own
        self.assertEqual(self.said(heads[5], two, same), ("not_shown", "the_first_list_is_not_the_start_of_the_second"))
        bad = rep.sign(heads[3]["report"], D.OTHER)
        self.assertEqual([self.said(*x, proof) for x in ((bad, heads[5]), (heads[3], rep.sign(heads[5]["report"], D.OTHER)))], [("not_shown", w + "failed:signed_by_another_key") for w in ("old_head:", "head:")])

    def test_what_is_not_a_whole_list(self):
        seed = self.f("seed", SEED.hex())
        r = json.loads(self.lines[1])["report"]
        for name, lines in {"from two": self.lines[1:], "one taken away": self.lines[:2] + self.lines[3:], "another key in it": [self.lines[0], D.signed(r, D.OTHER)], "twice": self.lines[:1] * 2,
                            "nothing": [], "not a record": ["{}"], "empty line": self.lines[:1] + ["", ""], "a head": [rep.canonical(rep.sign({"format": al.HEAD}, SEED)).decode()]}.items():
            for a in (("head", seed), ("inclusion", "1"), ("consistency", "1")):
                self.assertEqual(self.run_it(a[0], self.f("bad", "\n".join(lines)), a[1])[0], 64, (name, a))
        self.assertEqual(self.run_it("head", self.f("all", "\n".join(self.lines)), self.f("s2", D.OTHER.hex()))[0], 64)

    def test_the_state_file(self):
        p = os.path.join(self.dir, "state #1?.db" if os.name != "nt" else "state #1.db")        # characters an address would read as its own
        with contextlib.closing(sqlite3.connect(p)) as db:
            db.execute("CREATE TABLE decisions (n INTEGER PRIMARY KEY, record TEXT NOT NULL)")
            db.executemany("INSERT INTO decisions VALUES (?, ?)", [(i, rep.canonical(json.loads(x)).decode()) for i, x in reversed(list(enumerate(self.lines, 1)))])
            db.commit()
        with open(p, "rb") as f:
            before = f.read()
        seed = self.f("seed", SEED.hex())
        self.assertEqual(self.run_it("head", p, seed), self.run_it("head", self.f("all", "\r\n".join(self.lines) + "\r\n"), seed))
        with open(p, "rb") as f:
            self.assertEqual(f.read(), before)
        with contextlib.closing(sqlite3.connect(p)) as db:
            db.execute("DELETE FROM decisions")
            db.commit()
        self.assertEqual(self.run_it("head", p, seed)[0], 64)

    def test_the_grammar_is_closed(self):
        all_ = self.f("all", "\n".join(self.lines))
        head, proof = self.run_it("head", all_, self.f("seed", SEED.hex()))[1]["report"], self.run_it("inclusion", all_, "2")[1]
        cons = self.run_it("consistency", all_, "2")[1]
        for good, read in ((head, lambda x: al.read_head(rep.sign(x, SEED), KEY, None)), (proof, al.read_proof), (cons, al.read_proof)):
            read(good)
            for k in good:
                for w in (None, True, -1, "", "x", [], {}, 2 ** 60, ["zz"], ["ab" * 32] * 65, [1], "AB" * 32, 1.5):
                    if type(w) is type(good[k]) and k in ("size", "at", "leaf_index", "old_size") and w == 2 ** 60 or (k, w) == ("path", []):
                        continue
                    with self.assertRaises((ValueError, rep.Bad), msg=(k, w)):
                        read(dict(good, **{k: w}))
                with self.assertRaises(ValueError):
                    read({x: v for x, v in good.items() if x != k})
            with self.assertRaises(ValueError):
                read(dict(good, more=1))
        for bad in (dict(head, size=0), dict(proof, kind="consistency"), dict(cons, kind="inclusion"), None, [], dict(proof, kind=[]), dict(proof, leaf_index=True)):
            with self.assertRaises(ValueError):
                al.read_proof(bad) if bad is None or "size" not in bad or "kind" in bad else al.read_head(rep.sign(bad, SEED), KEY, None)

    def test_the_command_lines(self):
        all_, seed = self.f("all", "\n".join(self.lines)), self.f("seed", SEED.hex())
        head, proof, rec = self.f("head", self.run_it("head", all_, seed)[1]), self.f("proof", self.run_it("inclusion", all_, "1")[1]), self.f("rec", self.lines[0])
        for a in ((), ("x",), ("head",), ("head", all_), ("head", all_, seed, "x"), ("head", all_, seed, "--ml-dsa"), ("head", all_, seed, "--ml-dsa", ""), ("head", all_, seed, "--ml-dsa-key", seed), ("head", all_, all_),
                  ("head", "absent", seed), ("head", self.dir, seed), ("inclusion", all_), ("inclusion", all_, "0"), ("inclusion", all_, "6"), ("inclusion", all_, "3", "2"), ("inclusion", all_, "1", "6"), ("inclusion", all_, "01"),
                  ("inclusion", all_, "+1"), ("inclusion", all_, "\u0661"), ("inclusion", all_, "1" * 5000), ("inclusion", all_, ""), ("inclusion", all_, "1", "2", "3"), ("check", "x", head, rec, proof), ("check", KEY, head, rec),
                  ("check", KEY, head, rec, proof, "--ml-dsa-key", seed), ("check", KEY, proof, rec, head), ("check", KEY, head, rec, "--proof", proof), ("grown", KEY, head, head), ("grown", KEY, head, rec, proof)):
            self.assertEqual(self.run_it(*a)[0], 64, a)
        self.assertEqual(self.run_it("check", KEY, head, rec, proof)[0], 0)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual((al.main(["x", "--help"]), al.main(["x", "-h"])), (0, 0))
        self.assertIn("RFC 9162", out.getvalue())

    @unittest.skipUnless(nucleo.mldsa.mldsa_private_class(65), "no ML-DSA-65 in this Python (the package cryptography, 48 or later)")
    def test_with_two_signatures(self):
        reports, two, last = [json.loads(x)["report"] for x in self.lines], [], None
        for r in reports:
            two.append(rep.canonical(rep.sign_two(dict(r, previous_sha256=last), SEED, ML)).decode())
            last = hashlib.sha256(two[-1].encode()).hexdigest()
        all_, seed, ml = self.f("two", "\n".join(two)), self.f("seed", SEED.hex()), self.f("ml", ML.hex())
        key, h3, h1 = self.f("key", rep.ml_dsa_public(ML).hex()), self.run_it("head", all_, seed, "--ml-dsa", ml)[1], self.run_it("head", all_, seed)[1]
        proof, same = self.run_it("inclusion", all_, "4")[1], self.f("c", self.run_it("consistency", all_, "5")[1])
        rec = self.f("rec", two[3])
        for hd, more, want in ((h3, (), None), (h3, ("--ml-dsa-key", key), None), (h1, (), None), (h1, ("--ml-dsa-key", key), "head:ml_dsa_65:absent")):
            rc, got = self.run_it("check", KEY, self.f("h", hd), rec, self.f("p", proof), *more)
            self.assertEqual((rc, got["verdict"], got["reason"]), (int(want is not None), "not_shown" if want else "in_the_log", want))
        got = al.check(KEY, h3, rep.sign(copy.deepcopy(json.loads(two[3])["report"]), SEED), proof, rep.ml_dsa_public(ML))
        self.assertEqual((got["verdict"], got["reason"]), ("not_shown", "record:ml_dsa_65:absent"))
        rc, got = self.run_it("grown", KEY, self.f("a", h1), self.f("b", h3), same, "--ml-dsa-key", key)
        self.assertEqual((rc, got["verdict"], got["reason"]), (1, "not_shown", "old_head:ml_dsa_65:absent"))


if __name__ == "__main__":
    unittest.main()
