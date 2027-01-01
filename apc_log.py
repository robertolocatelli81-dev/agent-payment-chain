"""apc_log.py: one decision of apc_guard.py shown among all of them, without the others (SPEC 32.40). Offline.

  python3 apc_log.py head RECORDS SEED_FILE [--ml-dsa SEED_FILE]                      the guard signs the size and the root of its list
  python3 apc_log.py inclusion RECORDS N [SIZE]                                       the proof that record N is in the list of SIZE records
  python3 apc_log.py consistency RECORDS OLD_SIZE [SIZE]                              the proof that the list of OLD_SIZE is the start of that of SIZE
  python3 apc_log.py check KEY HEAD.json RECORD.json PROOF.json [--ml-dsa-key FILE]   the reader of one record
  python3 apc_log.py grown KEY OLD_HEAD.json HEAD.json PROOF.json [--ml-dsa-key FILE] the reader of two heads

RECORDS: the lines apc_guard.py --sign printed, from the first one, or its state file. KEY: the guard's Ed25519 key, 64 hex digits. SIZE is the whole
list when it is not given. The tree is that of RFC 9162 2.1 (SHA-256) over the canonical bytes of the signed records.
`check`: `in_the_log`, or `not_shown` with the reason; `decision` is what apc_decisions.py says of the record alone. `grown`: `grown` or `not_shown`.
Exit 0: shown (and the decision is `allowed` or `refused`), or done. Exit 1: not shown. Exit 64: usage or a file outside the grammar; nothing signed.
A head is the guard's word on its list: a guard that signs two lists is seen only by who compares two heads."""
import contextlib
import hashlib
import json
import pathlib
import sqlite3
import sys
import time

import apc_siglib
apc_siglib.guard("apc_log", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_decisions  # noqa: E402
import apc_report  # noqa: E402
import apc_verify  # noqa: E402

HEAD, PROOF = "apc-decision-head/1", "apc-decision-proof/1"


def leaf_hash(data):
    return hashlib.sha256(b"\0" + data).digest()


def _node(left, right):
    return hashlib.sha256(b"\1" + left + right).digest()


def _split(n):
    """The largest power of two smaller than n (n > 1)."""
    return 1 << (n - 1).bit_length() - 1


def root(leaves):
    """MTH of RFC 9162 2.1.1 over leaf hashes, one or more."""
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(root(leaves[:k]), root(leaves[k:]))


def inclusion_path(m, leaves):
    """PATH(m, D_n), 2.1.3.1."""
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    return inclusion_path(m, leaves[:k]) + [root(leaves[k:])] if m < k else inclusion_path(m - k, leaves[k:]) + [root(leaves[:k])]


def consistency_path(m, leaves, whole=True):
    """SUBPROOF(m, D_n, b), 2.1.4.1."""
    if m == len(leaves):
        return [] if whole else [root(leaves)]
    k = _split(len(leaves))
    return consistency_path(m, leaves[:k], whole) + [root(leaves[k:])] if m <= k else consistency_path(m - k, leaves[k:], False) + [root(leaves[:k])]


def _walk(fn, sn, path, start, both):
    """Steps 4 of 2.1.3.2 and 4 to 6 of 2.1.4.2: (what the left siblings alone give, what all give), None when the path is not as long as the tree is deep."""
    fr = sr = start
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            fr, sr = _node(p, fr) if both else fr, _node(p, sr)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = _node(sr, p)
        fn, sn = fn >> 1, sn >> 1
    return (fr, sr) if sn == 0 else None


def includes(index, size, leaf, path, top):
    """2.1.3.2: the leaf hash is at `index` of the tree of `size` whose root is `top`. The size must come with the root, from a signed head."""
    got = _walk(index, size - 1, path, leaf, False) if 0 <= index < size and all(len(x) == 32 for x in (leaf, top, *path)) else None
    return got is not None and got[1] == top


def extends(old_size, size, path, old_top, top):
    """2.1.4.2: the tree of `size` starts with the whole tree of `old_size`. Of one size, the roots are equal and the path empty."""
    if not 0 < old_size <= size:
        return False
    if old_size == size:
        return not path and old_top == top
    path = ([old_top] if old_size & (old_size - 1) == 0 else []) + list(path)
    fn, sn = old_size - 1, size - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    return bool(path) and all(len(x) == 32 for x in (old_top, top, *path)) and _walk(fn, sn, path[1:], path[0], True) == (old_top, top)


def _file(path):
    return apc_verify.read_bundle_bytes(path).decode("utf-8")


def read_records(path):
    """The signed records of the printed lines, or of the guard's state file."""
    with open(path, "rb") as f:
        state = f.read(16) == b"SQLite format 3\0"
    if state:
        with contextlib.closing(sqlite3.connect(pathlib.Path(path).absolute().as_uri() + "?mode=ro", uri=True, timeout=30)) as db:
            lines = [x for x, in db.execute("SELECT record FROM decisions ORDER BY n")]
    else:
        lines = _file(path).removesuffix("\n").split("\n")
    if not lines or lines == [""]:
        raise ValueError("no record")
    return lines


def leaves_of(lines):
    """(leaf hashes, the key of the records) of a list that starts from 1 and misses nothing, all signed by one key; ValueError otherwise."""
    docs = [apc_verify.strict_json(x) for x in lines]
    key = docs[0].get("public_key") if isinstance(docs[0], dict) else None
    out, _ = apc_decisions.check(lines, key)
    if out[0]["n"] != 1 or any(x["verdict"] in ("not_the_guard_s", "a_record_is_missing_or_changed_before_this_one") for x in out):
        raise ValueError("the records are not a whole list from 1, signed by one key")
    return [leaf_hash(apc_report.canonical(d)) for d in docs], key


def read_head(signed, key, ml_key):
    """(size, root, None) of a signed head, or (None, None, why it is not by that key); ValueError outside the grammar."""
    held, ml = apc_report.verify_two(signed, key, ml_key)
    h = signed["report"]
    if not isinstance(h, dict) or set(h) != {"format", "size", "root_sha256", "at"} or h["format"] != HEAD or not all(type(h[k]) is int for k in ("size", "at")) \
            or h["size"] < 1 or h["at"] < 0 or not isinstance(h["root_sha256"], str) or not apc_report.HEX32.match(h["root_sha256"]):
        raise ValueError("not %s" % HEAD)
    why = held if held != "verified" else "ml_dsa_65:" + ml if ml_key is not None and ml != "verified" else None
    return (h["size"], bytes.fromhex(h["root_sha256"]), None) if why is None else (None, None, why)


def read_proof(p):
    """(kind, index or old size, size, path); ValueError outside the grammar."""
    k = p.get("kind") if isinstance(p, dict) else None
    member = {"inclusion": "leaf_index", "consistency": "old_size"}.get(k) if isinstance(k, str) else None
    if member is None or set(p) != {"format", "kind", member, "size", "path"} or p["format"] != PROOF or not all(type(p[x]) is int and p[x] >= 0 for x in (member, "size")) \
            or not isinstance(p["path"], list) or len(p["path"]) > 64 or not all(isinstance(x, str) and apc_report.HEX32.match(x) for x in p["path"]):
        raise ValueError("not %s" % PROOF)
    return k, p[member], p["size"], [bytes.fromhex(x) for x in p["path"]]


def check(key, head, record, proof, ml_key=None):
    size, top, why = read_head(head, key, ml_key)
    kind, index, of, path = read_proof(proof)
    (d,), _ = apc_decisions.check([json.dumps(record)], key, None, ml_key)
    if why is not None:
        why = "head:" + why
    elif d["verdict"] == "not_the_guard_s":
        why = "record:" + d["reason"]
    elif (kind, index, of) != ("inclusion", d["n"] - 1, size):
        why = "the_proof_is_of_another_place"
    elif not includes(index, size, leaf_hash(apc_report.canonical(record)), path, top):
        why = "the_path_does_not_give_the_root"
    return {"verdict": "in_the_log" if why is None else "not_shown", "reason": why, "size": size, "decision": {k: v for k, v in d.items() if k not in ("risk_acceptance", "loss_allocation", "evidence_gap", "closure", "closure_authority")}}


def grown(key, old, head, proof, ml_key=None):
    (old_size, old_top, no), (size, top, why) = (read_head(x, key, ml_key) for x in (old, head))
    kind, of_old, of, path = read_proof(proof)
    if no is not None:
        why = "old_head:" + no
    elif why is not None:
        why = "head:" + why
    elif (kind, of_old, of) != ("consistency", old_size, size):
        why = "the_proof_is_of_another_place"
    elif not extends(old_size, size, path, old_top, top):
        why = "the_first_list_is_not_the_start_of_the_second"
    return {"verdict": "grown" if why is None else "not_shown", "reason": why, "old_size": old_size, "size": size}


def _number(text, most):
    if not (text.isdigit() and text == str(int(text[:12])) and 1 <= int(text) <= most):
        raise ValueError("a number from 1 to %d" % most)
    return int(text)


OPTION = {"head": "--ml-dsa", "check": "--ml-dsa-key", "grown": "--ml-dsa-key"}
ARGS = {"head": (2, 2), "inclusion": (2, 3), "consistency": (2, 3), "check": (4, 4), "grown": (4, 4)}


def main(argv):
    if apc_arguments.refused("apc_log", argv[1:]):
        return 64
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        cmd, a, given = argv[1] if len(argv) > 1 else "", argv[2:], None
        if len(a) >= 2 and a[-2] == OPTION.get(cmd):
            a, given = a[:-2], a[-1]
        if cmd not in ARGS or not ARGS[cmd][0] <= len(a) <= ARGS[cmd][1]:
            raise ValueError("usage: apc_log.py head|inclusion|consistency|check|grown (--help)")
        if cmd in ("check", "grown"):
            if not apc_report.HEX32.match(a[0]):
                raise ValueError("KEY: not 64 hex digits")
            out = (check if cmd == "check" else grown)(a[0], *(apc_verify.strict_json(_file(x)) for x in a[1:]), None if given is None else apc_report.read_ml_dsa_key(given))
        else:
            leaves, key = leaves_of(read_records(a[0]))
            if cmd == "head":
                seed, ml = apc_report.read_seed(a[1]), None if given is None else apc_report.read_seed(given)
                out = apc_report.sign_two({"format": HEAD, "size": len(leaves), "root_sha256": root(leaves).hex(), "at": int(time.time())}, seed, ml)
                if out["public_key"] != key:
                    raise ValueError("the seed is not that of the records")
            else:
                size = _number(a[2], len(leaves)) if len(a) == 3 else len(leaves)
                n = _number(a[1], size)
                path, member = (inclusion_path(n - 1, leaves[:size]), {"leaf_index": n - 1}) if cmd == "inclusion" else (consistency_path(n, leaves[:size]), {"old_size": n})
                out = {"format": PROOF, "kind": cmd, **member, "size": size, "path": [x.hex() for x in path]}
    except (OSError, ValueError, sqlite3.Error, apc_verify.Refusal, apc_report.Bad) as e:
        print("apc_log: nothing done: %s" % e, file=sys.stderr)
        return 64
    print(json.dumps(out, sort_keys=True, separators=(",", ":")))
    return 1 if out.get("verdict") == "not_shown" or out.get("decision", {}).get("verdict", "allowed") not in ("allowed", "refused") else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
