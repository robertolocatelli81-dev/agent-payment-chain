"""python3 tools/build_dist.py OUT --siglib DIR --ap2 DIR: writes in OUT the source tree of the PyPI package: the programs of this
repository, the example, the one file of sources/ they read, and the pinned files of the two libraries, each checked against the SHA-256 the verifier pins.
Then `python -m build OUT` makes the wheel and the sdist."""
import argparse
import hashlib
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def main(argv):
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("out")
    ap.add_argument("--siglib", required=True)
    ap.add_argument("--ap2", required=True)
    a = ap.parse_args(argv[1:])
    os.environ["APC_SIGLIB"] = os.path.abspath(a.siglib)       # the verifier's own pins; its import checks the library's
    import apc_mandate
    import apc_siglib
    if os.path.lexists(a.out):
        sys.exit("%s exists" % a.out)
    pkg = os.path.join(a.out, "agent_payment_chain")
    os.makedirs(pkg)
    for n in sorted(os.listdir(ROOT)):
        if re.fullmatch(r"apc_\w+\.py", n):
            shutil.copyfile(os.path.join(ROOT, n), os.path.join(pkg, n))
    for d in ("nucleo", "examples"):
        shutil.copytree(os.path.join(ROOT, d), os.path.join(pkg, d), ignore=shutil.ignore_patterns("__pycache__"))
    # apc_xrpl.py reads this file at import: without it every apc-0.16 bundle ends in an internal error
    shutil.copytree(os.path.join(ROOT, "sources", "xrpl_js_f8c5c72"), os.path.join(pkg, "sources", "xrpl_js_f8c5c72"))
    for n in ("__init__.py", "__main__.py"):
        shutil.copyfile(os.path.join(ROOT, "pypi_package", n), os.path.join(pkg, n))
    for folder, src, pins in (("x402-signature-vectors", a.siglib, [(f, h) for f, h in apc_siglib.SIGLIB_SHA256.items()]),
                              ("ap2-evidence-pack", a.ap2, [(rel, apc_mandate.AP2EV_SHA256[k]) for k, rel, _ in apc_mandate.PACK_FILES])):
        for f, want in pins:
            with open(os.path.join(src, *f.split("/")), "rb") as fh:
                data = fh.read()
            if hashlib.sha256(data).hexdigest() != want:
                sys.exit("%s/%s: not the pinned bytes" % (folder, f))
            to = os.path.join(pkg, "deps", folder, *f.split("/"))
            os.makedirs(os.path.dirname(to), exist_ok=True)
            with open(to, "wb") as fh:
                fh.write(data)
        for f in ("LICENSE", "NOTICE"):
            if os.path.exists(os.path.join(src, f)):
                shutil.copyfile(os.path.join(src, f), os.path.join(pkg, "deps", folder, f))
    for f in ("LICENSE", "NOTICE", "README.md"):
        shutil.copyfile(os.path.join(ROOT, f), os.path.join(a.out, f))
    version = re.search(r'^VERSION = "apc_verify ([0-9.]+)"', open(os.path.join(ROOT, "apc_verify.py"), encoding="utf-8").read(), re.M).group(1)
    text = open(os.path.join(ROOT, "pypi_package", "pyproject.toml"), encoding="utf-8").read()
    with open(os.path.join(a.out, "pyproject.toml"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("@VERSION@", version))
    with open(os.path.join(a.out, "MANIFEST.in"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("graft agent_payment_chain\nglobal-exclude __pycache__ *.py[cod]\n")
    print(version)


if __name__ == "__main__":
    main(sys.argv)
