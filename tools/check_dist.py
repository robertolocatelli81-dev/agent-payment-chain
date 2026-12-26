"""python3 tools/check_dist.py COMMAND...: the installed package on its own example: accepted, then each altered copy refused.
COMMAND is how the package runs, e.g. `agent-payment-chain`, or `python -m agent_payment_chain`."""
import copy
import json
import os
import subprocess
import sys
import tempfile


def main(cmd):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "APC_SIGLIB", "APC_AP2EV")}

    def run(*args):
        return subprocess.run(cmd + list(args), capture_output=True, text=True, encoding="utf-8", env=env)

    bad = []

    def expect(what, got, want):
        print("ok " if got == want else "BAD", what, got)
        if got != want:
            bad.append(what)

    path = run("example").stdout.strip()
    r = run("verify", path)
    expect("example", (r.returncode, json.loads(r.stdout)["verdict"] if r.stdout else r.stderr), (0, "chain_verified"))
    checks = json.loads(r.stdout)["checks"] if r.stdout else {}
    expect("mandate checked", checks.get("MP4"), "verified")
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    auth = ("payment_payload", "payload", "authorization")
    for where, value in ((auth + ("value",), "2000"), (auth + ("to",), "0x" + "11" * 20), (auth + ("nonce",), "0x" + "22" * 32),
                         (auth + ("validBefore",), "1"), (("payment_payload", "payload", "signature"), "0x" + "33" * 64 + "1b"),
                         (("chain_tx", "tx", "hash"), "0x" + "44" * 32)):
        d = copy.deepcopy(doc)
        o = d
        for k in where[:-1]:
            o = o[k]
        if o[where[-1]] == value:
            sys.exit("the altered value is the original one: %s" % where[-1])
        o[where[-1]] = value
        with tempfile.TemporaryDirectory() as t:
            altered = os.path.join(t, "altered.json")
            with open(altered, "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            r = run("verify", altered)
        expect("altered " + where[-1], (r.returncode, json.loads(r.stdout)["verdict"] if r.stdout else r.stderr), (1, "chain_failed"))
    expect("unknown command", run("nothing").returncode, 64)
    expect("no command", run().returncode, 64)
    expect("--help", run("--help").returncode, 0)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
