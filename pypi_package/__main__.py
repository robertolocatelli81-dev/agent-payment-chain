"""agent-payment-chain COMMAND [ARGUMENTS]: runs one program of this package, with its own arguments and exit codes."""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
COMMANDS = {"verify": "apc_verify.py", "batch": "apc_batch.py", "registry": "apc_registry.py", "report": "apc_report.py",
            "ap2": "apc_ap2.py", "block": "apc_block.py", "mcp": "apc_mcp.py",
            "guard": "apc_guard.py", "spend": "apc_spend.py", "statement": "apc_statement.py",
            "decisions": "apc_decisions.py", "risk": "apc_risk.py", "closure": "apc_closure.py", "log": "apc_log.py", "klobos": "apc_klobos.py", "unpaid": "apc_unpaid.py", "nonce-proof": "apc_nonce_proof.py", "bank": "apc_bank.py", "vi": "apc_vi.py", "witness": "apc_witness.py", "profile": "apc_profile.py", "sample": "apc_sample.py", "sca": "apc_sca.py"}
USAGE = ("usage: agent-payment-chain {%s} [ARGUMENTS]\n"
         "       agent-payment-chain example      prints the path of a bundle to try: agent-payment-chain verify PATH\n"
         "Each command is the program of the same name in the README (verify = apc_verify.py), with its exit codes."
         % ",".join(COMMANDS))


def main():
    args = sys.argv[1:]
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if args == ["example"]:
        print(os.path.join(HERE, "examples", "base_sepolia_usdc.json"))
        return 0
    if not args or args[0] not in COMMANDS:
        print(USAGE, file=sys.stderr)
        return 64
    # the two pinned libraries travel in the package; apc checks their SHA-256, and a variable that is set wins, as in a clone
    for name, folder in (("APC_SIGLIB", "x402-signature-vectors"), ("APC_AP2EV", "ap2-evidence-pack")):
        if not os.environ.get(name):
            os.environ[name] = os.path.join(HERE, "deps", folder)
    path = os.path.join(HERE, COMMANDS[args[0]])
    sys.path.insert(0, HERE)
    sys.argv = [path] + args[1:]
    runpy.run_path(path, run_name="__main__")
    return 0


if __name__ == "__main__":
    sys.exit(main())
