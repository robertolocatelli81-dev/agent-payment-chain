"""A private key given on the command line by mistake, in the place of a file's name or of a value, is not repeated (SPEC 32.70): every
program asks here before it reads its arguments. The rule and its limits are of omega-nucleo-comune 0.11.2, "A private key on the command line"."""
import sys

from nucleo.arguments import KEY_AS_ARGUMENT, private_keys

# program, or program and command -> what it takes as public and may have the form of a key: an option's name, or the place among the
# arguments that are no option (0 is the first). tests/test_key_argument.py sorts every option: a new one is added here or there.
PUBLIC = {
    "apc_ap2": (), "apc_batch": (), "apc_block": (), "apc_closure": (), "apc_profile": (), "apc_report": (), "apc_risk": (),
    "apc_sample": (), "apc_vi": (), "apc_log": (),
    "apc_bank": ("--bank-iss", "--bank-tan"), "apc_sca": ("--bank-iss", "--bank-tan", "--end-to-end-id"),
    "apc_decisions": (0, "--head", "--risk-key", "--closure-key", "--closure-acts-key"),
    "apc_guard": ("--final-block", "--cancel-block", "--gap-loss"), "apc_unpaid": ("--final-block", "--cancel-block"),
    "apc_klobos": ("--asked",), "apc_klobos state": (1, 2), "apc_spend": ("--asked",),
    "apc_log check": (1,), "apc_log grown": (1,), "apc_report verify": (2,),
    "apc_nonce_proof": ("--cancelled", 0, *range(2, 64)), "apc_statement": (0, 1, 2, 3, 4),
    "apc_registry": ("--public-key", "--head", "--l1-checkpoint", "--tsa", "--zones"),
    "apc_verify": ("--l1-checkpoint",), "apc_witness": ("--user-key", "--last-hash")}


def refused(program, args):
    """True, after one line on standard error, when `args` (without the program's own name) hold a private key where none is public"""
    public = {*PUBLIC[program], *PUBLIC.get(" ".join([program, *args[:1]]), ())}
    places = [i for i, a in enumerate(args) if not a.startswith("--") and not (i and args[i - 1].startswith("--"))]
    if not private_keys(args, {places[x] if isinstance(x, int) else x for x in public if not isinstance(x, int) or x < len(places)}):
        return False
    print("%s: nothing done: %s" % (program, KEY_AS_ARGUMENT), file=sys.stderr)
    return True
