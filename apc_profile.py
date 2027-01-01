"""apc_profile.py: one payment against the eleven checks of a published study (SPEC 32.60). Offline.

  python3 apc_profile.py --user-key JWK.json BUNDLE.json

The checks are the candidate profile of arXiv 2612.03456v1, section 10, "SoK: Trust Boundaries Between Agent Commerce Protocols and Crypto Wallets". The reading of
them is this program's. --user-key: the P-256 key (JWK) of the user, yours to know: a fact is anchored when the user signed it, and not when the agent wrote it.
Each check is `met`, `not_met`, `not_shown` (evidence is missing) or `out_of_scope` (nothing in a bundle says it), with the reason.
Exit 1: one is `not_met`. Exit 2: none is, and something is not shown. There is no exit 0: what a bundle holds cannot meet O5 and O8. Exit 64: usage, or a bundle that
apc_verify.py refuses. Exit 70: an error of this program. This is a report and not a verdict: apc_verify.py and apc_spend.py give those."""
import json
import sys

import apc_siglib
apc_siglib.guard("apc_profile", __name__ == "__main__")  # SPEC 32.12 (f)
import apc_arguments  # noqa: E402
import apc_guard  # noqa: E402
import apc_mandate  # noqa: E402
import apc_verify  # noqa: E402
import apc_v1  # noqa: E402

SOURCE = "arXiv 2612.03456v1, section 10"
OUT = {"O6": "what_the_signer_refuses", "O7": "what_the_contract_checks_while_it_executes", "O9": "how_a_payment_is_reversed", "O10": "a_witness_of_the_records", "O11": "screening"}
DOES_NOT_SHOW = ("that the payment conforms to anything: these are one study's candidate checks, read by this program",
                 "a merchant who is authentic and dishonest: a payment to one can meet every check and still be a bad payment")


def _facts(rep, doc, user_key):
    """O1 to O5, or the reason why none of them can be read."""
    c, m = rep["checks"], rep.get("mandate") or {}
    if c.get("L2.sig") != "verified":
        return "the_signature_of_the_payer_is_not_verified"
    if c.get("MP1") != "verified" or not m.get("open") or not m.get("closed") or "x402" not in m:
        return "no_ap2_mandate_that_verifies"
    if any(k.startswith("K") for k in rep["failed"]):       # what was asked and what was signed differ: neither is taken for the payment
        return "a_check_of_the_payment_failed"
    mod = apc_mandate._load()[0]
    oc, key, _ = apc_guard._hop(mod, doc["mandate"], m["open"])
    cc = apc_guard._hop(mod, doc["mandate"], m["closed"])[0]
    if not apc_mandate._jwk_eq(key, user_key):
        return "open_mandate_not_signed_by_the_user_key"
    x, used, accepted = m["x402"], cc.get("payment_instrument"), doc["payment_payload"]["accepted"]
    cons = oc.get("constraints") if isinstance(oc.get("constraints"), list) else []
    # what the user signed: AP2 compares an instrument by its id alone, so the address is compared here
    allowed = [a for k in cons if isinstance(k, dict) and k.get("type") == "payment.allowed_payment_instruments" and isinstance(k.get("allowed"), list)
               for a in k["allowed"] if isinstance(a, dict)] + [oc.get("payment_instrument")]
    allowed = [a for a in allowed if isinstance(a, dict) and isinstance(used, dict) and a.get("id") == used.get("id")]
    named = [a["payee_address"] for a in allowed if isinstance(a.get("payee_address"), str)]
    to = accepted["payTo"] if accepted["network"].startswith("solana:") else accepted["payTo"].lower()
    low = str if accepted["network"].startswith("solana:") else str.lower
    if x["payee"].startswith("failed") or named and to not in map(low, named):
        one = "not_met", "paid_to_another_address"
    elif named:
        one = "met", "the_user_s_mandate_names_the_address"
    else:
        one = "not_met", "only_the_agent_names_the_address" if x["payee"] == "verified" else "no_address_is_named"
    stated = m["stated"]["amount"]
    if x["amount"].startswith("failed") or stated in ("over", "differs"):
        two = "not_met", "another_amount"
    elif x["amount"] != "verified" or stated == "not_read":
        two = "not_shown", "the_amount_cannot_be_compared"
    else:
        two = ("met", "the_user_s_mandate_states_the_amount") if stated == "equal" else ("not_met", "a_cap_is_stated_and_not_an_amount" if stated == "within" else "no_amount_is_stated")
    chain = any(isinstance(a.get("id"), str) and a["id"].split(":")[:2] == accepted["network"].split(":")[:2] and len(a["id"].split(":")) == 3 for a in allowed)
    order = isinstance(cc.get("transaction_id"), str) and cc["transaction_id"] != ""
    four = ("not_met", "the_signature_is_not_of_this_mandate") if x["nonce"].startswith("failed") else ("not_shown", "the_signature_cannot_be_tied") if x["nonce"] != "verified" \
        else ("met", "the_nonce_is_the_hash_of_the_mandate_that_names_the_order") if order else ("not_met", "the_mandate_names_no_order")
    return {"O1": one, "O2": two, "O3": ("not_met", "the_mandate_names_the_chain_and_no_token" if chain else "the_mandate_names_neither_the_chain_nor_the_token"), "O4": four,
            "O5": ("not_met", "the_ones_still_open_cannot_be_listed")}


def profile(doc, user_key):
    rep, doc = apc_verify.verify_bundle(doc), apc_v1.read(doc)
    got = _facts(rep, doc, user_key)
    if isinstance(got, str):
        got = {"O%d" % i: ("not_shown", got) for i in range(1, 6)}
    level = rep["evidence_level"]
    got["O8"] = "not_shown", "the_state_of_the_issuer_is_not_read" if level == "finality_proven" and not rep["failed"] else "a_check_failed" if rep["failed"] else "finality_is_not_shown"
    got.update({k: ("out_of_scope", v) for k, v in OUT.items()})
    return {"source": SOURCE, "verdict": rep["verdict"], "evidence_level": level, "checks": {k: {"result": got[k][0], "reason": got[k][1]} for k in sorted(got, key=lambda k: int(k[1:]))},
            "does_not_show": list(DOES_NOT_SHOW)}


def main(argv):
    if apc_arguments.refused("apc_profile", argv[1:]):
        return 64
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        if len(argv) != 4 or argv[1] != "--user-key":
            raise ValueError("usage: apc_profile.py --user-key JWK.json BUNDLE.json (--help)")
        key, doc = (apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8")) for f in argv[2:])
        if not apc_mandate._p256(key):
            raise ValueError("--user-key: not a P-256 public key in JWK form")
        out = profile(doc, key)
    except (OSError, ValueError, apc_verify.Refusal) as e:
        print("apc_profile: nothing reported: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `not_met`
        print("apc_profile: nothing reported, an error of this program: %s" % type(e).__name__, file=sys.stderr)
        return 70
    print(json.dumps(out, sort_keys=True))
    return 1 if any(x["result"] == "not_met" for x in out["checks"].values()) else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
