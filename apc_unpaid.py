"""apc_unpaid.py: a signed payment that was never paid, and no longer can be (SPEC 32.32). No event says so: an EIP-3009
authorization that expires leaves nothing on chain. The token's own state does: it keeps one word for each (payer, nonce), zero
until that authorization is executed or cancelled, and it executes none from `validBefore` on.

  python3 apc_unpaid.py PAYMENT.json --proof PROOF.json --final-block HASH

PAYMENT: the x402 v2 PaymentPayload that was signed (`exact`, EIP-3009). PROOF: apc-nonce-proof/1 (apc_nonce_proof.py asks a node
for it): a block header, and the Merkle proofs of that word and of the token's implementation under its state root. HASH: the block
you know to be final, from nodes of yours: with it the node that gave the proof need not be believed. Offline.
Exit 0: `expired_unsettled`: not executed up to that block, whose time is `validBefore` or later. Exit 1: `used_or_cancelled`: the
word is set; which of the two only the event tells. Exit 2: `open` (not executed up to that block, and still can be), or
`could_not_be_checked` with the reason. Exit 64: usage. Exit 70: an error of this program, nothing decided.
It says nothing of another payment for the same thing, nor of a token whose code is changed after that block."""
import json
import sys

import apc_siglib
apc_siglib.guard("apc_unpaid", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_assets  # noqa: E402
import apc_block  # noqa: E402
import apc_l1proof as lp  # noqa: E402
import apc_nonce_slots  # noqa: E402
import apc_verify  # noqa: E402

FORMAT = "apc-nonce-proof/1"
KEYS = {"format", "block_header", "account", "nonce", "implementation"}


class Unknown(Exception):
    pass


def slots(network, asset, payer, nonce):
    """(the slot of the nonce's word, the slot of the implementation, the implementation) or None: never guessed, because a
    wrong slot reads zero, which is what an unpaid authorization reads."""
    row = apc_nonce_slots.SLOTS.get((network, asset))
    if row is None:
        return None
    base, pointer, implementation = row
    inner = lp.mapping_slot(bytes.fromhex(payer[2:]).rjust(32, b"\0"), base)
    return lp.mapping_slot(bytes.fromhex(nonce[2:]), inner), pointer, implementation


def _nodes(v, what):
    if not isinstance(v, list) or not v or len(v) > 64:
        raise ValueError("proof: %s is not a list of 1 to 64 nodes" % what)
    return [apc_block._hexbytes(x, what) for x in v]


def unpaid(payment, proof, final_block):
    pp = apc_verify.parse_payload(payment)
    acc, au = pp["accepted"], pp["auth"]
    if not isinstance(proof, dict) or set(proof) != KEYS or proof["format"] != FORMAT:
        raise ValueError("proof: not %s" % FORMAT)
    paths = {k: _nodes(proof[k], k) for k in ("account", "nonce", "implementation")}
    header, facts = proof["block_header"], {"network": acc["network"], "asset": acc["asset"], "nonce": au["nonce"], "valid_before": au["validBefore"]}
    try:
        signed, _ = apc_verify.check_signature(pp)
        if signed != "verified":
            raise Unknown("signature_%s" % signed)
        where = slots(acc["network"], acc["asset"], au["from"], au["nonce"])
        if where is None:
            raise Unknown("token_storage_not_measured")
        if (acc["domain_name"], acc["domain_version"]) != apc_assets.ASSETS[acc["network"], acc["asset"]][2:4]:
            raise Unknown("signed_under_a_domain_that_is_not_the_token_s")
        if not isinstance(header, dict) or set(header) - set(apc_block.HEADER_BASE + apc_block.HEADER_OPT):
            raise ValueError("proof: block_header has a member that is not of a header")
        if apc_block.header_hash(header) != final_block:
            raise Unknown("the_header_is_not_the_final_block")
        root = lp.account(bytes.fromhex(header["stateRoot"][2:]), bytes.fromhex(acc["asset"][2:]), paths["account"])[2]
        if lp.storage(root, where[1], paths["implementation"]) != where[2]:
            raise Unknown("token_implementation_not_the_measured_one")
        word, time = lp.storage(root, where[0], paths["nonce"]), int(header["timestamp"], 16)
    except (Unknown, apc_block.BlockRefusal) as e:
        return dict(facts, outcome="could_not_be_checked", reason=str(e))
    facts["block"] = {"number": int(header["number"], 16), "hash": final_block, "timestamp": time}
    # FiatTokenV2 requires block.timestamp < validBefore, and no later block has an earlier time
    return dict(facts, outcome="used_or_cancelled" if word else "expired_unsettled" if time >= au["validBefore"] else "open")


def main(argv):
    import argparse
    p = argparse.ArgumentParser(prog="apc_unpaid.py", allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("payment")
    p.add_argument("--proof", required=True, action="append")
    p.add_argument("--final-block", required=True, action="append")
    try:
        a = p.parse_args(argv[1:])
    except SystemExit as e:
        return 64 if e.code else 0
    try:
        if len(a.proof) > 1 or len(a.final_block) > 1:
            raise ValueError("an option is given twice")
        final = "0x" + apc_block._hexbytes(a.final_block[0], "--final-block", 32).hex()
        payment, proof = (apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8")) for f in (a.payment, a.proof[0]))
        out = unpaid(payment, proof, final)
    except (OSError, ValueError, apc_verify.Refusal, apc_block.BlockRefusal) as e:
        print("apc_unpaid: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `used_or_cancelled`
        print("apc_unpaid: nothing decided, an error of this program: %r" % e, file=sys.stderr)
        return 70
    print(json.dumps(out, sort_keys=True))
    return {"expired_unsettled": 0, "used_or_cancelled": 1}.get(out["outcome"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
