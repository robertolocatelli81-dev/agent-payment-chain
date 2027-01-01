"""apc_nonce_proof.py RPC_URL PAYMENT.json OTHER_RPC_URL ... [--cancelled TRANSACTION] > PROOF.json: asks a node for what apc_unpaid.py checks offline
(apc-nonce-proof/1, SPEC 32.32). Read-only JSON-RPC. RPC_URL must answer eth_getProof; the others say if the block is final.
Few public nodes keep the proofs of a final block: where RPC_URL does not, the proof is taken at its latest block, and this program
waits until every node named holds that block final with the same hash (on Base about twenty minutes, on Ethereum about fifteen).
With --cancelled it writes apc-cancel-proof/1 instead (SPEC 32.58): the receipt of the transaction that cancelled the authorization; the hash is then for --cancel-block.
The hash is printed on standard error, for --final-block: it is the word of those nodes, so name nodes that you trust."""
import json
import re
import sys
import time

import apc_siglib
apc_siglib.guard("apc_nonce_proof", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_block  # noqa: E402
import apc_statement  # noqa: E402
import apc_unpaid  # noqa: E402
import apc_verify  # noqa: E402

WAIT = 3600         # seconds
FIELDS = apc_block.HEADER_BASE + apc_block.HEADER_OPT


def ask(url, payment, tag):
    pp = apc_verify.parse_payload(payment)
    acc, au = pp["accepted"], pp["auth"]
    where = apc_unpaid.slots(acc["network"], acc["asset"], au["from"], au["nonce"])
    if where is None:
        raise SystemExit("where %s on %s keeps its nonces is not measured" % (acc["asset"], acc["network"]))
    if int(apc_statement.rpc(url, "eth_chainId", []), 16) != acc["chain_id"]:
        raise SystemExit("the node is of another network")
    block = apc_statement.rpc(url, "eth_getBlockByNumber", [tag, False])
    got = apc_statement.rpc(url, "eth_getProof", [acc["asset"], ["0x%064x" % s for s in where[:2]], block["number"]])
    proof = {"format": apc_unpaid.FORMAT, "block_header": {k: block[k] for k in FIELDS if k in block}, "account": got["accountProof"],
             "nonce": got["storageProof"][0]["proof"], "implementation": got["storageProof"][1]["proof"]}
    return proof, block["hash"]


def ask_cancel(url, payment, transaction):
    pp = apc_verify.parse_payload(payment)
    acc, au = pp["accepted"], pp["auth"]
    if int(apc_statement.rpc(url, "eth_chainId", []), 16) != acc["chain_id"]:
        raise SystemExit("the node is of another network")
    receipt = apc_statement.rpc(url, "eth_getTransactionReceipt", [transaction])
    block, at = apc_statement.rpc(url, "eth_getBlockByNumber", [receipt["blockNumber"], False]), int(receipt["transactionIndex"], 16)
    pairs = [(apc_block.rlp(apc_block._int_bytes(i)), apc_block.encode_receipt(r, i)) for i, r in enumerate(apc_statement.rpc(url, "eth_getBlockReceipts", [receipt["blockNumber"]]))]
    proof = {"format": apc_unpaid.CANCEL, "block_header": {k: block[k] for k in FIELDS if k in block}, "transaction_index": at,
             "receipt_proof": ["0x" + x.hex() for x in apc_block.trie_proof(pairs, apc_block.rlp(apc_block._int_bytes(at)))]}
    try:
        apc_unpaid.cancelled(proof, block["hash"], acc["asset"], au["from"], au["nonce"])
    except apc_unpaid.Unknown as e:
        raise SystemExit("the proof does not hold: %s" % e) from None
    return proof, block["hash"]


def main(argv):
    if apc_arguments.refused("apc_nonce_proof", argv[1:]):
        return 64
    try:
        return _main(argv)
    except (KeyError, TypeError, IndexError) as e:      # a node that answers null, or leaves a member out: no traceback, nothing written
        print("apc_nonce_proof: a node did not answer what was asked: %r" % e, file=sys.stderr)
        return 64


def _main(argv):
    if len(argv) == 2 and argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    cancel = argv[-1] if argv[-2:-1] == ["--cancelled"] else None
    argv = argv if cancel is None else argv[:-2]
    if len(argv) < 4 or len(set(argv[1:])) != len(argv) - 1 or any(x.startswith("-") for x in argv[1:]) or cancel is not None and not re.fullmatch("0x[0-9a-fA-F]{64}", cancel):
        print(__doc__.split(":")[0], file=sys.stderr)
        return 64
    url, others = argv[1], argv[3:]
    try:
        payment = apc_verify.strict_json(apc_verify.read_bundle_bytes(argv[2]).decode("utf-8"))
        try:
            proof, final = ask_cancel(url, payment, cancel) if cancel else ask(url, payment, "finalized")
        except SystemExit as e:
            if cancel:
                raise
            print("not at the final block (%s): at the latest one, then waiting" % e, file=sys.stderr)
            proof, final = ask(url, payment, "latest")
        out = {"outcome": None} if cancel else apc_unpaid.unpaid(payment, proof, final)          # a wrong answer is found before the wait
    except (OSError, ValueError, apc_verify.Refusal, apc_block.BlockRefusal) as e:
        print("apc_nonce_proof: %s" % e, file=sys.stderr)
        return 64
    if out["outcome"] == "could_not_be_checked":
        raise SystemExit("the proof does not hold: %s" % out["reason"])
    number, until = proof["block_header"]["number"], time.time() + WAIT
    for node in [url] + others:
        while int(apc_statement.rpc(node, "eth_getBlockByNumber", ["finalized", False])["number"], 16) < int(number, 16):
            if time.time() > until:
                raise SystemExit("block %d is not final yet: ask again" % int(number, 16))
            time.sleep(30)
        if apc_statement.rpc(node, "eth_getBlockByNumber", [number, False])["hash"] != final:
            raise SystemExit("a node holds another block at %d" % int(number, 16))
    print("final block, as %d nodes hold it: %s" % (len(others) + 1, final), file=sys.stderr)
    print(json.dumps(proof, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
