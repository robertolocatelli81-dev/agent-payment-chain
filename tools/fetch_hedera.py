"""python3 tools/fetch_hedera.py MIRROR_NODE_URL TRANSACTION_ID ACCOUNT [ACCOUNT ...] > FILE: the members `chain_tx` and `payer_keys` of a bundle apc-0.26, as one mirror
node of Hedera tells them (SPEC 32.43). Read-only. ACCOUNT: each account that pays; its key is asked as it was at the consensus time."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from apc_statement import get  # noqa: E402

ROW = ("consensus_timestamp", "transaction_id", "name", "result", "memo_base64", "scheduled", "nonce", "charged_tx_fee")


def chain_tx(x):
    """The members of a mirror node's transaction that SPEC 32.43 (c) names."""
    out = {k: x[k] for k in ROW}
    out["memo_base64"] = out["memo_base64"] or ""
    for k in ("transfers", "staking_reward_transfers"):
        out[k] = [{"account": r["account"], "amount": r["amount"]} for r in x[k]]
    return dict(out, token_transfers=[{"token_id": r["token_id"], "account": r["account"], "amount": r["amount"]} for r in x["token_transfers"]])


def main(argv):
    if len(argv) < 4 or argv[2].count("@") + argv[2].count("-") not in (1, 2):
        print(__doc__, file=sys.stderr)
        return 64
    url, tid = argv[1], argv[2]
    if "@" in tid:
        who, when = tid.split("@")
        tid = who + "-" + when.replace(".", "-")
    found = [x for x in get(url, "/api/v1/transactions/" + tid)["transactions"] if not x["scheduled"] and not x["nonce"]]
    ok = [x for x in found if x["result"] == "SUCCESS"] or found[:1]          # one id can also have copies that failed as duplicates
    if len(ok) != 1:
        raise SystemExit("the node gives %d transactions of this id" % len(ok))
    keys = [{"account": a, "key": get(url, "/api/v1/accounts/%s?timestamp=%s&limit=1&transactions=false" % (a, ok[0]["consensus_timestamp"]))["key"]} for a in argv[3:]]
    print(json.dumps({"chain_tx": chain_tx(ok[0]), "payer_keys": keys}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
