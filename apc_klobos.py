"""apc_klobos.py: one x402 payment under a mandate of the form Phi Klobos 0.1, tied to it by the EIP-3009 nonce (SPEC 32.41).

  python3 apc_klobos.py [--asked NODE]... [--statement FILE]... [--state FILE]... EVIDENCE.json BUNDLE.json      offline
  python3 apc_klobos.py state RPC_URL SOURCE EVIDENCE.json BUNDLE.json > FILE                                     asks one node, read-only

EVIDENCE.json: what the payer keeps: `format` apc-klobos-evidence/1, `mandate`, `mandateSignature`, `request`, `offer`, `salt`.
--statement: what one node says of the payer's account and token since the mandate began (apc_statement.py asks it); --state: what one node says of
the revocation (the second form above). At least two nodes for each. --asked: the name of each node you asked, also of one that did not answer.
Three answers, each `holds`, `fails` or `unverified` with its reasons: `mandate`, was the payment made under this mandate; `limits`, did it stay inside, alone and
with what the account paid before; `not_revoked`, was the mandate not revoked when it was paid. `also`: beside a `fails`, what is missing, and each
file that cannot be used (of another account, token, mandate or payment, or whose movements do not give its balance): it is left out, and never ends in `holds` (SPEC 32.64).
Exit 0: all hold. Exit 1: one fails. Exit 2: none fails, one is unverified. Exit 64: usage or a file outside its grammar. Exit 70: an error of
this program, nothing decided. The files of the nodes carry no signature: ask the nodes yourself."""
import hashlib
import json
import re
import sys

import apc_siglib
apc_siglib.guard("apc_klobos", __name__ == "__main__")  # SPEC 32.12 (f): without the signature library one line, exit 64, no traceback
import apc_arguments  # noqa: E402
import apc_assets  # noqa: E402
import apc_report  # noqa: E402
import apc_spend  # noqa: E402
import apc_statement  # noqa: E402
import apc_verify  # noqa: E402

EVIDENCE, STATE = "apc-klobos-evidence/1", "apc-revocation-state/1"
LIMIT = {"token": "address", "maxPerPayment": 256, "cumulativeCap": 256}
SCOPE = {"method": str, "origin": str, "pathPrefix": str}
MANDATE = {"chainId": 256, "principal": "address", "payer": "address", "payerDedicated": bool, "assets": [LIMIT], "payees": ["address"], "scopes": [SCOPE],
           "capWindowSeconds": 64, "validAfter": 64, "validBefore": 64, "revocationRegistry": "address", "revocationNonce": 256}
REQUEST = {"domain": str, "method": str, "url": str, "bodyHash": "hash", "headers": list}
STATE_KEYS = {"format": str, "source": str, "network": str, "registry": "address", "principal": "address", "nonce": 256, "transaction": "0xhash", "revoked_before": None, "revoked_in_block": None}
FORMS = {"address": re.compile(r"0x[0-9a-fA-F]{40}\Z"), "hash": apc_report.HEX32, "0xhash": re.compile(r"0x[0-9a-f]{64}\Z"), "signature": re.compile(r"0x[0-9a-f]{130}\Z")}
NUMBER = re.compile(r"(0|[1-9][0-9]{0,77})\Z")
LIMIT_T = "AssetLimit(address token,uint256 maxPerPayment,uint256 cumulativeCap)"
SCOPE_T = "ResourceScope(string method,string origin,string pathPrefix)"
MANDATE_T = ("X402Mandate(address principal,address payer,bool payerDedicated,AssetLimit[] assets,address[] payees,ResourceScope[] scopes,uint64 capWindowSeconds,uint64 validAfter,"
             "uint64 validBefore,address revocationRegistry,uint256 revocationNonce)" + LIMIT_T + SCOPE_T)
K = apc_verify.keccak256
USED, CANCELED = ("0x" + K(b"Authorization%s(address,bytes32)" % x).hex() for x in (b"Used", b"Canceled"))


def closed(v, form, path):
    """v has the form, at every level, or ValueError."""
    if isinstance(form, dict):
        if not isinstance(v, dict) or set(v) != set(form):
            raise ValueError("%s: not exactly the members %s" % (path, ", ".join(form)))
        for k in form:
            closed(v[k], form[k], path + "." + k)
    elif isinstance(form, list):
        if not isinstance(v, list):
            raise ValueError(path + ": not a list")
        for i, x in enumerate(v):
            closed(x, form[0], "%s[%d]" % (path, i))
    elif not (v is None or type(v) is bool if form is None else isinstance(v, str) and NUMBER.match(v) and int(v) < 1 << form if type(form) is int
              else isinstance(v, str) and FORMS[form].match(v) if isinstance(form, str) else type(v) is form):
        raise ValueError(path + ": not in its form")


def read_evidence(e):
    closed(e, {"format": str, "mandate": MANDATE, "mandateSignature": "signature", "request": REQUEST, "offer": dict if isinstance(e, dict) and isinstance(e.get("offer"), dict) else type(None), "salt": "0xhash"}, "evidence")
    tokens = [x["token"].lower() for x in e["mandate"]["assets"]]
    if e["format"] != EVIDENCE or len(set(tokens)) != len(tokens):
        raise ValueError("evidence: not %s, or a token named twice" % EVIDENCE)
    return e


def _word(v):
    return (int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v)).to_bytes(32, "big")


def mandate_digest(m):
    """The EIP-712 digest, name PhiKlobos.X402Mandate, version 0.1."""
    text, of = lambda s: K(s.encode("utf-8")), lambda xs: K(b"".join(xs))
    domain = of((text("EIP712Domain(string name,string version,uint256 chainId)"), text("PhiKlobos.X402Mandate"), text("0.1"), _word(m["chainId"])))
    body = of((text(MANDATE_T), _word(m["principal"]), _word(m["payer"]), _word(m["payerDedicated"]),
               of(of((text(LIMIT_T), *(_word(x[k]) for k in LIMIT))) for x in m["assets"]), of(_word(x) for x in m["payees"]),
               of(of((text(SCOPE_T), *(text(x[k]) for k in SCOPE))) for x in m["scopes"]),
               *(_word(m[k]) for k in ("capWindowSeconds", "validAfter", "validBefore", "revocationRegistry", "revocationNonce"))))
    return K(b"\x19\x01" + domain + body)


def nonce_of(e, accepted):
    sha = lambda v: hashlib.sha256(apc_report.canonical(v)).digest()
    commitment = {"domain": "pk:x402:mandate-commitment:v1", "mandateDigest": mandate_digest(e["mandate"]).hex(), "mandateSignature": e["mandateSignature"][2:], "accepted": accepted, "offer": e["offer"], "salt": e["salt"][2:]}
    return "0x" + hashlib.sha256(b"x402:exact:evm:request-nonce:v1" + sha(e["request"]) + sha(commitment)).hexdigest()


def _signed(m, signature):
    raw = bytes.fromhex(signature[2:])
    try:
        key = apc_verify.recover_public_key(mandate_digest(m), int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64] - 27)
    except ValueError:
        key = None
    return key is not None and apc_verify.public_key_to_address(key, K).lower() == m["principal"].lower()


def _payment(doc):
    """What the bundle shows to have been paid, None when it does not."""
    if not isinstance(doc, dict) or doc.get("bundle_version") not in ("apc-0.2", "apc-0.3"):
        raise ValueError("bundle: not apc-0.2 or apc-0.3")
    rep = apc_verify.verify_bundle(doc)
    if set(rep["failed"]) - {"K1", "K2"} or not rep["checks"]["L2.sig"].startswith("verified") or any(rep["checks"].get(k) != "verified" for k in ("T1", "C1", "C2", "C3")):
        return None
    au, acc = doc["payment_payload"]["payload"]["authorization"], doc["payment_payload"]["accepted"]
    return {"network": acc["network"], "asset": acc["asset"].lower(), "payer": au["from"].lower(), "payee": au["to"].lower(), "units": int(au["value"]), "nonce": au["nonce"].lower(),
            "transaction": doc["settlement"]["transaction"].lower(), "index": apc_spend._index(doc), "accepted": acc}


def _asked(files, asked):
    """What is missing for a word that everything holds (SPEC 32.36)."""
    given = {f["source"] for f in files}
    if not asked:
        return ["the_nodes_asked_are_not_declared"]
    return ["a_node_not_declared:" + s for s in sorted(given - set(asked))] + ["a_node_asked_gives_no_file:" + s for s in sorted(set(asked) - given)]


def _said(fails, open_, **more):
    """One answer; beside a `fails`, `also` has what is missing or cannot be used (SPEC 32.64 (d))."""
    return dict(more, answer="fails" if fails else "unverified" if open_ else "holds", reasons=fails or open_, also=open_ if fails else [])


def _limits(m, p, statements, asked):
    limit = next((x for x in m["assets"] if x["token"].lower() == p["asset"]), None)
    fails = [why for why, wrong in (("another_network", p["network"] != "eip155:" + m["chainId"]), ("another_payer", p["payer"] != m["payer"].lower()), ("token_not_in_the_mandate", limit is None),
                                    ("payee_not_in_the_mandate", m["payees"] and p["payee"] not in [x.lower() for x in m["payees"]]),
                                    ("over_the_limit_of_a_payment", limit is not None and p["units"] > int(limit["maxPerPayment"]))) if wrong]
    start, said, open_, unusable, given, statements = int(m["validAfter"]), [], [], [], statements, []
    for d in given:
        place, moves = apc_spend._read(d, {(p["network"], p["payer"], p["asset"])})
        if place is None:
            unusable.append(moves)
            continue
        statements.append(apc_spend.plainer(d) if d["format"] == apc_spend.FORMAT3 else d)      # the nonce is not used here (SPEC 32.68 (f))
        said.append({t.lower(): x[:3] for t, x in moves.items()})
    own = [p["transaction"] + ("#%s" % p["index"] if d["format"] != apc_spend.FORMAT else "") for d in statements]      # SPEC 32.55
    rows = [s.get(n) for s, n in zip(said, own)]
    few = len({d["source"] for d in statements}) < 2
    shown = not few and all(x == rows[0] for x in rows) and rows[0] is not None and rows[0][1] == -p["units"] and rows[0][2:] in ((), (p["payee"],))
    if shown and not start <= rows[0][0] < int(m["validBefore"]):
        fails.append("outside_the_time_of_the_mandate")
    for why, there in (("payer_not_dedicated", not m["payerDedicated"]), ("needs_the_statements_of_two_nodes", few),
                       ("the_nodes_disagree", any(dict(d, source=0) != dict(statements[0], source=0) for d in statements)), ("a_statement_starts_after_the_mandate", any(d["from_time"] > start for d in statements)),
                       ("the_statement_does_not_show_the_payment", not few and not shown), ("a_window_of_the_cap_is_not_read", m["capWindowSeconds"] != "0")):
        if there:
            open_.append(why)
    total = None
    if set(open_) <= {"a_statement_starts_after_the_mandate"} and limit is not None:
        out = [(t, -c) for tx, (t, c, *_) in said[0].items() if c < 0 and t >= start and tx != own[0]]
        total = p["units"] + sum(c for t, c in out if t < rows[0][0])
        if total > int(limit["cumulativeCap"]):
            fails.append("over_the_cumulative_cap")
        elif total + sum(c for t, c in out if t == rows[0][0]) > int(limit["cumulativeCap"]):
            open_.append("payments_of_the_same_second")
        if open_[:1] == ["a_statement_starts_after_the_mandate"] and "over_the_cumulative_cap" not in fails:
            total = None        # a part of it, that shows nothing
    open_ += [why for why, there in (("scopes_not_read", m["scopes"]), ("an_empty_list_of_payees_is_not_described", not m["payees"])) if there] + _asked(statements, asked)
    return _said(fails, unusable + open_, total=total)


def _not_revoked(m, p, states, asked):
    registry, unusable, given, states = m["revocationRegistry"].lower(), [], states, []
    for s in given:
        closed(s, STATE_KEYS, "state")
        if s["format"] != STATE or not s["source"]:
            raise ValueError("state: not %s" % STATE)
        if (s["network"], s["registry"].lower(), s["principal"].lower(), s["nonce"], s["transaction"]) != (p["network"], registry, m["principal"].lower(), m["revocationNonce"], p["transaction"]):
            unusable.append("a_state_is_of_another_mandate_or_payment")
            continue
        states.append(s)
    words = {True if True in x else None if None in x else False for x in ((s["revoked_before"], s["revoked_in_block"]) for s in states)}
    why = "the_mandate_names_no_registry" if int(registry, 16) == 0 else "registry_not_read" if (p["network"], registry) not in apc_assets.ASSETS \
        else "needs_the_state_from_two_nodes" if len({s["source"] for s in states}) < 2 else "the_nodes_disagree" if len(words) > 1 else "the_state_was_not_read" if words == {None} else None
    if why is None and words == {True}:
        return _said(["revoked_before_the_payment"], unusable + _asked(states, asked))
    return _said([], unusable + ([why] if why else _asked(states, asked)))


def answer(evidence, bundle, statements=(), states=(), asked=()):
    e, p = read_evidence(evidence), _payment(bundle)
    m = e["mandate"]
    open_ = "the_payment_is_not_shown" if p is None else "the_form_of_an_offer_is_not_described" if e["offer"] is not None else None
    if open_:
        return {k: _said([], [open_]) for k in ("mandate", "limits", "not_revoked")}
    acc = p["accepted"]
    wrong = [why for why, there in (("the_nonce_is_not_of_this_mandate", nonce_of(e, acc) != p["nonce"]), ("not_signed_by_the_principal", not _signed(m, e["mandateSignature"])),
                                    ("accepted_is_not_what_was_paid", (acc["payTo"].lower(), int(acc["amount"])) != (p["payee"], p["units"]))) if there]
    if wrong:
        return dict({k: _said([], ["the_mandate_is_not_of_this_payment"]) for k in ("limits", "not_revoked")}, mandate=_said(wrong, []))
    return {"mandate": _said([], []), "limits": _limits(m, p, statements, asked), "not_revoked": _not_revoked(m, p, states, asked)}


def ask(url, source, evidence, bundle):
    """What one node says of the revocation, before the payment and in its block (SPEC 32.41 (d))."""
    m, p, rpc = read_evidence(evidence)["mandate"], _payment(bundle), apc_statement.rpc
    if p is None:
        raise ValueError("the bundle does not show the payment")
    who, nonce = "0x" + _word(m["principal"]).hex(), "0x" + _word(m["revocationNonce"]).hex()
    if int(rpc(url, "eth_chainId", []), 16) != int(p["network"].split(":")[1]):
        raise ValueError("the node is of another network")
    receipt = rpc(url, "eth_getTransactionReceipt", [p["transaction"]])
    if receipt is None or int(receipt["blockNumber"], 16) > int(rpc(url, "eth_getBlockByNumber", ["finalized", False])["number"], 16):
        raise ValueError("the node does not hold the payment in a final block")
    n, paid = int(receipt["blockNumber"], 16), [int(x["logIndex"], 16) for x in receipt["logs"] if [t.lower() for t in x["topics"]] == [USED, "0x" + _word(p["payer"]).hex(), p["nonce"]]]
    if len(paid) != 1:
        raise ValueError("the node does not show the authorization of the payment once")

    def said(read):         # a node may have dropped its old states: null, never `not revoked`
        try:
            return read()
        except (SystemExit, KeyError, TypeError, ValueError):
            return None
    before = said(lambda: {0: False, 1: True}[int(rpc(url, "eth_call", [{"to": m["revocationRegistry"], "data": "0xe94a0102" + who[2:] + nonce[2:]}, hex(n - 1)], 2), 16)])
    inside = said(lambda: any(int(x["logIndex"], 16) < paid[0] for ev in (USED, CANCELED)
                              for x in rpc(url, "eth_getLogs", [{"address": m["revocationRegistry"], "topics": [ev, who, nonce], "fromBlock": hex(n), "toBlock": hex(n)}], 2)))
    return {"format": STATE, "source": source, "network": p["network"], "registry": m["revocationRegistry"].lower(), "principal": m["principal"].lower(), "nonce": m["revocationNonce"],
            "transaction": p["transaction"], "revoked_before": before, "revoked_in_block": inside}


def main(argv):
    if apc_arguments.refused("apc_klobos", argv[1:]):
        return 64
    a, opt = argv[1:], {"--asked": [], "--statement": [], "--state": []}
    if a in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    try:
        read = lambda f: apc_verify.strict_json(apc_verify.read_bundle_bytes(f).decode("utf-8"))
        while len(a) > 1 and a[0] in opt:
            opt[a[0]].append(a[1])
            a = a[2:]
        asking = a[:1] == ["state"] and not any(opt.values())
        if len(a) != (5 if asking else 2) or "" in a or any(x.startswith("--") for x in a) or "" in opt["--asked"] or len(set(opt["--asked"])) != len(opt["--asked"]):
            raise ValueError("usage: apc_klobos.py [--asked NODE] [--statement FILE] [--state FILE] EVIDENCE.json BUNDLE.json (--help)")
        if asking:
            print(json.dumps(ask(a[1], a[2], read(a[3]), read(a[4])), indent=1, sort_keys=True))
            return 0
        out = answer(read(a[0]), read(a[1]), [read(f) for f in opt["--statement"]], [read(f) for f in opt["--state"]], opt["--asked"])
    except (OSError, ValueError, apc_verify.Refusal, apc_report.Bad, apc_spend.Open) as e:
        print("apc_klobos: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads as a `fails`
        print("apc_klobos: nothing decided, an error of this program: %r" % e, file=sys.stderr)
        return 70
    print(json.dumps(out, sort_keys=True))
    said = {x["answer"] for x in out.values()}
    return 1 if "fails" in said else 2 if "unverified" in said else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
