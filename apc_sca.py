"""apc_sca.py: what a person authorised with a European Digital Identity Wallet, against the movement at the bank (SPEC 32.61). Offline.

  python3 apc_sca.py --presentation VP.txt --transaction-data DATA.txt --issuer-key JWK.json [--end-to-end-id REF] [--statement CAMT.xml]
                     [--response BODY.json SIGNATURE.txt --bank-key JWK.json --bank-iss ISS --bank-tan TAN]

--presentation: the attestation with its KB-JWT, as the wallet returned it (TS12 1.0.1 of the European Commission). --transaction-data: the base64url string of the
request, as it was sent. --issuer-key: the P-256 key of whoever issued the attestation, yours to know. --end-to-end-id: the reference of the payment at the bank,
when it is not the `transaction_id` that the user confirmed. --statement, --response: as in apc_bank.py; a statement is not signed, and never gives exit 0.
`amount`, `currency` and `payee` are three answers: `equal`, `differs`, `not_shown`. `recognition`: how the wallet says that it recognised the user; it never changes the verdict.
Exit 0: `as_authorised`, one payment that the bank signed as settled. Exit 1: `not_as_authorised`, which a document shows. Exit 2: `not_established`, with the reasons.
Exit 64: usage, or an authorisation that does not verify or is outside its form. Exit 70: an error of this program, nothing decided.
It compares documents: it is no judgment of law. No account, name, reference or identifier of a document is ever printed, in an error either."""
import hashlib
import json
import os
import re
import shutil
import sys
import time

import apc_siglib
apc_siglib.guard("apc_sca", __name__ == "__main__")  # SPEC 32.12 (f)
import apc_arguments  # noqa: E402
import apc_ap2  # noqa: E402
import apc_bank as ab  # noqa: E402
import apc_mandate  # noqa: E402
import apc_spend  # noqa: E402
from nucleo.files import private_tmpdir  # noqa: E402

URN = "urn:eudi:sca:"
BREACHES = ("another_amount", "another_currency", "another_payee", "paid_twice")
DOES_NOT_SHOW = ("who the person was: `recognition` is what the wallet signed, and no proof of it", "that the authorisation was asked by this merchant, or used once: `aud`, `nonce` and `jti` are not compared with anything",
                 "that the payment complies with a law", "that no other payment was made: only the documents given are read", "who holds the keys given")
METHODS = {"knowledge": ("pin_less_than_6_digits", "pin_6_or_more_digits", "passphrase_less_than_8_chars", "passphrase_8_to_11_chars", "passphrase_12_or_more_chars", "pattern", "other"),
           "possession": ("key_in_remote_wscd", "key_in_local_external_wscd", "key_in_local_internal_wscd", "key_in_local_native_wscd", "other"),
           "inherence": ("fingerprint_device", "fingerprint_external", "face_device", "face_external", "other")}


class Number(str):
    """The digits of a JSON number, as written: no float."""


# TS12 1.0.1, 4.3.1 and its JSON schema. `!`: required
PAYLOAD = {"transaction_id!": str, "date_time": str, "payee!": {"name!": str, "id!": str, "logo": str, "website": str}, "pisp": {"legal_name!": str, "brand_name!": str, "domain_name!": str}, "execution_date": str,
           "currency!": str, "amount!": Number, "amount_estimated": bool, "amount_earmarked": bool, "sct_inst": bool, "recurrence": dict}
DATA = {"type!": str, "credential_ids!": list, "transaction_data_hashes_alg": list, "payload!": PAYLOAD}


def _closed(v, form, path=""):
    if type(v) is not dict:
        raise ab.Refused("member_malformed:" + path)
    names = {k.rstrip("!"): (k.endswith("!"), t) for k, t in form.items()}
    if set(v) - set(names):
        raise ab.Refused("member_not_known:" + path)
    for k, (needed, t) in names.items():
        if k not in v:
            if needed:
                raise ab.Refused("member_missing:%s/%s" % (path, k))
        elif isinstance(t, dict):
            _closed(v[k], t, path + "/" + k)
        elif type(v[k]) is not t:
            raise ab.Refused("member_malformed:%s/%s" % (path, k))


def read_transaction(text):
    """What the user confirmed: {"units", "currency", "payee", "id", "estimated", "notices", "not_read"}."""
    try:
        raw = apc_ap2.b64u_decode(text)
    except ValueError:
        raise ab.Refused("not_base64url") from None
    ab._json(raw, "not_json")                                                                # strict: depth, a member twice, surrogates
    d = json.loads(raw.decode("utf-8"), parse_int=Number, parse_float=Number)
    if type(d) is dict and type(d.get("type")) is str and d["type"].startswith(URN) and d["type"] != URN + "payment:1":
        raise ab.Refused("not_a_payment")
    _closed(d, DATA)
    if any(not v or any(type(x) is not str or not x for x in v) for v in (d["credential_ids"], d.get("transaction_data_hashes_alg", ["sha-256"]))):
        raise ab.Refused("member_malformed:/credential_ids or /transaction_data_hashes_alg")
    p = d["payload"]
    if not 0 < len(p["transaction_id"]) <= 36:
        raise ab.Refused("member_malformed:/payload/transaction_id")
    if "recurrence" in p:
        raise ab.Refused("a_recurring_payment_is_not_read")
    who = p["payee"]["id"].replace(" ", "")
    return {"units": ab.money(p["amount"], p["currency"]), "currency": p["currency"], "payee": ab.payto(who) or (who if ab.IBAN.match(who) else None), "id": p["transaction_id"], "estimated": p.get("amount_estimated", False),
            "notices": ["the_type_is_not_a_name_of_ts12"] * (d["type"] != URN + "payment:1"),
            "not_read": sorted("/payload/" + k for k in p if k in ("date_time", "pisp", "execution_date", "amount_earmarked", "sct_inst")) + sorted("/payload/payee/" + k for k in p["payee"] if k != "id")}


def recognition(kb):
    amr = kb.get("amr")
    said = [next(iter(x.items())) for x in amr if type(x) is dict and len(x) == 1] if type(amr) is list else []
    if "amr" not in kb:
        result, said = "amr_absent", []
    elif not said or len(said) != len(amr) or any(type(m) is not str for _, m in said):
        result, said = "amr_malformed", []
    elif any(m not in METHODS.get(c, ()) for c, m in said):
        result, said = "amr_not_known", []
    else:
        result = "two_categories_or_more" if len({c for c, _ in said}) > 1 else "one_category"
    return {"stated_by": "the_wallet", "result": result, "methods": [{"category": c, "method": m} for c, m in said], "missing": [k for k in ("jti", "response_mode") if type(kb.get(k)) is not str or not kb[k]]}


def read_presentation(text, data, issuer_key):
    """The claims of the KB-JWT, once the attestation, the KB-JWT and its hash of `data` verify."""
    mod = apc_mandate._load()[0]
    if mod is None:
        raise ValueError("ap2-evidence-pack is not usable: " + apc_mandate.cause())
    try:
        with apc_mandate._numbers(False):
            kb = mod.parse_sd_jwt(text)["kb_jwt"]
        kb = kb and ab._json(mod._b64url_decode(kb.split(".")[1]), "")
    except (mod.Ap2EvidenceError, ab.Refused, IndexError):
        kb = None
    if type(kb) is not dict or type(kb.get("iat")) is not int:
        raise ValueError("--presentation: there is no KB-JWT that can be read")
    t = private_tmpdir("apc-sca-")
    try:
        path = os.path.join(t, "pack.json")
        with apc_mandate._numbers() as seen:        # SPEC 32.73 (e)
            mod.build_evidence([{"name": "sca", "sd_jwt": text}], path, keys={"sca": issuer_key}, accept_integral_floats=True)
            r = mod.verify_evidence(path, context={"at": kb["iat"]}, accept_integral_floats=True)
    except mod.Ap2EvidenceError:      # its text can hold a claim
        raise ValueError("--presentation: it does not verify under the key given") from None
    finally:
        shutil.rmtree(t, ignore_errors=True)
    if r["valid"] is not True or [(a.get("signature_ok"), (a.get("kb_jwt") or {}).get("verified")) for a in r["artifacts"]] != [(True, True)]:
        raise ValueError("--presentation: it does not verify under the key given")
    if seen["literals"]:
        raise ValueError("--presentation: it holds a number that ap2-evidence-pack does not read")
    hashes = kb.get("transaction_data_hashes")
    if kb.get("transaction_data_hashes_alg", "sha-256") != "sha-256" or type(hashes) is not list or apc_ap2.sha_b64u(data) not in hashes:
        raise ValueError("--transaction-data: the user did not sign for it")
    return kb


def _against(p, f):
    """({fact: answer}, reasons) of one payment `f`, as a document tells it."""
    units, ccy, why, out = f["units"], f["ccy"], [], {}
    if ccy != p["currency"] and f.get("asked") and f["asked"][1] == p["currency"]:
        (units, ccy), why = f["asked"], ["the_debit_is_in_another_currency"]
    out["currency"] = "equal" if ccy == p["currency"] else "differs" if f.get("asked") or "id" in f else "not_shown"
    if out["currency"] == "not_shown":
        why.append("the_amount_is_in_another_currency")
    out["amount"] = "not_shown" if ccy != p["currency"] else "equal" if units == p["units"] else "differs"
    for doubt, name in ((f.get("charges"), "charges_can_be_in_the_amount"), (p["estimated"], "the_amount_was_an_estimate")):
        if out["amount"] == "differs" and doubt:
            out["amount"] = "not_shown"
            why.append(name)
    if p["payee"] is None or f["payee"] is None:
        out["payee"] = "not_shown"
        why.append("the_authorised_payee_is_not_an_account" if p["payee"] is None else "the_payee_account_is_not_shown")
    else:
        how = ab.apart(p["payee"], f["payee"])
        out["payee"] = {"": "equal", "is_another": "differs"}.get(how, "not_shown")
        if out["payee"] == "not_shown":
            why.append("the_payee_account_" + how)
    return out, why


def judge(p, ref, statements=(), responses=(), refused=(), iat=0):
    """SPEC 32.61 (d) to (f). `ref`: the end-to-end reference of the payment, None when the user's own cannot be one."""
    why, breaches, seen, by = list(refused), {}, [], {}
    moves = []
    for n, s in enumerate(statements):
        why += s["gaps"]
        moves += [(n, x) for x in s["moves"] if x["e2e"] == ref and x["kind"] != "correction"]
    moves = ab._merge(moves, why)
    why += [x["doubt"] for x in moves if x["doubt"]]
    outs, backs, waiting = ([x for x in moves if not x["doubt"] and x["kind"] == k and (x["state"] == "BOOK") is b] for k, b in (("out", True), ("return", True), ("out", False)))
    early = [x for x in outs if x["booked"] is not None and x["booked"][1] + apc_spend.CLOCK_TOLERANCE < iat]
    if early:       # booked before the user confirmed: another payment under the same reference, and no breach of this one
        why.append("a_payment_before_the_authorisation_has_the_reference")
        outs = [x for x in outs if x not in early]
    if any(x["kind"] == "in" for x in moves):
        why.append("a_credit_has_the_reference")
    for x in responses:
        if x["e2e"] == ref:
            by.setdefault(x["id"], []).append(x)
        else:
            why.append("a_response_is_of_another_payment")
    settled, refusals = [], 0
    for same in by.values():
        states = {x["state"] for x in same}
        if len({(x["units"], x["ccy"], x["payee"], x["payer"], x["created"]) for x in same}) > 1 or {"settled", "refused"} <= states:
            why.append("the_documents_disagree")
        elif "settled" in states:
            settled.append(same[0])
        elif "refused" in states:
            refusals += 1
        else:
            waiting.append(same[0])
    before = [x for x in settled if x["created"] + apc_spend.CLOCK_TOLERANCE < iat]
    if before:      # created at the bank before the user confirmed: as a movement booked before (SPEC 32.61 (d)), another payment, never the one authorised
        why.append("a_payment_before_the_authorisation_has_the_reference")
        settled = [x for x in settled if x not in before]
    for evidence, found in ((ab.SIGNED, settled), (ab.STATED, outs)):
        for x in found:
            if evidence == ab.STATED and settled:              # the signed word is counted, not this one: it can only be contradicted
                if any(x[k] != s[k] for s in settled for k in ("units", "ccy")) or any(ab.apart(x["payee"], s["payee"]) == "is_another" for s in settled if None not in (x["payee"], s["payee"])):
                    why.append("the_documents_disagree")
                continue
            got, gaps = _against(p, x)
            seen.append(got)
            for k in ("amount", "currency", "payee"):
                if got[k] == "differs":
                    breaches.setdefault("another_" + k, evidence)
            why += gaps
            if evidence == ab.STATED and x["booked"] is None:
                why.append("the_booking_is_not_dated")
    most = settled if len(settled) >= len(outs) else outs
    undone = ab._undone(backs, [x["units"] if x["ccy"] == p["currency"] else None for x in most], p["currency"])     # a return of a part hides no second payment
    if len(most) - undone > 1:
        breaches["paid_twice"] = ab.SIGNED if len(settled) - undone > 1 else ab.STATED
    if backs:
        why.append("a_payment_came_back")
    if refusals and outs and not settled:
        why.append("the_documents_disagree")
    if outs and not settled:
        why.append("the_statement_is_not_signed")
    if waiting:
        why.append("another_payment_can_still_be_settled" if seen else "an_accepted_payment_is_not_settled")
    if not seen:
        why.append("the_reference_of_the_payment_is_not_given" if ref is None else "the_bank_refused_the_payment" if refusals else "no_document_shows_the_payment")
    answers = {k: next((a for a in ("differs", "not_shown", "equal") if any(s[k] == a for s in seen)), "not_shown") for k in ("amount", "currency", "payee")}
    why = list(dict.fromkeys(why))
    return dict(answers, verdict="not_as_authorised" if breaches else "not_established" if why else "as_authorised", reasons=why, breaches=[{"breach": b, "evidence": breaches[b]} for b in BREACHES if b in breaches],
                payments=max(len(settled), len(outs)), returned=len(backs), evidence=ab.SIGNED if settled else ab.STATED if outs else ab.NONE)


def main(argv):
    if apc_arguments.refused("apc_sca", argv[1:]):
        return 64
    import argparse
    p = argparse.ArgumentParser(prog="apc_sca.py", allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    once = ("presentation", "transaction_data", "issuer_key", "end_to_end_id", "bank_key", "bank_iss", "bank_tan")
    for k in once:
        p.add_argument("--" + k.replace("_", "-"), action="append", required=k in once[:3])
    p.add_argument("--statement", action="append", default=[])
    p.add_argument("--response", nargs=2, action="append", default=[], metavar=("BODY", "SIGNATURE"))
    try:
        a = p.parse_args(argv[1:])
    except SystemExit as e:
        return 64 if e.code else 0
    try:
        one = {k: getattr(a, k) or [None] for k in once}
        if any(len(v) > 1 or v[0] == "" for v in one.values()):
            raise ValueError("an option is given twice, or is empty")
        one = {k: v[0] for k, v in one.items()}
        ref = one["end_to_end_id"]
        if ref is not None and (not re.fullmatch("[!-~](?:[ -~]{0,33}[!-~])?", ref) or ref == "NOTPROVIDED"):
            raise ValueError("--end-to-end-id: 1 to 35 printable ASCII characters, and not NOTPROVIDED")
        key = ab.read_json("--issuer-key", one["issuer_key"])
        if not apc_mandate._p256(key):
            raise ValueError("--issuer-key: not a P-256 public key in JWK form")
        bank = None if one["bank_key"] is None else ab.rsa_key(ab.read_json("--bank-key", one["bank_key"]))
        data, text = (ab.read_file("--" + k.replace("_", "-"), one[k]).decode("latin-1").strip(" \r\n") for k in ("transaction_data", "presentation"))
        if not (data.isascii() and text.isascii()):
            raise ValueError("--presentation, --transaction-data: not ASCII")
        kb = read_presentation(text, data, key)
        try:
            paid = read_transaction(data)
        except ab.Refused as e:
            raise ValueError("--transaction-data: refused: %s" % e) from None
        own = paid["id"] if len(paid["id"]) <= 35 and paid["id"] != "NOTPROVIDED" else None
        got, refused, files = ab.documents(ab.of_a_bank(a.statement, a.response, bank, one["bank_iss"], one["bank_tan"], int(time.time())))
        out = judge(paid, ref or own, got["statement"], got["response"], refused, kb["iat"])
    except ValueError as e:
        print("apc_sca: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `not_as_authorised`; the text of an error can hold an account
        print("apc_sca: nothing decided, an error of this program: %s" % type(e).__name__, file=sys.stderr)
        return 70
    out.update(authorised={"units": paid["units"], "currency": paid["currency"], "estimated": paid["estimated"], "at": kb["iat"], "transaction_data_sha256": hashlib.sha256(data.encode("ascii")).hexdigest()},
               tied_by="the_reader" if ref else "the_transaction_id", recognition=recognition(kb), notices=paid["notices"], documents=files, does_not_show=list(DOES_NOT_SHOW),
               not_read=sorted({*paid["not_read"], *(x for s in (*got["statement"], *got["response"]) for x in s["not_read"])}))
    print(json.dumps(out, sort_keys=True))
    return {"as_authorised": 0, "not_as_authorised": 1}.get(out["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
