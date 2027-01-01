"""apc_bank.py: the payments of one AP2 mandate that leave no chain, bank transfers and cards, against what a bank or a payment processor
wrote of them (SPEC 32.50). Offline.

  python3 apc_bank.py --user-key JWK.json [--statement CAMT.xml] [--response BODY.json SIGNATURE.txt --bank-key JWK.json --bank-iss ISS --bank-tan TAN]
                      [--receipt RECEIPT.jwt --receipt-key JWK.json] [--budget-unit major|minor] [--status-key JWK.json] [--status-max-age SECONDS]
                      MANDATE.json ...

MANDATE.json: the `mandate` member of a bundle (SPEC 31), one for each closed mandate, all of one open mandate.
--statement: ISO 20022 camt.053.001.08 or camt.054.001.08. It carries no signature that this program knows: what it says is `stated_not_signed`, never exit 0.
--response: the body of a domestic payment of Open Banking UK 4.0.1, its exact bytes, and the value of its x-jws-signature header (PS256). The key, its
`kid`, the `iss` and the `tan` are yours to give: whoever gives them to you decides who the bank is.
--receipt: a signed AP2 Payment Receipt. It has no amount and no currency: a card payment is never established by it alone.
Exit 0: `payment_within_the_mandate`, every payment signed by the bank as settled. Exit 1: `mandate_exceeded`, a breach that a document shows, also when another proof is missing;
`breaches` says for each whether the document is signed. Exit 2: `not_established`, with the reason. Exit 64: usage. Exit 70: an error of this program, nothing decided.
`notices` says what changes no answer, as a mandate without an expiry. `mandate_exceeded` compares documents: it is no judgment of law.
No account, name, card number or free text of a document is ever printed, in an error either."""
import collections
import datetime
import hashlib
import json
import re
import sys
import time
import xml.parsers.expat

import apc_siglib
apc_siglib.guard("apc_bank", __name__ == "__main__")  # SPEC 32.12 (f)
import apc_arguments  # noqa: E402
import apc_ap2  # noqa: E402
import apc_guard  # noqa: E402
import apc_mandate  # noqa: E402
import apc_spend  # noqa: E402
import apc_verify  # noqa: E402

MAX_DEPTH, MAX_ELEMENTS = 32, 1000000
NS = "urn:iso:std:iso:20022:tech:xsd:camt.%s.001.08"
SCHEMA_LOCATION = "http://www.w3.org/2001/XMLSchema-instance schemaLocation"
KINDS = {"053": ("BkToCstmrStmt", "Stmt", "StmtPgntn", "AddtlStmtInf"), "054": ("BkToCstmrDbtCdtNtfctn", "Ntfctn", "NtfctnPgntn", "AddtlNtfctnInf")}
SIGNED, STATED, RECEIPT, NONE = "signed_by_the_bank", "stated_not_signed", "signed_receipt_without_an_amount", "not_established"
# SPEC 32.50 (d): the names of a grammar. A dict: read, and closed. TEXT: read as text. SKIP: known, not read, named in `not_read`. A `*` after the name: more than one
TEXT, SKIP = "text", "skip"


def _skip(names):
    return dict.fromkeys(names.split(), SKIP)


_AMT = {"@Ccy": TEXT}
_DATE = {"Dt": TEXT, "DtTm": TEXT}
_ACCT = dict(_skip("Tp Ccy Nm Prxy Ownr Svcr"), Id={"IBAN": TEXT, "Othr": SKIP})
_TX = dict(_skip("Avlbty* BkTxCd Intrst RltdAgts LclInstrm Purp RltdRmtInf* RmtInf RltdDts RltdPric RltdQties* FinInstrmId Tax CorpActn SfkpgAcct CshDpst* CardTx AddtlTxInf"),
           Refs=dict(_skip("MsgId PmtInfId InstrId UETR TxId MndtId ChqNb ClrSysRef AcctOwnrTxId AcctSvcrTxId MktInfrstrctrTxId PrcgId Prtry*"), EndToEndId=TEXT, AcctSvcrRef=TEXT),
           Amt=_AMT, CdtDbtInd=TEXT, AmtDtls=dict(_skip("TxAmt CntrValAmt AnncdPstngAmt PrtryAmt*"), InstdAmt={"Amt": _AMT, "CcyXchg": SKIP}), Chrgs=SKIP,
           RltdPties=dict(_skip("InitgPty Dbtr DbtrAcct UltmtDbtr Cdtr UltmtCdtr TradgPty Prtry*"), CdtrAcct=_ACCT), RtrInf=SKIP)
_NTRY = dict(_skip("NtryRef Avlbty* BkTxCd ComssnWvrInd AddtlInfInd AmtDtls TechInptChanl Intrst CardTx AddtlNtryInf ValDt"), Amt=_AMT, CdtDbtInd=TEXT, RvslInd=TEXT,
             Sts={"Cd": TEXT}, BookgDt=_DATE, AcctSvcrRef=TEXT, Chrgs=SKIP, **{"NtryDtls*": {"Btch": SKIP, "TxDtls*": _TX}})


def _grammar(kind):
    top, one, pages, more = KINDS[kind]
    part = dict(_skip("ElctrncSeqNb RptgSeq LglSeqNb CreDtTm CpyDplctInd RptgSrc RltdAcct Intrst* TxsSummry " + more), Id=SKIP, FrToDt={"FrDtTm": TEXT, "ToDtTm": TEXT}, Acct=_ACCT,
                **{pages: {"PgNb": TEXT, "LastPgInd": TEXT}, "Ntry*": _NTRY})
    if kind == "053":
        part["Bal*"] = dict(_skip("CdtLine* Dt Avlbty*"), Tp={"CdOrPrtry": {"Cd": TEXT, "Prtry": SKIP}, "SubTp": SKIP}, Amt=_AMT, CdtDbtInd=TEXT)
    return {"Document": {top: {"GrpHdr": SKIP, one + "*": part}}}


# SPEC 32.50 (e): OBWriteDomesticResponse5 of the 4.0.1 file, additionalProperties false at each of these levels. A `!`: required
_OB_AMOUNT, _OB_ACCOUNT = {"Amount!": TEXT, "Currency!": TEXT}, {"SchemeName!": TEXT, "Identification!": TEXT, "Name": SKIP, "SecondaryIdentification": SKIP, "Proxy": SKIP}
OB_BODY = {"Data!": dict(_skip("ConsentId! StatusReason ExpectedExecutionDateTime ExpectedSettlementDateTime Refund Charges MultiAuthorisation Debtor"),
                         **{"DomesticPaymentId!": TEXT, "CreationDateTime!": TEXT, "Status!": TEXT, "StatusUpdateDateTime!": TEXT, "Initiation!": dict(
                             _skip("InstructionIdentification! LocalInstrument CreditorAgent CreditorPostalAddress UltimateCreditor UltimateDebtor RegulatoryReporting RemittanceInformation SupplementaryData"),
                             **{"EndToEndIdentification!": TEXT, "InstructedAmount!": _OB_AMOUNT, "DebtorAccount": _OB_ACCOUNT, "CreditorAccount!": _OB_ACCOUNT})}),
           "Links": SKIP, "Meta": SKIP}
OB = "http://openbanking.org.uk/"
OB_CRIT = [OB + "iat", OB + "iss", OB + "tan"]
OB_STATUS = dict({s: "accepted_not_settled" for s in ("RCVD", "PDNG", "ACTC", "PATC", "ACCP", "ACFC", "ACSP", "ACWC", "ACWP", "BLCK")}, ACSC="settled", ACCC="settled", RJCT="refused")
UK_IBAN, UK_ACCOUNT = re.compile(r"GB[0-9]{2}[A-Z]{4}([0-9]{14})\Z"), re.compile(r"[0-9]{14}\Z")
IBAN = re.compile(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\Z")
PAYTO = re.compile(r"payto://iban/(?:[A-Z0-9]{8}(?:[A-Z0-9]{3})?/)?([A-Z]{2}[0-9]{2}[A-Z0-9]{11,30})\Z")
AMOUNT = re.compile(r"(0|[1-9][0-9]{0,17})(?:\.([0-9]{1,5}))?\Z")
WHEN = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?)?(Z|[+-][0-9]{2}:[0-9]{2})?\Z")
DAY = 86400
BREACHES = ("paid_after_the_revocation", "paid_before_the_mandate", "paid_after_the_mandate", "another_payee", "another_payer_account", "another_currency", "amount_over_the_mandate", "a_term_of_the_mandate_is_broken",
            "paid_twice", "used_more_than_once", "max_occurrences", "budget")
DOES_NOT_SHOW = ("what was asked for and what was delivered: only the payments are read",
                 "that no other payment was made under the mandate: only the documents given are read",
                 "who holds the keys given: that a key is the bank's, or the processor's, is the word of who gave it",
                 "that a payment outside the mandate was not authorised in law, or who has to bear it: `mandate_exceeded` compares documents, and nothing else",
                 "that the payer passed a strong customer authentication: no document read here says it")
NOT_SIGNED = "that the bank wrote the statement: the file carries no signature that this program reads, and whoever gave it can have changed it"


class Refused(Exception):
    """A document outside its grammar: args[0] is a code, never a text of the document."""


# ------------------------------------------------------------------ amounts, dates, accounts
def money(text, currency):
    """An amount in minor units, exactly; no float, no rounding, no sign, no exponent."""
    m = AMOUNT.match(text)
    if currency not in apc_mandate.ISO4217_EXPONENT:
        raise Refused("currency_not_known")
    if m is None:
        raise Refused("amount_malformed")
    e, part = apc_mandate.ISO4217_EXPONENT[currency], m[2] or ""
    if part[e:].strip("0"):
        raise Refused("amount_finer_than_its_currency")
    return int(m[1]) * 10 ** e + int(part[:e].ljust(e, "0") or 0)


def when(text, exact=False):
    """(earliest, latest) Unix time of an ISO date or date-time: a date is a whole day, and one without its zone is of any zone, -12:00 to +14:00."""
    m = WHEN.match(text)
    if m is None or (exact and not (m[4] and m[7])):
        raise Refused("date_malformed")
    try:
        t = int(datetime.datetime(int(m[1]), int(m[2]), int(m[3]), int(m[4] or 0), int(m[5] or 0), int(m[6] or 0), tzinfo=datetime.timezone.utc).timestamp())
    except ValueError:
        raise Refused("date_malformed") from None
    end = t if m[4] else t + DAY - 1
    if m[7] is None:
        return t - 14 * 3600, end + 12 * 3600
    h, mi = (0, 0) if m[7] == "Z" else (int(m[7][1:3]), int(m[7][4:]))
    if h > 14 or mi > 59:
        raise Refused("date_malformed")
    off = (h * 3600 + mi * 60) * (-1 if m[7][0] == "-" else 1)
    return t - off, end - off


def payto(v):
    """The IBAN of an RFC 8905 payto://iban/ URI, None of anything else."""
    m = PAYTO.match(v) if isinstance(v, str) else None
    return m and m[1]


def uk(v):
    """The sort code and the account number, 14 digits, of a sound IBAN of the United Kingdom or of an account written so; None of any other."""
    m = UK_IBAN.match(v)
    if m and int("".join(str(int(c, 36)) for c in v[4:] + v[:4])) % 97 == 1:
        return m[1]
    return v if UK_ACCOUNT.match(v) else None


def apart(a, b):
    """An empty text where two accounts are the same, `is_another` where they are certainly not, else why that cannot be told (SPEC 32.50 (c))."""
    if a == b:
        return ""
    x, y, domestic = uk(a), uk(b), a.isdigit() or b.isdigit()
    if x is None or y is None:
        return "cannot_be_compared" if domestic else "is_another"
    if x[6:] != y[6:]:
        return "is_another"
    return "has_another_sort_code" if x != y else "" if domestic else "cannot_be_compared"


# ------------------------------------------------------------------ XML, closed
def read_xml(raw):
    """(kind, tree) of one camt document. A node: {"": text, "@Ccy": value, name: [nodes]}. No DTD, no entity, no processing instruction, UTF-8, one namespace."""
    p, stack, count, skipped, kind = xml.parsers.expat.ParserCreate("utf-8", " "), [], [0], set(), []

    def refuse(code):
        def handler(*_):
            raise Refused(code)
        return handler

    def declared(version, encoding, _alone):
        if version != "1.0":
            raise Refused("xml_malformed")
        if encoding is not None and encoding.upper() != "UTF-8":
            raise Refused("xml_not_utf_8")

    def ascii_only(*names):
        if not all((n or "").rpartition(" ")[2].isascii() for n in names):      # no name of ISO 20022 is outside ASCII; which others XML allows depends on its edition
            raise Refused("xml_malformed")

    def instruction(target, _data):
        ascii_only(target)
        raise Refused("xml_processing_instruction")

    def start(name, attrs):
        ascii_only(name, *attrs)
        count[0] += 1
        if len(stack) > MAX_DEPTH or count[0] > MAX_ELEMENTS:
            raise Refused("xml_too_deep_or_too_long")
        ns, _, tag = name.rpartition(" ")
        if not stack:
            kind.extend(k for k in KINDS if ns == NS % k)
            if not kind:
                raise Refused("namespace_not_known")
            stack.append(({}, _grammar(kind[0]), ""))
        elif ns != NS % kind[0]:
            raise Refused("namespace_not_known")
        node, form, path = stack[-1]
        if form == SKIP:
            stack.append(({}, SKIP, path))
            return
        many = isinstance(form, dict) and tag + "*" in form
        sub = form.get(tag + "*" if many else tag) if isinstance(form, dict) else None
        if sub is None:
            raise Refused("element_not_known:" + (path or "/"))
        if tag in node and not many:
            raise Refused("element_twice:%s/%s" % (path, tag))
        if not stack[1:]:
            attrs.pop(SCHEMA_LOCATION, None)      # where a schema can be found: said by many banks' files, and never followed
        path = path + "/" + tag
        if sub == SKIP:
            skipped.add(path)
        elif set(attrs) != ({"Ccy"} if sub is _AMT else set()):
            raise Refused("attribute_not_known:" + path)
        new = dict({"": ""}, **{"@" + k: v for k, v in attrs.items()}) if sub != SKIP else {}
        node.setdefault(tag, []).append(new)
        stack.append((new, sub, path))

    def end(_name):
        node, form, path = stack.pop()
        if isinstance(form, dict) and form is not _AMT and node[""].strip(" \t\r\n"):
            raise Refused("text_not_expected:" + path)

    def text(s):
        if stack[-1][1] != SKIP:
            stack[-1][0][""] += s
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler, p.XmlDeclHandler = start, end, text, declared
    p.StartDoctypeDeclHandler = p.EntityDeclHandler = p.ExternalEntityRefHandler = p.SkippedEntityHandler = refuse("xml_dtd_or_entity")
    p.StartNamespaceDeclHandler = lambda prefix, _uri: ascii_only(prefix)
    p.ProcessingInstructionHandler = instruction
    p.buffer_text = True
    if len(raw) > apc_verify.MAX_BUNDLE_BYTES:
        raise Refused("xml_too_deep_or_too_long")
    try:
        if "\0" in raw.decode("utf-8"):      # expat reads UTF-16 by its first bytes, whatever encoding it is told
            raise Refused("xml_not_utf_8")
        p.Parse(raw, True)
    except UnicodeDecodeError:
        raise Refused("xml_not_utf_8") from None
    except xml.parsers.expat.ExpatError:
        raise Refused("xml_malformed") from None
    return kind[0], stack[0][0], sorted(skipped)


def _get(node, *path):
    """The node at `path`, None when an element of it is absent."""
    for name in path:
        node = (node.get(name) or [None])[0]
        if node is None:
            return None
    return node


def _need(node, *path):
    n = _get(node, *path)
    if n is None:
        raise Refused("element_missing:" + "/".join(path))
    return n


def _word(node, words, what):
    if node[""] not in words:
        raise Refused("code_not_known:" + what)
    return node[""]


def _amount(node):
    return money(node[""], node["@Ccy"]), node["@Ccy"]


def _iban(node):
    if node is None or _get(node, "IBAN") is None:
        return None
    v = _get(node, "IBAN")[""].upper()
    if not IBAN.match(v):
        raise Refused("iban_malformed")
    return v


def _dated(node):
    if node is None or (_get(node, "Dt") is None) == (_get(node, "DtTm") is None):
        raise Refused("date_malformed")
    return when((_get(node, "Dt") or _get(node, "DtTm"))[""], False)


def read_statement(raw):
    """{"moves", "gaps", "not_read"}: every movement of the account that one document states (SPEC 32.50 (d))."""
    kind, tree, not_read = read_xml(raw)
    top, one, pages, _ = KINDS[kind]
    parts = _need(tree, "Document", top).get(one) or []
    if not parts:
        raise Refused("element_missing:" + one)
    moves, gaps = [], []
    for part in parts:
        account, mine, total = _iban(_need(part, "Acct", "Id")), [], 0
        page = _get(part, pages)
        if page is not None and (_need(page, "PgNb")[""], _word(_need(page, "LastPgInd"), ("true", "false", "1", "0"), "LastPgInd")) not in (("1", "true"), ("1", "1")):
            gaps.append("a_document_is_a_part")
        for entry in part.get("Ntry", []):
            units, ccy = _amount(_need(entry, "Amt"))
            out = _word(_need(entry, "CdtDbtInd"), ("CRDT", "DBIT"), "CdtDbtInd") == "DBIT"
            back = entry.get("RvslInd") is not None and _word(_get(entry, "RvslInd"), ("true", "false", "1", "0"), "RvslInd") in ("true", "1")
            state = _word(_need(entry, "Sts", "Cd"), ("BOOK", "PDNG", "INFO", "FUTR"), "Sts")
            if state == "BOOK":
                total += -units if out else units
            booked = _dated(_get(entry, "BookgDt")) if entry.get("BookgDt") else None
            details = [t for d in entry.get("NtryDtls", []) for t in d.get("TxDtls", [])]
            sums, entry_ref = [], (_get(entry, "AcctSvcrRef") or {"": ""})[""]
            for n, t in enumerate(details or [{}]):
                own = _amount(_get(t, "Amt")) if t.get("Amt") else None
                if t.get("CdtDbtInd") and (_word(_get(t, "CdtDbtInd"), ("CRDT", "DBIT"), "CdtDbtInd") == "DBIT") != out:
                    raise Refused("a_detail_against_its_entry")
                sums.append(own)
                asked = _get(t, "AmtDtls", "InstdAmt")
                ref = (_get(t, "Refs", "AcctSvcrRef") or {"": ""})[""]
                e2e = (_get(t, "Refs", "EndToEndId") or {"": ""})[""]
                kind_of = "return" if not out and (back or t.get("RtrInf")) else "out" if out and not back and not t.get("RtrInf") else "in" if not out else "correction"
                mine.append({"kind": kind_of, "state": state, "booked": booked, "e2e": e2e, "ref": ref or (entry_ref and (entry_ref if len(details) < 2 else "%s\n%d" % (entry_ref, n))),
                             "units": units if len(details) < 2 else own and own[0], "ccy": ccy, "asked": None if asked is None else _amount(_need(asked, "Amt")),
                             "payer": account, "payee": _iban(_get(t, "RltdPties", "CdtrAcct", "Id")), "charges": bool(entry.get("Chrgs") or t.get("Chrgs")),
                             "doubt": "a_batch_without_amounts" if len(details) > 1 and own is None else None})
            if all(sums) and sums and (any(c != ccy for _, c in sums) or sum(u for u, _ in sums) != units):
                for m in mine[-len(sums):]:
                    m["doubt"] = "the_details_do_not_give_the_entry"
        if kind == "053":
            bal = {}
            for b in part.get("Bal", []):
                code = _get(b, "Tp", "CdOrPrtry", "Cd")
                if code is not None and code[""] in ("OPBD", "PRCD", "CLBD"):
                    u, c = _amount(_need(b, "Amt"))
                    bal.setdefault("CLBD" if code[""] == "CLBD" else "OPBD", set()).add((u if _word(_need(b, "CdtDbtInd"), ("CRDT", "DBIT"), "CdtDbtInd") == "CRDT" else -u, c))
            if len(bal) != 2 or any(len(v) != 1 for v in bal.values()):
                gaps.append("no_opening_and_closing_balance")
            elif not {m["ccy"] for m in mine} <= {c for v in bal.values() for _, c in v} or next(iter(bal["OPBD"]))[0] + total != next(iter(bal["CLBD"]))[0]:
                for m in mine:
                    m["doubt"] = "the_movements_do_not_give_the_balance"
                gaps.append("the_movements_do_not_give_the_balance")
        moves += mine
    refs = collections.Counter((m["payer"], m["ref"]) for m in moves)
    for m in moves:
        if m["ref"] and refs[m["payer"], m["ref"]] > 1:
            m["doubt"] = m["doubt"] or "one_bank_reference_on_two_movements"
    return {"moves": moves, "gaps": gaps, "not_read": not_read}


# ------------------------------------------------------------------ signed JSON, closed
def _json(raw, code):
    try:
        return apc_verify.strict_json(raw.decode("utf-8"))
    except (ValueError, apc_verify.Refusal):
        raise Refused(code) from None


def closed(v, form, path, not_read):
    if not isinstance(v, dict):
        raise Refused("member_malformed:" + path)
    names = {k.rstrip("!"): (k.endswith("!"), sub) for k, sub in form.items()}
    if set(v) - set(names):
        raise Refused("member_not_known:" + path)
    for k, (needed, sub) in names.items():
        if k not in v:
            if needed:
                raise Refused("member_missing:%s/%s" % (path, k))
        elif sub == TEXT and not isinstance(v[k], str):
            raise Refused("member_malformed:%s/%s" % (path, k))
        elif isinstance(sub, dict):
            closed(v[k], sub, path + "/" + k, not_read)
        elif sub == SKIP:
            not_read.append(path + "/" + k)


def read_response(body, header, key, iss, tan, now):
    """One payment as the bank signed it (SPEC 32.50 (e)): RFC 7515 appendix F, PS256, over the bytes given."""
    from cryptography.exceptions import InvalidSignature      # the pack of the mandate needs it too: no dependency of its own
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    if key is None or iss is None or tan is None:
        raise Refused("the_key_of_the_bank_is_not_given")
    m = re.fullmatch(r"([A-Za-z0-9_-]{1,8192})\.\.([A-Za-z0-9_-]{1,2048})", header)
    if m is None:
        raise Refused("signature_not_detached")
    try:
        head, sig = _json(apc_ap2.b64u_decode(m[1]), "signature_header_malformed"), apc_ap2.b64u_decode(m[2])
    except ValueError:
        raise Refused("signature_header_malformed") from None
    if not isinstance(head, dict) or set(head) - {"typ", "cty"} != {"alg", "kid", "crit", *OB_CRIT}:
        raise Refused("signature_header_not_known")
    crit = head["crit"]
    if not isinstance(crit, list) or len(crit) != 3 or any(c not in crit for c in OB_CRIT):
        raise Refused("signature_crit_not_known")
    if head["alg"] != "PS256" or head.get("typ", "JOSE") != "JOSE" or head.get("cty", "json") not in ("json", "application/json"):
        raise Refused("signature_header_not_known")
    if head["kid"] != key["kid"]:
        raise Refused("signed_with_another_key")
    if head[OB + "iss"] != iss or head[OB + "tan"] != tan:
        raise Refused("signed_for_another_issuer_or_trust_anchor")
    if type(head[OB + "iat"]) is not int or not 0 < head[OB + "iat"] <= now + apc_spend.CLOCK_TOLERANCE:
        raise Refused("signature_time_not_in_the_past")
    n = apc_ap2.b64u_decode(key["n"])
    if len(sig) != len(n):
        raise Refused("the_signature_does_not_verify")
    try:
        rsa.RSAPublicNumbers(65537, int.from_bytes(n, "big")).public_key().verify(sig, m[1].encode("ascii") + b"." + apc_ap2.b64u(body).encode("ascii"),
                                                                                    padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
    except (InvalidSignature, ValueError):
        raise Refused("the_signature_does_not_verify") from None
    doc = _json(body, "body_malformed")
    not_read = []
    closed(doc, OB_BODY, "", not_read)
    d = doc["Data"]
    if d["Status"] not in OB_STATUS:
        raise Refused("code_not_known:Status")
    i, account = d["Initiation"], {}
    for who in ("DebtorAccount", "CreditorAccount"):
        a = i.get(who)
        form, bad = {"UK.OBIE.IBAN": (IBAN, "iban_malformed"), "UK.OBIE.SortCodeAccountNumber": (UK_ACCOUNT, "sort_code_account_malformed")}.get(a and a["SchemeName"], (None, None))
        account[who] = a["Identification"] if form else None
        if form and not form.match(account[who]):
            raise Refused(bad)
    created, updated = when(d["CreationDateTime"], True)[0], when(d["StatusUpdateDateTime"], True)[0]
    if created > updated or created > head[OB + "iat"] + apc_spend.CLOCK_TOLERANCE:
        raise Refused("the_times_do_not_agree")
    return {"id": d["DomesticPaymentId"], "e2e": i["EndToEndIdentification"], "state": OB_STATUS[d["Status"]], "units": money(i["InstructedAmount"]["Amount"], i["InstructedAmount"]["Currency"]),
            "ccy": i["InstructedAmount"]["Currency"], "payer": account["DebtorAccount"], "payee": account["CreditorAccount"], "created": created, "not_read": not_read}


def read_receipt(raw, key):
    """A signed AP2 Payment Receipt (payment_receipt.json at e1ea56d): {"reference", "payment", "success"}."""
    if key is None:
        raise Refused("the_key_of_the_receipt_is_not_given")
    try:
        head, claims, sig = raw.decode("ascii").strip(" \r\n").split(".")
        h, c = (_json(apc_ap2.b64u_decode(x), "receipt_malformed") for x in (head, claims))
        good = apc_ap2.es256_verify(apc_ap2._jwk_key(key, "receipt"), (head + "." + claims).encode("ascii"), apc_ap2.b64u_decode(sig))
    except ValueError:
        raise Refused("receipt_malformed") from None
    if not isinstance(h, dict) or h.get("alg") != "ES256" or set(h) - {"alg", "typ", "kid"}:
        raise Refused("receipt_header_not_known")
    if not good:
        raise Refused("the_signature_does_not_verify")
    if not isinstance(c, dict) or type(c.get("iat")) is not int or any(not isinstance(c.get(k), str) for k in ("iss", "reference", "payment_id")) or c.get("status") not in ("Success", "Error") \
            or any(not isinstance(c.get(k), str) or not c[k] for k in (("psp_confirmation_id", "network_confirmation_id") if c["status"] == "Success" else ("error", "error_description"))):
        raise Refused("receipt_outside_its_schema")
    if c["status"] == "Success" and ("error" in c or "error_description" in c):
        raise Refused("receipt_outside_its_schema")
    return {"reference": c["reference"], "payment": c["payment_id"], "success": c["status"] == "Success"}


# ------------------------------------------------------------------ the mandate
def read_mandate(member, user_key):
    """One closed mandate under its open one, or ValueError: MP1, MP2, MP3, MP5 of SPEC 31, without a payment on a chain."""
    try:
        apc_mandate.parse_member(member)
    except ValueError:
        raise ValueError("a mandate is not the member of SPEC 31: exactly `profile`, `pack` and `chain`") from None
    mod, _, why = apc_mandate._load()
    if mod is None:
        raise ValueError(why)
    was, apc_mandate.STATUS_APART[0] = apc_mandate.STATUS_APART[0], True      # the status is judged here, by the reader's key
    try:
        res, _, rep = apc_mandate.check(member, {"nonce": None, "value": None, "to": None, "from": None}, {"network": None, "asset": None}, None)      # MP4 and MP6 are of a chain: not read
    finally:
        apc_mandate.STATUS_APART[0] = was
    bad = next((res[k] for k in ("MP1", "MP2") if res[k] != "verified"), None)
    if bad:
        raise ValueError("a mandate does not verify: " + bad)
    oc, okey, ident = apc_guard._hop(mod, member, rep["open"])
    cc, _, use = apc_guard._hop(mod, member, rep["closed"])
    if not apc_mandate._jwk_eq(okey, user_key):
        raise ValueError("an open mandate is not signed by the user's key")
    amount, out = apc_mandate._amount(cc.get("payment_amount")), [r for _, r in rep["constraints"]]
    gaps = sorted({"term:" + r.split(":", 1)[1] for r in out if r.startswith("not_evaluated") and r not in apc_guard.NEEDS_STATE})
    if amount is None or amount[0] < 0 or amount[1] not in apc_mandate.ISO4217_EXPONENT or res["MP6"] == "failed:malformed":
        raise ValueError("an amount or a time of a mandate cannot be read")
    if any("malformed" in r or "_schema:" in r for r in out):
        raise ValueError("a member of a mandate is malformed")      # nothing can be said to break a term that cannot be read
    if res["MP5"] not in ("verified", "not_evaluated:absent:no_restriction"):
        gaps.append("outside_a_restriction_or_not_shown_within")
    if res["MP6"] == "not_evaluated:undisclosed_terms":
        gaps.append("term:undisclosed_terms")
    if apc_spend._hides_an_instrument(mod, member, rep["open"]):
        gaps.append("the_mandate_can_name_an_account_not_shown")
    text, tid = member["chain"].encode("ascii"), cc.get("transaction_id")
    pi = cc["payment_instrument"] if isinstance(cc.get("payment_instrument"), dict) else {}
    return {"open": ident, "use": use, "terms": oc, "amount": amount[0], "currency": amount[1], "broken": any(r.startswith("failed") for r in out), "gaps": gaps, "stated": rep["stated"],
            "refs": {"AP2" + hashlib.sha256(text).hexdigest()[:28].upper()} | ({tid} if isinstance(tid, str) and 0 < len(tid) <= 35 and tid != "NOTPROVIDED" else set()),
            "reference": apc_ap2.sha_b64u(member["chain"].split("~~")[-1]), "payee": payto(pi.get("payee_address")), "payer": payto(pi.get("id")),
            "long": isinstance(tid, str) and 31 < len(tid) <= 35, "exp": rep["time"]["exp"], "nbf": rep["time"]["nbf"], "status": [(mod, member, ((rep["open"], ident), (rep["closed"], use)))]}


# ------------------------------------------------------------------ the comparison
def _against(m, f):
    """(breaches, gaps) of one payment `f`, as a document tells it, under the closed mandate `m`."""
    over, gaps, units, ccy = [], [], f["units"], f["ccy"]
    if ccy != m["currency"]:
        if f.get("asked") and f["asked"][1] == m["currency"]:
            (units, ccy), gaps = f["asked"], ["the_debit_is_in_another_currency"]
        elif f.get("asked") or "id" in f:
            over.append("another_currency")
        else:
            gaps.append("the_amount_is_in_another_currency")
    if ccy == m["currency"] and units != m["amount"]:
        if units < m["amount"]:
            gaps.append("amount_below_the_mandate")
        elif f.get("charges"):
            gaps.append("charges_can_be_in_the_amount")
        else:
            over.append("amount_over_the_mandate")
    for who, why in (("payee", "another_payee"), ("payer", "another_payer_account")):
        if m[who] is None:
            gaps.append("the_mandate_names_no_%s_account" % who)
        elif f[who] is None:
            gaps.append("the_%s_account_is_not_shown" % who)
        else:
            how = apart(m[who], f[who])
            if how == "is_another":
                over.append(why)
            elif how:
                gaps.append("the_%s_account_%s" % (who, how))
    return over, gaps, units if ccy == m["currency"] else None


def _undone(backs, amounts, currency):
    """How many payments the returns give back whole, the smallest first: a return of a part hides no payment (SPEC 32.50 (g))."""
    if None in amounts:      # shortcut: an amount in another currency is not set against a return, and each return counts for one payment; upgrade when both currencies are read
        return len(backs)
    left, n = sum(x["units"] for x in backs if x["ccy"] == currency), 0
    for u in sorted(amounts):
        if u > left or n == len(backs):
            break
        left, n = left - u, n + 1
    return n


def _merge(found, told):
    """The movements of one mandate, each once: `found` is [(document, movement)]. The bank's reference tells two documents of one movement from two movements."""
    by, bare = {}, {}
    for doc, x in found:
        (by.setdefault((x["payer"], x["ref"]), []) if x["ref"] else bare.setdefault(doc, [])).append(x)
    out = []
    for same in by.values():
        first = next((x for x in same if x["state"] == "BOOK"), same[0])
        if any(x[k] != first[k] and None not in (x[k], first[k]) for x in same for k in ("kind", "units", "ccy", "payee", "asked")):
            told.append("the_documents_disagree")
        else:
            out.append(dict(first, payee=next((x["payee"] for x in same if x["payee"]), None)))
    if bare:
        if len(bare) + bool(by) > 1:
            told.append("two_movements_cannot_be_told_apart")
        if not by:
            out += max(bare.values(), key=len)
    return out


def judge(mandates, statements=(), responses=(), receipts=(), refused=(), budget_unit=None, status_key=None, status_max_age=apc_guard.STATUS_MAX_AGE):
    """The answer of SPEC 32.50 (f) to (i), from what the readers above return."""
    head, gaps, rows, breaches = mandates[0], list(refused), [], {}
    if len({m["open"] for m in mandates}) > 1 or len({m["currency"] for m in mandates}) > 1:
        raise ValueError("the mandates given are not of one open mandate and one currency")
    if len({m["use"] for m in mandates}) < len(mandates):
        raise ValueError("a mandate is given twice")

    def breach(why, evidence):
        breaches[why] = evidence if breaches.get(why) != SIGNED else SIGNED
    owner = {}
    for m in mandates:
        for r in m["refs"]:
            owner.setdefault(r, []).append(m)
    tied, loose = {m["use"]: {"moves": [], "signed": {}, "receipts": {}} for m in mandates}, 0
    for n, s in enumerate(statements):
        gaps += s["gaps"]
        for x in s["moves"]:
            mine = owner.get(x["e2e"], []) if x["kind"] != "correction" else []
            if len(mine) == 1:
                tied[mine[0]["use"]]["moves"].append((n, x))
            elif mine:
                gaps.append("one_reference_two_mandates")
            elif x["kind"] == "out" and x["state"] != "INFO":
                loose += 1
    for x in responses:
        mine = owner.get(x["e2e"], [])
        if len(mine) == 1:
            tied[mine[0]["use"]]["signed"].setdefault(x["id"], []).append(x)
        else:
            gaps.append("one_reference_two_mandates" if mine else "a_response_is_of_no_mandate_given")
    for x in receipts:
        mine = [m for m in mandates if m["reference"] == x["reference"]]
        if mine:
            tied[mine[0]["use"]]["receipts"].setdefault(x["payment"], set()).add(x["success"])
        else:
            gaps.append("a_receipt_is_of_no_mandate_given")
    held = 0
    for m in sorted(mandates, key=lambda m: m["use"]):
        t, over, why = tied[m["use"]], set(), []

        def broke(names, evidence):
            over.update(names)
            for b in names:
                breach(b, evidence)
        moves = _merge(t["moves"], why)
        clear = [x for x in moves if not x["doubt"]]
        why += [x["doubt"] for x in moves if x["doubt"]]
        outs = [x for x in clear if x["kind"] == "out" and x["state"] == "BOOK"]
        backs = [x for x in clear if x["kind"] == "return" and x["state"] == "BOOK"]
        if any(x["kind"] == "in" for x in clear):
            why.append("a_credit_names_the_mandate")
        settled, waiting, refusals = [], [x for x in clear if x["kind"] == "out" and x["state"] != "BOOK"], 0
        for same in t["signed"].values():
            states = {x["state"] for x in same}
            if len({(x["units"], x["ccy"], x["payee"], x["payer"], x["created"], x["e2e"]) for x in same}) > 1 or {"settled", "refused"} <= states:
                why.append("the_documents_disagree")
            elif "settled" in states:
                settled.append(same[0])
            elif "refused" in states:
                refusals += 1
            else:
                waiting.append(same[0])
        facts = []
        for x in settled:
            o, g, units = _against(m, x)
            why += g
            broke(o, SIGNED)
            facts.append(units)
            late = m["exp"] is not None and x["created"] - m["exp"]
            early = m["nbf"] is not None and m["nbf"] - x["created"]
            for d, b in ((late, "paid_after_the_mandate"), (early, "paid_before_the_mandate")):
                if d is not False and d > apc_spend.CLOCK_TOLERANCE:
                    broke([b], SIGNED)
                elif d is not False and d > 0:
                    why.append("the_clocks_can_differ")
            _, revoked, stale = apc_spend._status(m, x["created"], status_key, status_max_age, apc_spend.CLOCK_TOLERANCE)
            broke(["paid_after_the_revocation"] * (revoked is not None), SIGNED)
            why += stale
        told = []
        for x in outs:
            o, g, units = _against(m, x)
            told.append((units, x["payee"]))
            how = {"units" for f in facts if units != f} | {apart(x[k], s[k]) for s in settled for k in ("payee", "payer") if None not in (x[k], s[k])} - {""}
            if how:
                why.append("the_documents_cannot_be_compared" if how == {"cannot_be_compared"} else "the_documents_disagree")          # the signed word is counted, not this one
                continue
            broke(o, STATED)
            if not settled:
                why += g
                if x["booked"] is None:
                    why.append("the_booking_is_not_dated")
                    continue
                if m["nbf"] is not None and x["booked"][1] < m["nbf"]:
                    broke(["paid_before_the_mandate"], STATED)
                if m["exp"] is not None and x["booked"][1] > m["exp"]:
                    why.append("the_order_is_not_shown_in_time")      # a bank books days after the order: no breach
                why += [w for w in apc_spend._status(m, x["booked"][1], status_key, status_max_age, 0)[2] or ()]
        if len(backs) and not outs and not settled:
            why.append("a_return_without_its_payment")
        good = [p for p, s in t["receipts"].items() if s == {True}]
        if any(len(s) > 1 for s in t["receipts"].values()) or (t["receipts"] and not good and (settled or outs)) or (refusals and (outs or good) and not settled):
            why.append("the_documents_disagree")
        count = max(len(settled), len(outs))
        proof = SIGNED if settled else STATED if outs else RECEIPT if good else NONE
        amounts = facts if len(settled) >= len(outs) else [u for u, _ in told]
        undone = _undone(backs, amounts, m["currency"])
        if len(settled) > 1:
            broke(["paid_twice"] * (len(settled) - undone > 1), SIGNED)
        elif count - undone > 1:
            broke(["paid_twice"], STATED)
        elif len(good) > 1:
            broke(["paid_twice"], RECEIPT)
        if count > 1 and count - undone <= 1:
            why.append("paid_again_after_a_return")
        elif count and backs:
            why.append("a_payment_came_back")
        if good and not count:
            why.append("the_receipt_has_no_amount")
        if (count or good) and m["broken"]:
            broke(["a_term_of_the_mandate_is_broken"], proof)
        paid = sum(u or 0 for u in amounts)
        net = max(0, paid - sum(x["units"] for x in backs if x["ccy"] == m["currency"]))
        state = "paid" if count else "receipt_only" if good else "accepted_not_settled" if waiting else "refused" if refusals or t["receipts"] else "not_shown"
        if waiting and not count or state == "not_shown":
            why.append("an_accepted_payment_is_not_settled" if waiting else "no_document_shows_the_payment")
        if state in ("receipt_only", "accepted_not_settled", "not_shown"):
            held += m["amount"]
        elif waiting:
            why.append("another_payment_can_still_be_settled")
        why += m["gaps"] * (state != "refused") + ["the_statement_is_not_signed"] * (proof == STATED)
        rows.append({"closed_mandate_sha256": m["use"], "state": state, "evidence": proof, "amount": m["amount"], "paid": paid, "net": net, "over": [b for b in BREACHES if b in over], "against_the_mandate": m["stated"],
                     "reasons": list(dict.fromkeys(why)), "live": bool(good) if not count else count > undone, "proof": proof})
        gaps += why
    # the open mandate as a whole
    cons = {t: [x for x in head["terms"]["constraints"] if x["type"] == "payment." + t] for t in ("budget", "agent_recurrence", "amount_range")}
    used, live = [r for r in rows if r["state"] in ("paid", "receipt_only")], [r for r in rows if r["live"]]
    weakest = next((e for e in (RECEIPT, STATED, SIGNED) if any(r["proof"] == e for r in live)), NONE)
    limits = [(1, "used_more_than_once")] if not cons["agent_recurrence"] else [(r["max_occurrences"], "max_occurrences") for r in cons["agent_recurrence"] if r.get("max_occurrences") is not None]
    for most, name in limits:
        if len(live) > most:
            breach(name, weakest)
        elif len(used) > most:
            gaps.append("over_unless_a_return_counts")
    total, net = sum(r["paid"] for r in rows), sum(r["net"] for r in rows)
    for b in cons["budget"]:
        readings, why = apc_mandate._budget_readings(b["max"], b["currency"])
        if readings is None:
            gaps.append(why)
            continue
        most = readings[-1] if budget_unit != "minor" else readings[0]
        if net > most:
            breach("budget", weakest)
        elif total > most:
            gaps.append("over_unless_a_return_counts")
        elif budget_unit is None and total > readings[0]:
            gaps.append("budget_unit_ambiguous")
    if cons["budget"] or cons["agent_recurrence"]:
        gaps.append("other_payments_of_the_mandate_are_not_shown")      # no document of a bank that is signed lists every movement
    if any(r["frequency"] != "ON_DEMAND" for r in cons["agent_recurrence"]) and len(used) > 1:
        gaps.append("the_frequency_is_not_checked")
    if "payment_amount" not in head["terms"] and not cons["amount_range"] and not cons["budget"]:
        gaps.append("mandate_without_an_amount_limit")
    if loose:
        gaps.append("movements_of_no_mandate_given")
    if not used:
        gaps.append("no_payment_is_shown")
    found, gaps = [b for b in BREACHES if b in breaches], list(dict.fromkeys(gaps))
    verdict = "mandate_exceeded" if found else "not_established" if gaps else "payment_within_the_mandate"
    said = found + gaps
    for r in rows:
        del r["live"], r["proof"]
    notices = ["a_transaction_id_is_longer_than_31_characters"] * any(m["long"] for m in mandates) + ["the_open_mandate_shows_no_expiry"] * (head["exp"] is None)
    return dict({"verdict": verdict, "also": said[1:], "breaches": [{"breach": b, "evidence": breaches[b]} for b in found], "by_payment": rows, "open_mandate_sha256": head["open"], "budget_unit": budget_unit or "not_given",
                 "currency": head["currency"], "total": total, "net": net, "held": held, "movements_of_no_mandate_given": loose, "notices": notices,
                 "not_read": sorted({p for s in (*statements, *responses) for p in s["not_read"]}), "does_not_show": list(DOES_NOT_SHOW) + [NOT_SIGNED] * bool(statements)}, **({"reason": said[0]} if said else {}))


def rsa_key(k):
    """--bank-key: an RSA public key of 2048 to 8192 bits as JWK, with its `kid`."""
    ok = isinstance(k, dict) and {"kty", "n", "e", "kid"} <= set(k) <= {"kty", "n", "e", "kid", "alg", "use", "key_ops"} and k["kty"] == "RSA" and k["e"] == "AQAB" and isinstance(k["kid"], str) and k["kid"] \
        and k.get("alg", "PS256") == "PS256" and k.get("use", "sig") == "sig"
    n = apc_ap2.b64u_decode(k["n"]) if ok else b""
    if not 256 <= len(n) <= 1024 or n[0] < 128 or not n[-1] & 1:
        raise ValueError("--bank-key: not an RSA public key for PS256 in JWK form, with its kid, of 2048 to 8192 bits")
    return k


def read_file(what, path):
    try:
        return apc_verify.read_bundle_bytes(path)
    except (OSError, ValueError, apc_verify.Refusal) as e:
        raise ValueError("%s: a file cannot be read (%s)" % (what, type(e).__name__)) from None


def read_json(what, path):
    try:
        return _json(read_file(what, path), "")
    except Refused:
        raise ValueError("%s: not JSON, or a member given twice" % what) from None


def documents(groups):
    """({kind: [what its reader returned]}, the refusals, the files) of [(kind, [paths], reader)]."""
    refused, got, files = [], {k: [] for k, _, _ in groups}, []
    for kind, given, reader in groups:
        for n, paths in enumerate(given, 1):
            raw = [read_file("--" + kind, f) for f in paths]
            digest = hashlib.sha256(raw[0]).hexdigest()
            if (kind, digest) in {(f["kind"], f["sha256"]) for f in files}:
                raise ValueError("--%s: a document is given twice" % kind)
            files.append({"kind": kind, "sha256": digest})
            try:
                got[kind].append(reader(*raw))
            except Refused as e:
                refused.append("refused:%s_%d:%s" % (kind, n, e))
    return got, refused, files


def of_a_bank(statements, responses, key, iss, tan, now):
    """The groups of `documents` for --statement and --response."""
    return [("statement", [(f,) for f in statements], read_statement),
            ("response", responses, lambda b, s: read_response(b, s.decode("latin-1").strip(" \r\n"), key, iss, tan, now))]


def main(argv):
    if apc_arguments.refused("apc_bank", argv[1:]):
        return 64
    import argparse
    p = argparse.ArgumentParser(prog="apc_bank.py", allow_abbrev=False, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mandates", nargs="+")
    p.add_argument("--statement", action="append", default=[])
    p.add_argument("--response", nargs=2, action="append", default=[], metavar=("BODY", "SIGNATURE"))
    p.add_argument("--receipt", action="append", default=[])
    for one in ("--user-key", "--bank-key", "--bank-iss", "--bank-tan", "--receipt-key", "--status-key"):
        p.add_argument(one, action="append", required=one == "--user-key")
    p.add_argument("--budget-unit", choices=("major", "minor"), action="append")
    p.add_argument("--status-max-age", type=apc_guard.seconds, action="append")
    try:
        a = p.parse_args(argv[1:])
    except SystemExit as e:
        return 64 if e.code else 0
    try:
        one = {}
        for k in ("user_key", "bank_key", "bank_iss", "bank_tan", "receipt_key", "status_key", "budget_unit", "status_max_age"):
            v = getattr(a, k) or [None]
            if len(v) > 1 or v[0] == "":
                raise ValueError("an option is given twice, or is empty")
            one[k] = v[0]
        keys = {k: None if one[k] is None else read_json("--" + k.replace("_", "-"), one[k]) for k in ("user_key", "bank_key", "receipt_key", "status_key")}
        for k in ("user_key", "receipt_key", "status_key"):
            if keys[k] is not None:
                try:
                    apc_ap2._jwk_key(keys[k], k)
                except apc_ap2.CryptoFail:
                    raise ValueError("--%s: not a P-256 public key in JWK form" % k.replace("_", "-")) from None
        if keys["bank_key"] is not None:
            rsa_key(keys["bank_key"])
        mandates = [read_mandate(read_json("MANDATE", f), keys["user_key"]) for f in a.mandates]
        got, refused, files = documents(of_a_bank(a.statement, a.response, keys["bank_key"], one["bank_iss"], one["bank_tan"], int(time.time()))
                                        + [("receipt", [(f,) for f in a.receipt], lambda b: read_receipt(b, keys["receipt_key"]))])
        out = judge(mandates, got["statement"], got["response"], got["receipt"], refused, one["budget_unit"], keys["status_key"],
                    apc_guard.STATUS_MAX_AGE if one["status_max_age"] is None else one["status_max_age"])
    except (ValueError, apc_verify.Refusal) as e:
        print("apc_bank: nothing decided: %s" % e, file=sys.stderr)
        return 64
    except Exception as e:      # Python's own exit for a traceback is 1, which here reads `mandate_exceeded`; the text of an error can hold an account
        print("apc_bank: nothing decided, an error of this program: %s" % type(e).__name__, file=sys.stderr)
        return 70
    print(json.dumps(dict(out, documents=files), sort_keys=True))
    return {"payment_within_the_mandate": 0, "mandate_exceeded": 1}.get(out["verdict"], 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
