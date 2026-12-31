"""SPEC 32.41: a payment tied by its nonce to a mandate of the form Phi Klobos 0.1 (apc_klobos.py). Everything is made here with keys of this file: no chain
saw it. The four public payments of the author of the form are read by hand, not here: their addresses are of others."""
import contextlib
import copy
import hashlib
import io
import itertools
import json
import os
import random
import tempfile
import unittest
from unittest import mock

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from tools import synth_mandate_block as SB
import apc_klobos as kl

av, NET, USDC, EURC = kl.apc_verify, "eip155:8453", SB.USDC, "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"
PRINCIPAL, PAYER, PAYEE, SETTLER, OTHER = 0x1111, 0x2222, SB.addr(0x3333), 0x4444, 0x5555
START, END, WHEN = 1796900000, 1796990000, 1796950000
REGISTRY = "0x" + "0" * 40
CASES = int(os.environ.get("APC_KLOBOS_CASES", "4000"))


def second_digest(m):
    """EIP-712 read from the types alone, by a general encoder that shares nothing with the program."""
    types = {"X402Mandate": "address principal,address payer,bool payerDedicated,AssetLimit[] assets,address[] payees,ResourceScope[] scopes,uint64 capWindowSeconds,uint64 validAfter,uint64 validBefore,"
             "address revocationRegistry,uint256 revocationNonce", "AssetLimit": "address token,uint256 maxPerPayment,uint256 cumulativeCap", "ResourceScope": "string method,string origin,string pathPrefix",
             "EIP712Domain": "string name,string version,uint256 chainId"}
    fields = {k: [x.split(" ") for x in v.split(",")] for k, v in types.items()}

    def named(t, seen):
        for f, _ in fields[t]:
            f = f.replace("[]", "")
            if f in fields and f not in seen:
                seen.add(f)
                named(f, seen)
        return seen

    def value(t, v):
        if t.endswith("[]"):
            return av.keccak256(b"".join(value(t[:-2], x) for x in v))
        if t in fields:
            head = "".join("%s(%s)" % (x, types[x]) for x in [t] + sorted(named(t, set()) - {t}))
            return av.keccak256(av.keccak256(head.encode()) + b"".join(value(f, v[n]) for f, n in fields[t]))
        if t == "string":
            return av.keccak256(v.encode())
        return bytes.fromhex(v[2:]).rjust(32, b"\0") if t == "address" else int(v).to_bytes(32, "big")
    return av.keccak256(b"\x19\x01" + value("EIP712Domain", {"name": "PhiKlobos.X402Mandate", "version": "0.1", "chainId": m["chainId"]}) + value("X402Mandate", m))


def sign(m, key=PRINCIPAL):
    r, s, rec = SB.sig65(second_digest(m), key)
    return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([27 + rec]).hex()


def mandate(**kw):
    return dict({"chainId": "8453", "principal": SB.addr(PRINCIPAL), "payer": SB.addr(PAYER), "payerDedicated": True, "assets": [{"token": USDC, "maxPerPayment": "10000", "cumulativeCap": "30000"},
                {"token": EURC, "maxPerPayment": "5", "cumulativeCap": "5"}], "payees": [SB.addr(0x9999), PAYEE], "scopes": [], "capWindowSeconds": "0", "validAfter": str(START), "validBefore": str(END),
                 "revocationRegistry": USDC, "revocationNonce": str(2 ** 255 + 7)}, **kw)


def evidence(m, key=PRINCIPAL, **kw):
    return dict({"format": kl.EVIDENCE, "mandate": m, "mandateSignature": sign(m, key), "request": {"domain": "x402:exact:evm:request-commitment:http:1", "method": "GET", "url": "https://shop.example/a?b=\u00e9",
                 "bodyHash": hashlib.sha256(b"").hexdigest(), "headers": []}, "offer": None, "salt": "0x" + "5a" * 32}, **kw)


def paid(e, units=10000, payer=PAYER, to=PAYEE, accepted=None, nonce=None):
    """The payment of that evidence, in a block at WHEN; the nonce is written here from the words of the source."""
    pp = T.payload("x", units, to=to)
    pp["accepted"].update(accepted or {})
    jcs = lambda v: hashlib.sha256(json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).digest()
    commitment = jcs({"salt": e["salt"][2:], "offer": e["offer"], "accepted": pp["accepted"], "mandateSignature": e["mandateSignature"][2:], "mandateDigest": second_digest(e["mandate"]).hex(),
                      "domain": "pk:x402:mandate-commitment:v1"})
    pp["payload"]["authorization"]["nonce"] = nonce or "0x" + hashlib.sha256(b"x402:exact:evm:request-nonce:v1" + jcs(e["request"]) + commitment).hexdigest()
    return SB.settled(pp, payer, SETTLER, WHEN)


def statement(source, tx, rows=(), units=10000, when=WHEN, frm=START, to=WHEN + 60, payer=PAYER, asset=USDC):
    moves = [{"transaction": tx, "time": when, "change": -(units or 0)}] * (units is not None) + [{"transaction": "0x%064x" % i, "time": t, "change": c} for i, (t, c) in enumerate(rows)]
    return {"format": "apc-spend-statement/1", "source": source, "network": NET, "asset": asset, "account": SB.addr(payer), "from_time": frm, "to_time": to,
            "accounts": [{"address": SB.addr(payer), "opening": 10 ** 9, "closing": 10 ** 9 + sum(m["change"] for m in moves), "movements": moves}]}


def state(source, tx, m, before=False, inside=False):
    return {"format": kl.STATE, "source": source, "network": NET, "registry": m["revocationRegistry"], "principal": m["principal"], "nonce": m["revocationNonce"], "transaction": tx,
            "revoked_before": before, "revoked_in_block": inside}


class Klobos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = mandate()
        cls.e = evidence(cls.m)
        cls.doc = paid(cls.e)
        cls.tx = cls.doc["settlement"]["transaction"]

    def said(self, e=None, doc=None, sts=None, sta=None, asked=("a", "b")):
        e, doc = e or self.e, doc or self.doc
        tx = doc["settlement"]["transaction"]
        sts = [statement(n, tx) for n in "ab"] if sts is None else sts
        out = kl.answer(e, doc, sts, [state(n, tx, e["mandate"]) for n in "ab"] if sta is None else sta, asked)
        return {k: (v["answer"], v["reasons"]) for k, v in out.items()}

    def test_the_digest_against_a_second_encoder(self):
        r = random.Random(712)
        who = lambda: "0x" + "".join(r.choice("0123456789abcdefABCDEF") for _ in range(40))
        for _ in range(150):
            m = mandate(chainId=str(r.choice((1, 8453, 2 ** 256 - 1))), principal=who(), payer=who(), payerDedicated=r.random() < .5, payees=[who() for _ in range(r.randint(0, 3))],
                        assets=[{"token": who(), "maxPerPayment": str(r.getrandbits(256)), "cumulativeCap": str(r.getrandbits(9))} for _ in range(r.randint(0, 3))],
                        scopes=[{"method": r.choice(("GET", "")), "origin": "https://\u00e9.example", "pathPrefix": "/" * r.randint(0, 3)} for _ in range(r.randint(0, 2))],
                        capWindowSeconds=str(r.getrandbits(64)), revocationNonce=str(r.getrandbits(256)))
            self.assertEqual(kl.mandate_digest(m), second_digest(m))

    def test_a_payment_inside(self):
        self.assertEqual(self.said(), {k: ("holds", []) for k in ("mandate", "limits", "not_revoked")})
        upper = dict(self.m, principal="0x" + self.m["principal"][2:].upper(), revocationRegistry="0x" + USDC[2:].upper())           # letter case of an address says nothing
        self.assertEqual(self.said(dict(self.e, mandate=upper), sta=[state(n, self.tx, self.m) for n in "ab"]), self.said())
        big = lambda a: "0x" + a[2:].upper()
        loud = evidence(mandate(payer=big(self.m["payer"]), payees=[big(PAYEE)], assets=[dict(self.m["assets"][0], token=big(USDC))]))
        doc = paid(loud, accepted={"payTo": big(PAYEE)})
        sts = [dict(statement(n, big(doc["settlement"]["transaction"])), account=big(self.m["payer"]), asset=big(USDC)) for n in "ab"]
        self.assertEqual(self.said(loud, doc, sts=sts), self.said())

    def test_statements_by_event(self):
        """SPEC 32.55: the payment is the Transfer event that its bundle carries, and another one of its transaction is another payment."""
        i = int(self.doc["chain_tx"]["log_transfer"]["logIndex"], 16)

        def said(more=(), index=i, to=PAYEE, nonce=False, give=False):
            out = []
            for n in "ab":
                d = statement(n, self.tx)
                a = d["accounts"][0]
                a["movements"] = [dict(a["movements"][0], index=index, counterparty=to.lower())] + [{"transaction": self.tx, "index": k, "counterparty": "0x" + "77" * 20, "time": WHEN, "change": c} for k, c in more]
                a["closing"] = a["opening"] + sum(m["change"] for m in a["movements"])
                if nonce is not False:                                      # SPEC 32.68 (f)
                    a["movements"] = [dict(m, nonce=None if n else nonce) for n, m in enumerate(a["movements"])]
                out.append(dict(d, format="apc-spend-statement/%d" % (2 if nonce is False else 3)))
            return out if give else self.said(sts=out)
        self.assertEqual(said(), self.said())
        cap = int(self.m["assets"][0]["cumulativeCap"])
        self.assertEqual(said([(i + 5, -(cap - 10000))])["limits"], ("holds", []))
        self.assertEqual(said([(i + 5, -(cap - 10000) - 1)])["limits"], ("unverified", ["payments_of_the_same_second"]))
        for nonce in (None, "0x" + "ab" * 32):
            self.assertEqual(said(nonce=nonce), self.said())
        mine = lambda n, **kw: said(give=True, nonce=n, **kw)
        for one, two in itertools.permutations((False, None, "0x" + "ab" * 32, "0x" + "cd" * 32), 2):       # one node in format 2, or two that name another nonce: it is not used here
            self.assertEqual(self.said(sts=[mine(one)[0], mine(two)[1]]), self.said(), (one, two))
            self.assertEqual(self.said(sts=[mine(one)[0], mine(two, more=[(i + 5, -1)])[1]])["limits"], ("unverified", ["the_nodes_disagree"]))
        for kw in ({"index": i + 1}, {"to": "0x" + "77" * 20}, {"index": i + 1, "nonce": None}, {"to": "0x" + "77" * 20, "nonce": None}):
            self.assertEqual(said(**kw)["limits"], ("unverified", ["the_statement_does_not_show_the_payment"]))

    def test_not_of_this_mandate(self):
        no = {k: ("unverified", ["the_mandate_is_not_of_this_payment"]) for k in ("limits", "not_revoked")}
        N, S, A = "the_nonce_is_not_of_this_mandate", "not_signed_by_the_principal", "accepted_is_not_what_was_paid"
        raised = copy.deepcopy(self.e)
        raised["mandate"]["assets"][0]["maxPerPayment"] = "20000"           # the control of the source: the limit is raised afterwards
        other = evidence(self.m, OTHER)
        high = "0x" + self.e["mandateSignature"][2:-2]
        for e, doc, why in ((raised, None, [N, S]), (dict(self.e, salt="0x" + "5b" * 32), None, [N]), (dict(self.e, request=dict(self.e["request"], url="https://shop.example/")), None, [N]),
                            (dict(self.e, request=dict(self.e["request"], headers=["x"])), None, [N]), (other, paid(other), [S]), (evidence(raised["mandate"]), None, [N]),
                            (self.e, paid(self.e, nonce="0x" + "11" * 32), [N]), (self.e, paid(self.e, accepted={"amount": "9999"}), [A]), (self.e, paid(self.e, accepted={"payTo": SB.addr(OTHER)}), [A]),
                            (dict(self.e, mandateSignature=high + "00"), None, [N, S]), (dict(self.e, mandateSignature=high + "1d"), None, [N, S]), (dict(self.e, mandateSignature="0x" + "00" * 64 + "1b"), None, [N, S])):
            self.assertEqual(self.said(e, doc), dict(no, mandate=("fails", why)))

    def test_not_shown_and_not_described(self):
        chain = self.doc["chain_tx"]
        apart = dict({k: v for k, v in self.doc.items() if k != "inclusion"}, chain_tx=dict(chain, log_transfer=dict(chain["log_transfer"], logIndex="0x7")))        # the transfer is not the log after the authorization
        self.assertEqual(kl.apc_verify.verify_bundle(copy.deepcopy(apart))["checks"]["C3"][:13], "not_evaluated")
        for doc in (dict(self.doc, settlement=dict(self.doc["settlement"], success=False)), {k: v for k, v in self.doc.items() if k not in ("chain_tx", "inclusion")}, apart,
                    dict(self.doc, settlement=dict(self.doc["settlement"], payer=SB.addr(OTHER)))):
            self.assertEqual(self.said(doc=doc), {k: ("unverified", ["the_payment_is_not_shown"]) for k in ("mandate", "limits", "not_revoked")})
        e = dict(self.e, offer={"signature": "0x"})
        self.assertEqual(self.said(e, paid(e)), {k: ("unverified", ["the_form_of_an_offer_is_not_described"]) for k in ("mandate", "limits", "not_revoked")})
        self.assertEqual(self.said(e, dict(self.doc, settlement=dict(self.doc["settlement"], success=False)))["mandate"], ("unverified", ["the_payment_is_not_shown"]))

    def test_each_limit_alone_and_in_pairs(self):
        """Every pair of changes to the mandate, each a reason of its own: all the `fails` that hold, else all the `unverified`."""
        limit = self.m["assets"][0]
        change = {"another_payer": {"payer": SB.addr(OTHER)}, "token_not_in_the_mandate": {"assets": self.m["assets"][1:]}, "payee_not_in_the_mandate": {"payees": [SB.addr(OTHER)]},
                  "over_the_limit_of_a_payment": {"assets": [dict(limit, maxPerPayment="9999")]}, "another_network": {"chainId": "1"}, "outside_the_time_of_the_mandate": {"validBefore": str(WHEN)},
                  "over_the_cumulative_cap": {"assets": [dict(limit, cumulativeCap="9999")]}, "payer_not_dedicated": {"payerDedicated": False}, "a_window_of_the_cap_is_not_read": {"capWindowSeconds": "60"},
                  "scopes_not_read": {"scopes": [{"method": "GET", "origin": "https://shop.example", "pathPrefix": "/"}]}, "an_empty_list_of_payees_is_not_described": {"payees": []},
                  "a_statement_starts_after_the_mandate": {"validAfter": str(START - 1)}}
        names = ["another_network", "another_payer", "token_not_in_the_mandate", "payee_not_in_the_mandate", "over_the_limit_of_a_payment", "outside_the_time_of_the_mandate", "over_the_cumulative_cap"]
        soft = [k for k in change if k not in names]
        blocks_the_total = {"payer_not_dedicated", "a_window_of_the_cap_is_not_read"}         # a late start leaves a part of the total, here past the cap already (SPEC 32.64 (d))
        for a in change:
            for b in change:
                if set(change[a]) & set(change[b]) and a != b:
                    continue
                e = evidence(mandate(**change[a], **(change[b] if a != b else {})))
                both = {a, b}
                fails = [x for x in names if x in both and not (x == "over_the_cumulative_cap" and both & blocks_the_total)]
                got = self.said(e, paid(e))
                self.assertEqual(got["mandate"], ("holds", []))
                self.assertEqual((got["limits"][0], sorted(got["limits"][1])), ("fails", sorted(fails)) if fails else ("unverified", sorted(both & set(soft))), both)

    def test_the_total(self):
        tx = self.tx
        for rows, want in (([(START, -20000)], ("holds", [])), ([(START, -20001)], ("fails", ["over_the_cumulative_cap"])), ([(WHEN - 1, -10000), (WHEN - 2, -10001)], ("fails", ["over_the_cumulative_cap"])),
                           ([(START, 5), (WHEN - 1, 10 ** 6)], ("holds", [])), ([(WHEN + 1, -10 ** 6)], ("holds", [])), ([(WHEN, -20000)], ("holds", [])),
                           ([(WHEN, -20001)], ("unverified", ["payments_of_the_same_second"])), ([(WHEN, -20001), (START, -20001)], ("fails", ["over_the_cumulative_cap"]))):
            self.assertEqual(self.said(sts=[statement(n, tx, rows) for n in "ab"])["limits"], want, rows)
        old = [statement(n, tx, [(START - 1, -10 ** 6)], frm=START - 5) for n in "ab"]
        self.assertEqual(self.said(sts=old)["limits"], ("holds", []))
        self.assertEqual(kl.answer(self.e, self.doc, [statement(n, tx, [(START, -7)]) for n in "ab"], [], ["a", "b"])["limits"]["total"], 10007)
        edge = evidence(mandate(validAfter=str(WHEN), validBefore=str(WHEN + 1)))
        self.assertEqual(self.said(edge, paid(edge))["limits"], ("holds", []))

    def test_what_the_nodes_leave_open(self):
        tx, one, two = self.tx, statement("a", self.tx), statement("b", self.tx)
        few, no_tx, differ = "needs_the_statements_of_two_nodes", "the_statement_does_not_show_the_payment", "the_nodes_disagree"
        nd, silent = "the_nodes_asked_are_not_declared", "a_node_asked_gives_no_file:"
        for sts, asked, want in (([], (), [few, nd]), ([one], ("a", "b"), [few, silent + "b"]), ([one, one], ("a",), [few]), ([one, two], (), [nd]), ([one, two], ("a", "b", "c"), [silent + "c"]),
                                 ([one, two], ("a",), ["a_node_not_declared:b"]), ([one, statement("b", tx, units=None)], ("a", "b"), [differ, no_tx]), ([one, statement("b", tx, to=WHEN + 61)], ("a", "b"), [differ]),
                                 ([statement(n, tx, units=9999) for n in "ab"], ("a", "b"), [no_tx]), ([statement(n, tx, units=None) for n in "ab"], ("a", "b"), [no_tx]),
                                 ([statement(n, tx, frm=START + 1) for n in "ab"], ("a", "b"), ["a_statement_starts_after_the_mandate"])):
            self.assertEqual(self.said(sts=sts, asked=asked)["limits"], ("unverified", want))
        late = evidence(mandate(validBefore=str(WHEN)))                     # what is proven does not wait for the node that did not answer
        doc = paid(late)
        tx = doc["settlement"]["transaction"]
        self.assertEqual(self.said(late, doc, sts=[statement("a", tx)])["limits"], ("unverified", ["needs_the_statements_of_two_nodes", "a_node_asked_gives_no_file:b"]))       # one node's word on the time
        for asked in ((), ("a", "b", "c")):
            self.assertEqual(self.said(late, doc, asked=asked)["limits"], ("fails", ["outside_the_time_of_the_mandate"]))
            self.assertEqual(self.said(sts=[statement(n, self.tx, [(START, -20001)]) for n in "ab"], sta=[state(n, self.tx, self.m, True) for n in "ab"], asked=asked)["not_revoked"], ("fails", ["revoked_before_the_payment"]))
        with self.assertRaises(ValueError):
            self.said(sts=[dict(one, more=1), two])

    def test_a_file_that_cannot_be_used(self):
        """SPEC 32.64 (d): left out and named; it hides no `fails`, makes none, and never ends in `holds`."""
        broke = evidence(mandate(assets=[{"token": USDC, "maxPerPayment": "10000", "cumulativeCap": "9999"}]))
        for e, late in itertools.product((self.e, broke), (0, 1)):
            doc = paid(e)
            tx = doc["settlement"]["transaction"]
            one, begin = statement("c", tx, [(START, -10 ** 6)]), START + late
            other, unbalanced = "a_statement_is_of_another_account_or_token", dict(one, accounts=[dict(one["accounts"][0], closing=5)])
            for bad, why in ((statement("c", tx, [(START, -10 ** 6)], payer=OTHER), other), (statement("c", tx, [(START, -10 ** 6)], asset=EURC), other), (dict(one, network="eip155:1"), other),
                             (unbalanced, "the_movements_do_not_give_the_balance:" + SB.addr(PAYER))):
                for i, asked in itertools.product((0, 2), (("a", "b"), ("a", "b", "c"))):
                    sts = [statement(n, tx, frm=begin) for n in "ab"]
                    sts.insert(i, bad)
                    got = kl.answer(e, doc, sts, [state(n, tx, e["mandate"]) for n in "ab"], asked)["limits"]
                    missing = [why] + ["a_statement_starts_after_the_mandate"] * late + ["a_node_asked_gives_no_file:c"] * (len(asked) == 3)
                    want = ("fails", ["over_the_cumulative_cap"], missing, 10000) if e is broke else ("unverified", missing, [], None if late else 10000)
                    self.assertEqual((got["answer"], got["reasons"], got["also"], got["total"]), want)
        for revoked in (True, False):
            for k, v in (("network", "eip155:1"), ("registry", EURC), ("principal", SB.addr(OTHER)), ("nonce", "7"), ("transaction", "0x" + "ab" * 32)):
                bad = dict(state("c", self.tx, self.m, not revoked), **{k: v})
                for i in (0, 2):
                    sta = [state(n, self.tx, self.m, revoked) for n in "ab"]
                    sta.insert(i, bad)
                    got = kl.answer(self.e, self.doc, [statement(n, self.tx) for n in "ab"], sta, ("a", "b"))["not_revoked"]
                    why = "a_state_is_of_another_mandate_or_payment"
                    self.assertEqual((got["answer"], got["reasons"], got["also"]), ("fails", ["revoked_before_the_payment"], [why]) if revoked else ("unverified", [why], []))

    def test_every_state_of_the_revocation(self):
        """Two and three nodes, each with every pair of values, against the words of SPEC 32.41 (d)."""
        values = [(x, y) for x in (True, False, None) for y in (True, False, None)]
        for a in values:
            for b in values:
                for c in values + ["silent"]:
                    given = {"a": a, "b": b, **({} if c == "silent" else {"c": c})}
                    word = {k: "yes" if True in v else "unknown" if None in v else "no" for k, v in given.items()}
                    want = ("fails", ["revoked_before_the_payment"]) if set(word.values()) == {"yes"} else ("unverified", ["the_nodes_disagree"]) if len(set(word.values())) > 1 else \
                        ("unverified", ["the_state_was_not_read"]) if set(word.values()) == {"unknown"} else ("holds", []) if c != "silent" else ("unverified", ["a_node_asked_gives_no_file:c"])
                    self.assertEqual(self.said(sta=[state(k, self.tx, self.m, *v) for k, v in given.items()], asked=("a", "b", "c"))["not_revoked"], want, given)
        yes = state("a", self.tx, self.m, True)
        self.assertEqual(self.said(sta=[yes, yes])["not_revoked"], ("unverified", ["needs_the_state_from_two_nodes"]))
        self.assertEqual(self.said(sta=[state(n, self.tx, self.m) for n in "ab"], asked=())["not_revoked"], ("unverified", ["the_nodes_asked_are_not_declared"]))
        for registry, why in ((REGISTRY, "the_mandate_names_no_registry"), (SB.addr(OTHER), "registry_not_read"), (EURC, None)):
            e = evidence(mandate(revocationRegistry=registry))
            doc = paid(e)
            for before, want in ((False, "holds"), (True, "fails")):
                got = self.said(e, doc, sta=[state(n, doc["settlement"]["transaction"], e["mandate"], before) for n in "ab"])["not_revoked"]
                self.assertEqual(got, ("unverified", [why]) if why else (want, ["revoked_before_the_payment"] * before))
        good = state("a", self.tx, self.m)
        for k, v in (("format", "x"), ("source", ""), ("revoked_before", 0),
                     ("revoked_in_block", "false"), ("more", 1), ("nonce", 7), ("transaction", None)):
            with self.assertRaises(ValueError, msg=k):
                self.said(sta=[dict(good, **{k: v}), state("b", self.tx, self.m)])

    def test_generated_cases(self):
        """The limits and the revocation against the rule written again: what the account paid, second by second."""
        r = random.Random(3241)
        p = kl._payment(self.doc)
        seen = {}
        for _ in range(CASES):
            cap, dedicated = r.randint(9998, 10040), r.random() < .9
            m = mandate(assets=[{"token": USDC, "maxPerPayment": str(r.choice((9999, 10000, 10001))), "cumulativeCap": str(cap)}], payerDedicated=dedicated, validAfter=str(WHEN - r.randint(0, 4)), validBefore=str(WHEN + r.randint(0, 3)))
            begin, end = int(m["validAfter"]), int(m["validBefore"])
            rows = [(WHEN + r.randint(-6, 3), r.choice((-1, 1)) * r.randint(1, 20)) for _ in range(r.randint(0, 5))]
            frm, to = min([begin - r.choice((-1, 0, 0, 1))] + [t for t, _ in rows]) if r.random() < .8 else WHEN - 7, WHEN + 9
            if r.random() < .1:
                frm, rows = begin + 1, [x for x in rows if x[0] > begin]
            if frm > WHEN:
                frm = WHEN
            sts = [statement(n, self.tx, rows, frm=frm, to=to) for n in "ab"]
            out = [(t, -c) for t, c in rows if c < 0]
            before, same = sum(c for t, c in out if begin <= t < WHEN), sum(c for t, c in out if t == WHEN)
            full, asked = dedicated and frm <= begin, r.random() < .8
            seen_before = sum(c for t, c in out if max(begin, frm) <= t < WHEN)
            part = dedicated and not full and seen_before + 10000 > cap          # what was read is past the cap already (SPEC 32.64 (d))
            fails = int(m["assets"][0]["maxPerPayment"]) < 10000 or not WHEN < end or (full and before + 10000 > cap) or part
            unsure = not full or before + same + 10000 > cap or not asked
            got = kl._limits(m, p, sts, ["b", "a"] if asked else [])
            want = "fails" if fails else "unverified" if unsure else "holds"
            self.assertEqual((got["answer"], got["total"]), (want, (before if full else seen_before) + 10000 if full or part else None), (m, rows, frm))
            self.assertEqual(bool(got["reasons"]), want != "holds")
            seen[want] = seen.get(want, 0) + 1
        self.assertTrue(len(seen) == 3 and min(seen.values()) > CASES / 50, seen)

    def test_the_evidence_is_closed(self):
        """A member more, a member less and a wrong value at every place of the file."""
        def places(v, path=()):
            yield path, v
            for k, x in v.items() if isinstance(v, dict) else enumerate(v) if isinstance(v, list) else ():
                yield from places(x, path + (k,))
        full = evidence(mandate(scopes=[{"method": "GET", "origin": "https://shop.example", "pathPrefix": "/"}]))
        kl.read_evidence(full)
        n = 0
        for path, v in list(places(full)):
            bad = [None, 7, 1.5, "", "01", "-1", "+1", "\u0661", " 1", "0x", "0X" + "a" * 40, "0x" + "a" * 39, "1" * 79, str(2 ** 256), [], {}, [1], True, "A" * 64, "0x" + "A" * 64, "0x" + "a" * 64 + "\n"]
            if isinstance(v, dict):
                bad += [dict(v, more=1)] + [{x: y for x, y in v.items() if x != k} for k in v]
            for w in bad:
                free = path and (path[-1] in ("method", "origin", "pathPrefix", "url", "domain") and isinstance(w, str) or path == ("request", "headers") and isinstance(w, list) or path == ("offer",) and (w is None or isinstance(w, dict))
                                 or path[-1] in ("payees", "scopes", "assets") and w == [] or path[-1] == "payerDedicated" and w is True)
                if w == v or free:
                    continue
                doc = copy.deepcopy(full)
                if path:
                    at = doc
                    for k in path[:-1]:
                        at = at[k]
                    at[path[-1]] = w
                else:
                    doc = w
                n += 1
                with self.assertRaises(ValueError, msg=(path, w)):
                    kl.read_evidence(doc)
        self.assertGreater(n, 400)
        for k in ("capWindowSeconds", "validAfter", "validBefore"):
            with self.assertRaises(ValueError):
                kl.read_evidence(dict(self.e, mandate=mandate(**{k: str(2 ** 64)})))
            kl.read_evidence(dict(self.e, mandate=mandate(**{k: str(2 ** 64 - 1)})))
        with self.assertRaises(ValueError):
            kl.read_evidence(dict(self.e, mandate=mandate(assets=[self.m["assets"][0], dict(self.m["assets"][0], token="0x" + USDC[2:].upper())])))
        for doc in ({}, None, dict(self.doc, bundle_version="apc-0.1"), dict(self.doc, bundle_version="apc-0.5")):
            with self.assertRaises(ValueError):
                kl.answer(self.e, doc)

    def node(self, before=0, inside=(), n=0x3200000, final=0x3200001, chain=8453, logs=None, broken=()):
        nonce, who = "0x%064x" % int(self.m["revocationNonce"]), "0x" + self.m["principal"][2:].rjust(64, "0")
        used = dict(self.doc["chain_tx"]["log_authorization_used"], logIndex="0x5")

        def rpc(url, method, params, tries=8):
            if method in broken:
                raise SystemExit("no answer")
            if method == "eth_getLogs":
                (q,) = params
                self.assertEqual((q["address"], q["topics"][1:], q["fromBlock"], q["toBlock"]), (USDC, [who, nonce], hex(n), hex(n)))
                return [{"logIndex": hex(i)} for ev, i in inside if ev == q["topics"][0]]
            if method == "eth_call":
                self.assertEqual(params, [{"to": USDC, "data": "0xe94a0102" + who[2:] + nonce[2:]}, hex(n - 1)])
                return "0x%064x" % before
            return {"eth_chainId": hex(chain), "eth_getBlockByNumber": {"number": hex(final)}, "eth_getTransactionReceipt": None if n is None else {"blockNumber": hex(n), "logs": [used] if logs is None else logs}}[method]
        return rpc

    def test_what_one_node_is_asked(self):
        def ask(**kw):
            with mock.patch.object(kl.apc_statement, "rpc", self.node(**kw)):
                s = kl.ask("http://node", "n", self.e, self.doc)
            self.assertEqual(self.said(sta=[dict(s, source=x) for x in "ab"])["not_revoked"][0], {True: "fails", False: "holds", None: "unverified"}[True if True in (s["revoked_before"], s["revoked_in_block"]) else
                             None if None in (s["revoked_before"], s["revoked_in_block"]) else False])
            return s["revoked_before"], s["revoked_in_block"]
        self.assertEqual((kl.USED, kl.CANCELED), ("0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5", "0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81"))
        self.assertEqual([ask(), ask(before=1), ask(inside=[(kl.USED, 4)]), ask(inside=[(kl.CANCELED, 0)]), ask(inside=[(kl.USED, 6), (kl.CANCELED, 5)]), ask(before=2), ask(broken=("eth_call",)), ask(broken=("eth_getLogs",), before=1)],
                         [(False, False), (True, False), (False, True), (False, True), (False, False), (None, False), (None, False), (True, None)])
        used = dict(self.doc["chain_tx"]["log_authorization_used"], logIndex="0x5")
        for kw in ({"chain": 1}, {"n": None}, {"final": 0x31fffff}, {"logs": []}, {"logs": [used, used]}, {"logs": [dict(used, topics=used["topics"][:2] + ["0x" + "11" * 32])]}):
            with self.assertRaises(ValueError, msg=kw):
                ask(**kw)
        self.assertEqual(ask(final=0x3200000), (False, False))

    def test_the_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            def f(name, v):
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    json.dump(v, fh)
                return os.path.join(d, name)

            def run(*a):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = kl.main(["x", *a])
                return rc, out.getvalue(), err.getvalue()
            e, b = f("e", self.e), f("b", self.doc)
            sts = [x for n in "ab" for x in ("--statement", f("s" + n, statement(n, self.tx)))]
            sta = [x for n in "ab" for x in ("--state", f("r" + n, state(n, self.tx, self.m)))]
            gone = [x for n in "ab" for x in ("--state", f("g" + n, state(n, self.tx, self.m, True)))]
            asked = ["--asked", "a", "--asked", "b"]
            self.assertEqual([run(*x, e, b)[0] for x in (asked + sts + sta, asked + sts + gone, asked + sts, sts + sta, ())], [0, 1, 2, 2, 2])
            self.assertEqual({k: v["answer"] for k, v in json.loads(run(*asked, *sts, *gone, e, b)[1]).items()}, {"mandate": "holds", "limits": "holds", "not_revoked": "fails"})
            with mock.patch.object(kl.apc_statement, "rpc", self.node(before=1)):
                rc, out, _ = run("state", "http://node", "a", e, b)
                self.assertEqual((rc, json.loads(out)["revoked_before"], json.loads(out)["source"]), (0, True, "a"))
                self.assertEqual([run(*x)[0] for x in (("state", "http://node", "", e, b), ("--asked", "a", "state", "http://node", "a", e, b))], [64, 64])
            wrong = f("w", dict(statement("a", self.tx), accounts=[{"address": "x", "opening": 0, "closing": 1, "movements": []}]))
            for a in ((), (e,), (e, b, b), ("--asked", e, b), ("--asked", "", e, b), ("--asked", "a", "--asked", "a", e, b), ("--other", "a", e, b), (e, "absent"), (b, e), ("state", "u", "s", e),
                      (f("n", dict(self.e, request=dict(self.e["request"], headers=[1.5]))), b), ("--statement", e, e, b), ("--state", e, e, b), (e, b, "--asked", "a")):
                rc, out, err = run(*a)
                self.assertEqual((rc, out, err.count("\n")), (64, "", 1), a)
            self.assertEqual([run(*asked, *sts, "--statement", wrong, *x, e, b)[0] for x in (sta, gone)], [2, 1])           # left out and named, and what is proven is said
            with mock.patch.object(kl, "answer", side_effect=KeyError("x")):
                self.assertEqual(run(e, b)[0], 70)
            self.assertEqual((run("--help")[0], run("-h")[0]), (0, 0))


if __name__ == "__main__":
    unittest.main()
