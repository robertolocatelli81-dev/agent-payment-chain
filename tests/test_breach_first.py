"""SPEC 32.64: a breach that is proven stays the verdict beside a file that cannot be used, and such a file never makes one (apc_spend.py).
Every mandate, key, payment and node here is invented for the test: the keys are made at each run, the transactions are on no chain. Nothing of the verifier is replaced;
a file that was read once is not verified again (`once`)."""
import contextlib
import copy
import functools
import hashlib
import io
import itertools
import json
import os
import secrets
import tempfile
import unittest
import zlib
from unittest import mock

from tests import test_mandate as T        # skips with its reason when the pack or openssl is absent
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import apc_block as ab
import apc_mandate
import apc_sample as S
import apc_spend as sp
import apc_verify as av

AP2, NOW, LIST = apc_mandate._load()[0], T.NOW, "https://status.example/list"
OTHER_SHOP = dict(S.SHOP, id="another-invented-shop", name="Another Invented Shop (test data)")
OPT = {"budget": 10, "top": 5000, "again": {"frequency": "ON_DEMAND"}, "payees": True, "listed": False}
A, B, C = "node-a", "node-b", "node-c"


def key():
    k = ec.generate_private_key(ec.SECP256R1())
    n = k.public_key().public_numbers()
    return k, {"kty": "EC", "crv": "P-256", "x": S._b64(n.x.to_bytes(32, "big")), "y": S._b64(n.y.to_bytes(32, "big"))}


def jws(k, head, body):
    si = ".".join(S._b64(json.dumps(x).encode()) for x in (head, body))
    r, s = decode_dss_signature(k.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
    return si + "." + S._b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def low_s(digest, k):
    r, s, v = S.sign(digest, k, secrets.randbelow(S.N - 1) + 1)
    return (r, S.N - s, v ^ 1) if s > S.N // 2 else (r, s, v)


def word(x):
    return (x if isinstance(x, int) else int(x, 16)).to_bytes(32, "big")


class Mandate:
    """An hour from NOW, one account, one shop; opt: what OPT says, changed."""

    def __init__(self, **opt):
        o = dict(OPT, **opt)
        self.listed = o["listed"]
        (self.user, self.user_jwk), (self.agent, self.agent_jwk), (self.status, self.status_jwk) = key(), key(), key()
        (self.k, self.payer), self.settler = S._payer(), S._payer()[0]
        self.used = {"id": "%s:%s" % (S.NETWORK, self.payer.lower()), "type": "x402", "description": "invented account", "payee_address": S.PAYEE}
        cons = [{"type": "payment.allowed_payment_instruments", "allowed": [self.used]}]
        cons += [{"type": "payment.allowed_payees", "allowed": [S.SHOP]}] * bool(o["payees"]) + [{"type": "payment.amount_range", "currency": "USD", "min": 0, "max": o["top"]}] * bool(o["top"])
        cons += [{"type": "payment.budget", "max": o["budget"], "currency": "USD"}] * bool(o["budget"]) + [dict(o["again"] or {}, type="payment.agent_recurrence")] * bool(o["again"])
        self.exp, top = NOW + 3600, {"status": {"status_list": {"idx": 3, "uri": LIST}}} if o["listed"] else {}
        self.open = S._token(self.user, "example+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": cons, "cnf": {"jwk": self.agent_jwk}, "iat": NOW, "exp": self.exp}, **top)

    def pay(self, cents, at=None, signed=NOW, shop=S.SHOP, stop=None, valid=NOW + 1000, order=None):
        """One payment signed at `signed` (the agent's word) and, unless `at` is None, settled at `at`. stop, valid: the time of the status list in its pack, when the mandate names one."""
        closed = S._token(self.agent, "kb+sd-jwt", {"vct": "mandate.payment.1", "transaction_id": order or "invented-" + secrets.token_hex(8), "payee": shop, "payment_amount": {"amount": cents, "currency": "USD"},
                          "payment_instrument": self.used}, iat=signed, aud="invented", nonce=secrets.token_hex(8), sd_hash=S._b64(hashlib.sha256(self.open.encode()).digest()))
        chain, more = self.open[:-1] + "~~" + closed, {}
        if self.listed:
            lst = S._b64(zlib.compress(bytes([(stop is not None) << 3])))
            more = {"status_keys": {"open_payment": self.status_jwk}, "status_tokens": {"open_payment": jws(self.status, {"alg": "ES256", "typ": "statuslist+jwt"},
                    {"sub": LIST, "iat": valid if stop is None else stop, "status_list": {"bits": 1, "lst": lst}})}}
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "p.json")
            AP2.build_evidence([{"name": "open_payment", "sd_jwt": self.open}, {"name": "closed_payment", "sd_jwt": closed}], f, keys={"open_payment": self.user_jwk, "closed_payment": self.agent_jwk}, **more)
            with open(f, encoding="utf-8") as fh:
                pack = json.load(fh)
        units, end, nonce = cents * 10 ** 4, self.exp + 7200, "0x" + av.keccak256(chain.encode()).hex()
        au = {"from": self.payer, "to": S.PAYEE, "value": str(units), "validAfter": "0", "validBefore": str(end), "nonce": nonce}
        r, s, v = low_s(av.signing_digest({"name": "USDC", "version": "2", "chainId": 84532, "verifyingContract": S.TOKEN}, "TransferWithAuthorization", av.TYPES, dict(au, value=units, validAfter=0, validBefore=end), av.DOMAIN4), self.k)
        doc = {"bundle_version": "apc-0.1" if at is None else "apc-0.2", "mandate": {"profile": apc_mandate.PROFILE, "pack": pack, "chain": chain},
               "payment_payload": {"x402Version": 2, "accepted": {"scheme": "exact", "network": S.NETWORK, "amount": str(units), "asset": S.TOKEN, "payTo": S.PAYEE, "maxTimeoutSeconds": 60, "extra": {"name": "USDC", "version": "2"}},
                                   "payload": {"signature": "0x" + (word(r) + word(s) + bytes([27 + v])).hex(), "authorization": au}}}
        if at is None:
            return doc
        data = bytes.fromhex("e3ee160e") + b"".join(word(x) for x in (self.payer, S.PAYEE, units, 0, end, nonce, 27 + v, r, s))
        body = [ab._int_bytes(x) for x in (84532, secrets.randbelow(10 ** 9) + 1, 1, 10 ** 9, 10 ** 5)] + [bytes.fromhex(S.TOKEN[2:]), b"", data, []]
        r2, s2, v2 = low_s(av.keccak256(b"\x02" + ab.rlp(body)), self.settler)
        h = "0x" + av.keccak256(b"\x02" + ab.rlp(body + [ab._int_bytes(x) for x in (v2, r2, s2)])).hex()
        where = {"blockHash": "0x" + secrets.token_hex(32), "blockNumber": "0x1", "transactionIndex": "0x0"}
        tx = dict(where, type="0x2", chainId=hex(84532), nonce=hex(int.from_bytes(body[1], "big")), gas=hex(10 ** 5), maxFeePerGas=hex(10 ** 9), maxPriorityFeePerGas="0x1", to=S.TOKEN, value="0x0", accessList=[],
                  input="0x" + data.hex(), r=hex(r2), s=hex(s2), yParity=hex(v2), v=hex(v2), hash=h)
        tx["from"] = S.public_key_to_address(S.recover_public_key(av.keccak256(b"\x02" + ab.rlp(body)), r2, s2, v2), av.keccak256)
        log = lambda i, topics, d: dict(where, address=S.TOKEN, topics=topics, data=d, logIndex=hex(i), transactionHash=h, removed=False)  # noqa: E731
        a = "0x" + word(self.payer).hex()
        doc.update(settlement={"success": True, "transaction": h, "network": S.NETWORK, "payer": self.payer},
                   chain_tx={"network": S.NETWORK, "tx": tx, "log_authorization_used": log(0, ["0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5", a, nonce], "0x"),
                             "log_transfer": log(1, ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", a, "0x" + word(S.PAYEE).hex()], "0x" + word(units).hex())})
        TIME[h] = at
        return doc


TIME = {}       # when the invented nodes saw each transaction


def debit(at, cents=1):
    """A payment out of the account that nobody shows."""
    return ("0x" + secrets.token_hex(32), 5, "0x" + "ab" * 20, at, -cents * 10 ** 4)


def node(m, docs, more=(), source=A, start=NOW, end=None):
    rows = [(d["settlement"]["transaction"], 1, S.PAYEE, TIME[d["settlement"]["transaction"]], -int(d["payment_payload"]["payload"]["authorization"]["value"])) for d in docs if "settlement" in d] + list(more)
    rows = sorted((r for r in rows if start <= r[3] <= (end or m.exp + 60)), key=lambda r: r[3])
    return {"format": sp.FORMAT2, "source": source, "network": S.NETWORK, "asset": S.TOKEN, "account": m.payer, "from_time": start, "to_time": end or m.exp + 60,
            "accounts": [{"address": m.payer.lower(), "opening": 10 ** 9, "closing": 10 ** 9 + sum(r[4] for r in rows), "movements": [dict(zip(("transaction", "index", "counterparty", "time", "change"), r)) for r in rows]}]}


def two(m, docs, **k):
    return [node(m, docs, source=s, **k) for s in (A, B)]


def broken(doc):
    d = copy.deepcopy(doc)
    d["payment_payload"]["payload"]["signature"] = "0x" + "11" * 64 + "1b"
    return d


def at(m, cents, i, **k):
    return m.pay(cents, NOW + 1000 + 10 * i, **k)


NONE = ({}, lambda m: [at(m, 100, 1)])
BREACH = {"budget": ({}, lambda m: [at(m, 600, 1), at(m, 500, 2)]), "another_payee": ({}, lambda m: [at(m, 100, 1, shop=OTHER_SHOP)]), "amount_over_the_mandate": ({"top": 50}, lambda m: [at(m, 100, 1)]),
          "used_more_than_once": ({"budget": None, "again": None}, lambda m: [at(m, 100, 1), at(m, 100, 2)]), "max_occurrences": ({"again": {"frequency": "ON_DEMAND", "max_occurrences": 1}}, lambda m: [at(m, 100, 1), at(m, 100, 2)]),
          "too_soon_for_the_frequency": ({"again": {"frequency": "DAILY"}}, lambda m: [at(m, 100, 1), at(m, 100, 2)]), "paid_after_the_revocation": ({"listed": True}, lambda m: [at(m, 100, 1, stop=NOW + 800, signed=NOW + 900)])}

# each: (mandate, its payments) -> (payments, statements, nodes asked)
GAP = {"a_statement_starts_after_the_mandate": lambda m, d: (d, two(m, d, start=NOW + 1), (A, B)), "the_account_paid_after_the_mandate": lambda m, d: (d, two(m, d, more=[debit(m.exp + 1)]), (A, B)),
       "payments_not_shown": lambda m, d: (d, two(m, d, more=[debit(NOW + 1500)]), (A, B)), "the_nodes_disagree": lambda m, d: (d, [node(m, d), node(m, d, more=[debit(NOW + 1500)], source=B)], (A, B)),
       "a_node_asked_gives_no_statement": lambda m, d: (d, two(m, d), (A, B, C)), "the_nodes_asked_are_not_declared": lambda m, d: (d, two(m, d), ()),
       "an_attempt_can_still_be_paid": lambda m, d: (d + [m.pay(40)], two(m, d, end=NOW + 2000), (A, B)),
       "no_node_reports_a_payment_shown": lambda m, d: (d + [m.pay(100, NOW + 1500, stop=NOW + 1400 if m.listed else None, signed=NOW + 1450)], two(m, d), (A, B))}


def netted(m, docs, account=None, source=C):
    """A statement of format 1, whose movements are whole transactions."""
    d = node(m, docs, source=source)
    a = d["accounts"][0]
    return dict(d, format=sp.FORMAT, account=account or m.payer, accounts=[dict(a, address=(account or m.payer).lower(), movements=[{k: x[k] for k in ("transaction", "time", "change")} for x in a["movements"]])])


def past_every_limit(m):
    """A payment that would break the total, the payee, the amount of one, the uses, their distance and the stop, were it one that can be used."""
    return m.pay(9000, NOW + 1011, shop=OTHER_SHOP, stop=NOW + 100, signed=NOW + 1000)


def unbalanced(st):
    return dict(st, source=C, accounts=[dict(st["accounts"][0], closing=st["accounts"][0]["closing"] + 1)])


# each: (mandate, its payments, the nodes' statements) -> (payments to add, statements to add, debits that the nodes hold for them)
ELSE = Mandate()
FALSE = {"check_failed": lambda m, d: ([broken(past_every_limit(m))], [], True), "check_failed, a copy": lambda m, d: ([broken(d[0])], [], False),
         "not_a_payment_with_a_mandate": lambda m, d: ([{"format": "apc-risk/1"}], [], False), "open_mandate_not_signed_by_the_user_key": lambda m, d: ([past_every_limit(ELSE)], [], False),
         "a_payment_is_given_twice": lambda m, d: ([copy.deepcopy(d[-1])], [], False), "payment_not_shown_executed_under_the_mandate": lambda m, d: ([{k: v for k, v in at(m, 9000, 1).items() if k != "chain_tx"}], [], True),
         "two_mandates": lambda m, d: ([past_every_limit(second(m))], [], False),
         "a_statement_is_of_another_account_or_token": lambda m, d: ([], [node(ELSE, [past_every_limit(m)], source=s) for s in (A, B)], False),
         "a_statement_is_of_another_account_or_token, by transaction": lambda m, d: ([], [netted(m, d, ELSE.payer)], False),
         "a_statement_is_of_another_account_or_token, EURC": lambda m, d: ([], [dict(node(m, [past_every_limit(m)], source=C), asset="0x808456652fdb597867f38412077a9182bf77359f")], False),
         "the_movements_do_not_give_the_balance": lambda m, d: ([], [unbalanced(node(m, d + [past_every_limit(m)]))], False),
         "the_movements_do_not_give_the_balance, by transaction": lambda m, d: ([], [unbalanced(netted(m, d))], False)}


def second(m, same_account=("k", "payer", "used")):
    """Another mandate of the same user and agent, named by `two_mandates`."""
    o = Mandate(listed=m.listed)
    for k in ("agent", "agent_jwk", "status", "status_jwk", *same_account):
        setattr(o, k, getattr(m, k))
    o.user, o.user_jwk = m.user, m.user_jwk
    cons = [{"type": "payment.allowed_payment_instruments", "allowed": [o.used]}, {"type": "payment.amount_range", "currency": "USD", "min": 0, "max": 1}]
    o.open = S._token(m.user, "example+sd-jwt", {"vct": "mandate.payment.open.1", "constraints": cons, "cnf": {"jwk": m.agent_jwk}, "iat": NOW, "exp": m.exp}, **({"status": {"status_list": {"idx": 3, "uri": LIST}}} if m.listed else {}))
    return o


@functools.lru_cache(None)
def case(breach):
    opt, make = BREACH.get(breach, NONE)
    m = Mandate(**opt)
    return m, make(m)


def ask(m, docs, sts, asked, **k):
    return sp.spend(docs, m.user_jwk, sts, "major", m.status_jwk if m.listed else None, asked=asked, **k)


def once(read=sp._usable):
    """What sp._usable gave for the same file and keys, or its refusal."""
    seen = {}

    def usable(doc, *keys):
        k = json.dumps([doc, *keys], sort_keys=True)
        if k not in seen:
            try:
                seen[k] = read(doc, *keys)
            except sp.Open as e:
                seen[k] = e
        if isinstance(seen[k], sp.Open):
            raise sp.Open(str(seen[k]))
        return dict(seen[k], status=list(seen[k]["status"]))       # the two members that spend() changes: `tx` and `status`
    return usable


ONCE = once()


def names(r):
    return [x.split(":")[0] for x in [r.get("reason") or ""] + r["also"]]


class BreachFirst(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(sp, "_usable", ONCE)
        p.start()
        self.addCleanup(p.stop)

    def test_every_breach_beside_every_gap(self):
        """The 56 pairs shown in x402 issue 3500 on 2026-12-31, and each breach and each gap alone."""
        for b in [None, *BREACH]:
            m, d = case(b)
            r = ask(m, d, two(m, d), (A, B))
            self.assertEqual((r["verdict"], names(r)), ("mandate_exceeded", [b]) if b else ("mandate_respected", [""]))
            for g, f in GAP.items():
                with self.subTest(breach=b, gap=g):
                    r = ask(m, *f(m, d))
                    self.assertEqual((r["verdict"], names(r)[0], g in names(r)), ("mandate_exceeded", b, True) if b else ("not_established", names(r)[0], True))

    def test_every_breach_beside_every_file_that_cannot_be_used(self):
        """Alone, and with every gap too; the file first, and last. Without the file the breach is the same, by the same payments."""
        for (b, (x, f)) in itertools.product([None, *BREACH], FALSE.items()):
            m, d = case(b)
            docs, sts, held = f(m, d)
            why = x.split(",")[0]
            if (b, x) == ("paid_after_the_revocation", "a_payment_is_given_twice"):
                r = ask(m, d + docs, two(m, d), (A, B))
                self.assertEqual((r["verdict"], names(r)), ("mandate_exceeded", [b]))           # one payment and its list, twice: read together, not refused (SPEC 32.46 (c))
                continue
            for g in [None, *GAP]:
                given, said, asked = GAP[g](m, d) if g else (d, two(m, d), (A, B))
                if held:        # the nodes report that payment too: what it moved is not `payments_not_shown`, and is not counted
                    said = [dict(s, accounts=node(m, docs, [tuple(y[k] for k in ("transaction", "index", "counterparty", "time", "change")) for y in s["accounts"][0]["movements"]], start=s["from_time"], end=s["to_time"])["accounts"]) for s in said]
                without = ask(m, given, two(m, d) if g is None else GAP[g](m, d)[1] if g != "no_node_reports_a_payment_shown" else two(m, d), asked)
                for first in (True, False):
                    if first and x == "two_mandates":
                        continue            # the first payment says which mandate the answer is of: the next test
                    with self.subTest(breach=b, file=x, gap=g, first=first):
                        r = ask(m, docs + given if first else given + docs, sts + said if first else said + sts, asked)
                        self.assertTrue(why in names(r) and (g is None or g in names(r)), names(r))
                        self.assertEqual((r["verdict"], r["reason"].split(":")[0]), ("mandate_exceeded", b) if b else ("not_established", why))
                        self.assertEqual([r[k] for k in ("total", "payments", "mandate_sha256")], [without[k] for k in ("total", "payments", "mandate_sha256")])
                        self.assertEqual([(y["transaction"], y["over"]) for y in r["by_payment"] if y["over"]], [(y["transaction"], y["over"]) for y in without["by_payment"] if y["over"]])
                        self.assertEqual((r["verdict"] == "mandate_exceeded", names(r)[bool(b)]), (bool(b), why))            # what cannot be used is named first, or right after the breach

    def test_two_files_that_cannot_be_used(self):
        for (b, (x, f), (y, g)) in itertools.product([None, "budget", "paid_after_the_revocation"], FALSE.items(), FALSE.items()):
            if x < y:
                m, d = case(b)
                (p, s, _), (q, t, _) = f(m, d), g(m, d)
                r = ask(m, d + p + q, two(m, d) + s + t, (A, B, C))
                self.assertEqual((r["verdict"], names(r)[0] if b else {x.split(",")[0], y.split(",")[0]} <= set(names(r))), ("mandate_exceeded", b) if b else ("not_established", True), (b, x, y, names(r)))

    def test_the_first_payment_says_which_mandate_the_answer_is_of(self):
        m, d = case("budget")
        o = second(m)
        within = o.pay(1, NOW + 1005)
        r = ask(m, [within] + d, two(m, d + [within]), (A, B))
        self.assertEqual((r["verdict"], r["reason"], r["total"]), ("not_established", "two_mandates", 1))
        r = ask(m, d + [within], two(m, d + [within]), (A, B))
        self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), ("mandate_exceeded", "budget", ["two_mandates"], 1100))

        e = second(m, ())               # of another account: the statement of that account, by transaction, says nothing of how those of this one are read
        paid = e.pay(1, NOW + 1005)
        r = ask(m, d + [paid], two(m, d) + [netted(e, [paid], source=A)], (A, B))
        self.assertEqual((r["verdict"], r["reason"], r["also"], r["total"]), ("mandate_exceeded", "budget", ["two_mandates", "a_statement_is_of_another_account_or_token"], 1100))

    def test_the_order_of_what_is_said(self):
        """SPEC 32.37 (e): what cannot be used, then the other limits past, then the gaps."""
        m = Mandate(top=50, budget=1)
        d = [at(m, 60, 1, shop=OTHER_SHOP), at(m, 60, 2)]
        r = ask(m, d + [None], two(m, d), ())
        self.assertEqual((r["verdict"], r["reason"], r["also"]), ("mandate_exceeded", "another_payee", ["not_a_payment_with_a_mandate", "amount_over_the_mandate", "budget", "the_nodes_asked_are_not_declared"]))

    def test_the_cap_of_the_reader(self):
        m, d = case(None)
        for docs, sts in (([None], []), ([], [node(ELSE, [])])):
            for cap, want in (((99, 60), ("over_the_reader_s_cap", "period_cap", "over")), ((100, 60), ("not_established", None, "not_established"))):
                r = ask(m, d + docs, two(m, d) + sts, (A, B), period=cap)
                why = "not_a_payment_with_a_mandate" if docs else "a_statement_is_of_another_account_or_token"
                self.assertEqual((r["verdict"], r["reason"], r["period_cap"]["outcome"], r["also"]), (want[0], want[1] or why, want[2], [why] if want[1] else []))

    def test_what_the_word_of_the_agent_is(self):
        """SPEC 32.54 (d), 32.64 (c): a payment signed before the stop by the agent's word alone, in every verdict that has its row."""
        m = Mandate(listed=True)
        for signed, verdict in ((NOW + 100, "not_established"), (NOW + 900, "mandate_exceeded"), (NOW + 800, "not_established")):
            d = [at(m, 100, 1, stop=NOW + 800, signed=signed)]
            for docs in (d, d + [None]):
                r = ask(m, docs, two(m, d), (A, B))
                self.assertEqual((r["verdict"], sp.STOPPED in r["does_not_show"], sp.DOES_NOT_SHOW[1] in r["does_not_show"]), (verdict, True, verdict == "not_established"))
        d = [at(m, 100, 1)]                 # the control: no stop is shown, so the answer rests on no word of the agent
        for docs, verdict in ((d, "mandate_respected"), (d + [None], "not_established")):
            r = ask(m, docs, two(m, d), (A, B))
            self.assertEqual((r["verdict"], r["does_not_show"]), (verdict, [*sp.DOES_NOT_SHOW, sp.NOT_DELIVERED, sp.STOP_NOT_SHOWN[0]]))

    def test_the_exit_codes(self):
        with tempfile.TemporaryDirectory() as t:
            def put(v):
                path = os.path.join(t, "%d.json" % len(os.listdir(t)))
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(v, fh)
                return path
            for b, want in ((None, 2), ("budget", 1), ("another_payee", 1)):
                m, d = case(b)
                for x in ("check_failed", "a_statement_is_of_another_account_or_token"):
                    docs, sts, _ = FALSE[x](m, d)
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        rc = sp.main(["x", "--user-key", put(m.user_jwk), "--asked", A, "--asked", B, "--budget-unit", "major", *(y for s in two(m, d) + sts for y in ("--statement", put(s))), *map(put, d + docs)])
                    self.assertEqual((rc, json.loads(out.getvalue())["verdict"]), (want, "mandate_exceeded" if b else "not_established"))


if __name__ == "__main__":
    unittest.main()
