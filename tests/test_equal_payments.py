"""SPEC 32.68: equal payments that a contract settles in one transaction, told apart by the nonce that the payer signed.
Every mandate, key, payment, contract, block and node here is invented for the test; the transactions are on no chain. Nothing of the verifier is replaced."""
import copy
import itertools
import json
import secrets
import unittest
from unittest import mock

from tests import test_breach_first as F        # skips with its reason when the pack or openssl is absent
import apc_block as ab
import apc_spend as sp
import apc_verify as av

S, NOW, TX_AT = F.S, F.NOW, F.NOW + 60
USED, CALLED = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5", "0x" + "ca11" * 10


def batch(m, docs, contract=CALLED):
    """The payments of `docs` made by one call to an invented contract: logs 0 and 1 of the first, 2 and 3 of the second, and so on."""
    q, a = ab._int_bytes, "0x" + F.word(m.payer).hex()
    body = [q(x) for x in (84532, secrets.randbelow(10 ** 9) + 1, 1, 10 ** 9, 10 ** 6)] + [bytes.fromhex(contract[2:]), b"", secrets.token_bytes(68), []]
    r, s, v = F.low_s(av.keccak256(b"\x02" + ab.rlp(body)), m.settler)
    h, where = "0x" + av.keccak256(b"\x02" + ab.rlp(body + [q(x) for x in (v, r, s)])).hex(), {"blockHash": "0x" + secrets.token_hex(32), "blockNumber": "0x1", "transactionIndex": "0x0"}
    tx = dict(where, type="0x2", chainId=hex(84532), nonce=hex(int.from_bytes(body[1], "big")), gas=hex(10 ** 6), maxFeePerGas=hex(10 ** 9), maxPriorityFeePerGas="0x1", to=contract, value="0x0", accessList=[],
              input="0x" + body[7].hex(), r=hex(r), s=hex(s), yParity=hex(v), v=hex(v), hash=h)
    tx["from"] = S.public_key_to_address(S.recover_public_key(av.keccak256(b"\x02" + ab.rlp(body)), r, s, v), av.keccak256)
    out, F.TIME[h] = [], TX_AT
    for i, d in enumerate(docs):
        au = d["payment_payload"]["payload"]["authorization"]
        one = [dict(where, address=S.TOKEN, topics=t, data=x, logIndex=hex(2 * i + j), transactionHash=h, removed=False)
               for j, (t, x) in enumerate((([USED, a, au["nonce"]], "0x"), ([av.TRANSFER_TOPIC, a, "0x" + F.word(au["to"]).hex()], "0x" + F.word(int(au["value"])).hex())))]
        out.append(dict(copy.deepcopy(d), bundle_version="apc-0.2", settlement={"success": True, "transaction": h, "network": S.NETWORK, "payer": m.payer},
                        chain_tx={"network": S.NETWORK, "tx": tx, "log_authorization_used": one[0], "log_transfer": one[1]}))
    return out


def renumbered(d, by):
    """The bundle's own word on the index of its logs, changed: no check sees it."""
    d = copy.deepcopy(d)
    for x in ("log_authorization_used", "log_transfer"):
        d["chain_tx"][x]["logIndex"] = hex(int(d["chain_tx"][x]["logIndex"], 16) + by)
    return d


def nonce(d):
    return d["payment_payload"]["payload"]["authorization"]["nonce"]


def says(m, rows, form=sp.FORMAT3, sources=(F.A, F.B)):
    """rows: (transaction, index, nonce or None, change[, the other address])."""
    moves = [{"transaction": r[0], "index": r[1], "counterparty": r[4] if len(r) > 4 else S.PAYEE, "time": F.TIME.get(r[0], TX_AT), "change": r[3], "nonce": r[2]} for r in rows]
    if form == sp.FORMAT2:
        moves = [{k: v for k, v in x.items() if k != "nonce"} for x in moves]
    if form == sp.FORMAT:
        moves = [{"transaction": t, "time": TX_AT, "change": sum(x["change"] for x in moves if x["transaction"] == t)} for t in dict.fromkeys(x["transaction"] for x in moves)]
    return [{"format": form, "source": s, "network": S.NETWORK, "asset": S.TOKEN, "account": m.payer, "from_time": NOW, "to_time": m.exp + 60, "accounts": [
        {"address": m.payer.lower(), "opening": 10 ** 9, "closing": 10 ** 9 + sum(x["change"] for x in moves), "movements": moves}]} for s in sources]


def ask(m, docs, statements, **k):
    return sp.spend(copy.deepcopy(docs), m.user_jwk, copy.deepcopy(statements), "major", asked=(F.A, F.B), **k)


class EqualPayments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = F.Mandate(budget=100)
        cls.a, cls.b = batch(cls.m, [cls.m.pay(700), cls.m.pay(700)])
        cls.tx = cls.a["settlement"]["transaction"]
        cls.rows = [(cls.tx, 1, nonce(cls.a), -7 * 10 ** 6), (cls.tx, 3, nonce(cls.b), -7 * 10 ** 6)]

    def orders(self, r):
        return [(x["index"], x["purchase"] and x["purchase"]["transaction_id"], x["state"]) for x in r["by_payment"]]

    def test_both_are_counted_each_under_its_order(self):
        for d in (self.a, self.b):         # control: what the verifier says of them has not changed
            c = av.verify_bundle(d)["checks"]
            self.assertEqual([c[k] for k in ("L2.sig", "T1", "C1", "C2", "C3", "MP4")], ["verified"] * 2 + ["not_applicable:indirect_call"] + ["verified"] * 3)
        alone = [sp._usable(copy.deepcopy(d), self.m.user_jwk, None, 300)["purchase"] for d in (self.a, self.b)]
        want = [(1, alone[0], "counted"), (3, alone[1], "counted")]
        self.assertNotEqual(*alone)
        # the index in a bundle is the word of who built it: right, moved, or the other's, the answer is the same
        for x, y in ((0, 0), (1, 0), (2, 0), (0, -2), (2, -2), (40, 40)):
            for docs in itertools.permutations((renumbered(self.a, x), renumbered(self.b, y))):
                for rows in itertools.permutations(self.rows):
                    r = ask(self.m, docs, says(self.m, rows))
                    self.assertEqual((r["verdict"], r["payments"], r["total"], r["also"], self.orders(r)), ("mandate_respected", 2, 1400, [], want))

    def test_without_the_nonce_it_is_as_before(self):
        inside = ("not_established", "payment_inside_another_call:" + self.tx)
        for form in (sp.FORMAT, sp.FORMAT2):
            r = ask(self.m, [self.a, self.b], says(self.m, self.rows, form))
            self.assertEqual((r["verdict"], r["reason"], "total" in r, [x["state"] for x in r["by_payment"]]), (*inside, False, ["cannot_be_used"] * 2), form)
        for sts in (says(self.m, [x[:2] + (None,) + x[3:] for x in self.rows]), []):
            r = ask(self.m, [self.a, self.b], sts)
            self.assertEqual((r["verdict"], r["reason"]), inside)

    def test_one_shown_of_the_two(self):
        for given, other in ((self.a, 3), (self.b, 1)):
            r = ask(self.m, [given], says(self.m, self.rows))
            self.assertEqual((r["verdict"], r["reason"], r["payments"], r["total"]), ("not_established", "payments_not_shown:%s#%d" % (self.tx, other), 1, 700))
            r = ask(self.m, [given, given], says(self.m, self.rows))
            self.assertEqual((r["verdict"], r["reason"], r["payments"]), ("not_established", "a_payment_is_given_twice", 1))

    def test_a_nonce_that_the_nodes_do_not_show_there(self):
        """Another nonce, the nonce in another transaction, one node alone, two nodes that differ: never counted, and never a breach."""
        far = "0x" + "cd" * 32
        for rows in ([self.rows[0], self.rows[1][:2] + (far,) + self.rows[1][3:]], [self.rows[0], (far, 3, nonce(self.b), -7 * 10 ** 6)]):
            r = ask(self.m, [self.a, self.b], says(self.m, rows))
            self.assertEqual((r["verdict"], r["reason"], r["payments"], r["total"]), ("not_established", "payment_inside_another_call:" + self.tx, 1, 700))
        crossed, one = [x[:2] + (nonce(d), x[3]) for x, d in zip(self.rows, (self.b, self.a))], says(self.m, self.rows, sources=(F.A,))
        for sts in (one, one + says(self.m, crossed, sources=(F.B,)), one + says(self.m, self.rows, sp.FORMAT2, (F.B,)), one + says(self.m, self.rows, sp.FORMAT, (F.B,))):
            answers = [ask(self.m, [self.a, self.b], list(order)) for order in itertools.permutations(sts)]
            for r in answers:
                self.assertEqual((r["verdict"], r.get("total", 0)), ("not_established", 0))
                self.assertEqual((r["reason"], r["by_payment"]), (answers[0]["reason"], answers[0]["by_payment"]))

    def test_one_node_without_the_nonces(self):
        """SPEC 32.68 (a): a statement of format 2 beside one of format 3, of one account: the nodes do not disagree for that, and the account is read as in format 2."""
        for budget, want in ((100, "mandate_respected"), (10, "mandate_exceeded")):
            m = F.Mandate(budget=budget)
            a, b = m.pay(700, at=TX_AT), m.pay(700, at=TX_AT + 60)
            rows = [(d["settlement"]["transaction"], 1, nonce(d), -7 * 10 ** 6) for d in (a, b)]
            for forms in itertools.permutations((sp.FORMAT2, sp.FORMAT3)):
                both = [s for form, source in zip(forms, (F.A, F.B)) for s in says(m, rows, form, (source,))]
                r = ask(m, [a, b], both)
                self.assertEqual((r["verdict"], r["payments"], r["total"], r["also"]), (want, 2, 1400, []), forms)
                self.assertEqual(sorted(x[2] for x in r["statements"]), sorted(sp.hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode()).hexdigest() for d in both))     # the files as they were given
                less = [dict(d, accounts=[dict(d["accounts"][0], closing=d["accounts"][0]["closing"] + 10 ** 6, movements=d["accounts"][0]["movements"][:1] + [dict(d["accounts"][0]["movements"][1], change=-6 * 10 ** 6)])])
                        if d["source"] == F.B else d for d in both]
                r = ask(m, [a, b], less)                    # a difference in what was moved is still one
                self.assertEqual((r["verdict"], r["payments"], [x.split(":")[0] for x in [r["reason"], *r["also"]] if "disagree" in x]), ("not_established", 1, ["the_nodes_disagree"]), forms)

    def test_what_the_statement_says_of_it_still_counts(self):
        for row, why in (((self.tx, 3, nonce(self.b), -6 * 10 ** 6), "the_statement_moves_another_amount"), ((self.tx, 3, nonce(self.b), -7 * 10 ** 6, "0x" + "ab" * 20), "the_statement_pays_another_address")):
            r = ask(self.m, [self.a, self.b], says(self.m, [self.rows[0], row]))
            self.assertEqual((r["verdict"], r["reason"], r["payments"]), ("not_established", "%s:%s#3" % (why, self.tx), 1))

    def test_a_signature_or_an_order_that_is_not_its_own(self):
        for d in (F.broken(self.b), dict(copy.deepcopy(self.b), mandate=self.a["mandate"])):
            for docs in itertools.permutations((self.a, d)):
                r = ask(self.m, docs, says(self.m, self.rows))
                self.assertEqual((r["verdict"], r["payments"], sorted(x["state"] for x in r["by_payment"])), ("not_established", 1, ["cannot_be_used", "counted"]))

    def test_a_signature_that_nothing_shows_as_sent(self):
        """v written 0 or 1 (SPEC 32.69): no call data here says that it was sent as 27 or 28."""
        d = copy.deepcopy(self.b)
        p = d["payment_payload"]["payload"]
        p["signature"] = p["signature"][:-2] + "%02x" % (int(p["signature"][-2:], 16) - 27)
        r = ask(self.m, [self.a, d], says(self.m, self.rows))
        self.assertEqual((r["verdict"], r["reason"], r["payments"]), ("not_established", "payment_inside_another_call:" + self.tx, 1))

    def test_a_limit_passed_inside_a_contract(self):
        """Counted, so it can be a breach: two nodes say it, and the payer signed it."""
        m = F.Mandate(budget=10)
        docs = batch(m, [m.pay(700), m.pay(700)])
        rows = [(docs[0]["settlement"]["transaction"], 2 * i + 1, nonce(d), -7 * 10 ** 6) for i, d in enumerate(docs)]
        r = ask(m, docs, says(m, rows))
        self.assertEqual((r["verdict"], r["reason"], r["total"]), ("mandate_exceeded", "budget", 1400))
        self.assertEqual(ask(m, docs, says(m, rows, sp.FORMAT2))["verdict"], "not_established")

    def test_beside_a_payment_of_its_own_transaction(self):
        """A direct payment: its index is the statement's when its nonce is there, and another nonce at its index is not it."""
        d = self.m.pay(300, NOW + 90)
        tx, docs = d["settlement"]["transaction"], [self.a, self.b]
        for given, n, want in ((d, nonce(d), None), (renumbered(d, 6), nonce(d), None), (d, None, None), (d, "0x" + "ee" * 32, "the_statement_names_another_authorization:%s#1" % tx)):
            for order in itertools.permutations(docs + [given]):
                r = ask(self.m, order, says(self.m, self.rows + [(tx, 1, n, -3 * 10 ** 6)]))
                self.assertEqual((r["verdict"], r.get("reason"), r["total"]), ("not_established", want, 1400) if want else ("mandate_respected", None, 1700))

    def test_one_of_another_mandate_given_first(self):
        """Of the same user, on another account, inside a contract and named by no statement: it cannot be used, and does not take the statements from the others."""
        m = F.Mandate(budget=10)
        o = F.second(m, ())
        docs, (other,) = [m.pay(700, NOW + 90), m.pay(700, NOW + 95)], batch(o, [o.pay(1)])
        for given in itertools.permutations(docs + [other]):
            r = ask(m, given, says(m, [(d["settlement"]["transaction"], 1, nonce(d), -7 * 10 ** 6) for d in docs]))
            self.assertEqual((r["verdict"], r["reason"], r["total"], r["also"]), ("mandate_exceeded", "budget", 1400, ["payment_inside_another_call:" + other["settlement"]["transaction"]]))

    def test_beside_a_statement_of_format_1_of_another_token(self):
        second = "0x" + "ee" * 20
        with mock.patch.dict(sp.apc_assets.ASSETS, {(S.NETWORK, second): sp.apc_assets.ASSETS[S.NETWORK, S.TOKEN]}):
            r = ask(self.m, [self.a, self.b], says(self.m, self.rows) + [dict(x, asset=second) for x in says(self.m, [], sp.FORMAT)])
        self.assertEqual((r["verdict"], r["total"]), ("mandate_respected", 1400))

    def test_the_nonce_in_capitals(self):
        d = copy.deepcopy(self.a)
        au = d["payment_payload"]["payload"]["authorization"]
        au["nonce"] = "0x" + au["nonce"][2:].upper()
        r = ask(self.m, [d, self.b], says(self.m, self.rows))
        self.assertEqual((r["verdict"], r["total"]), ("mandate_respected", 1400))

    def test_the_grammar_of_format_3(self):
        good, = says(self.m, self.rows + [(self.tx, 5, None, 9), (self.tx, 6, None, -9)], sources=(F.A,))
        self.assertEqual([x[3] for x in sp.read_statement(good).values()], [nonce(self.a), nonce(self.b), None, None])

        def bad(f):
            d = copy.deepcopy(good)
            f(d["accounts"][0]["movements"])
            with self.assertRaisesRegex(ValueError, "^statement: "):
                sp.read_statement(d)
        for v in ("", "0x", nonce(self.a)[2:], "0x" + "AB" * 32, nonce(self.a)[:-1], nonce(self.a) + "0", 0, False, [], {}, "0x" + "g" * 64):
            bad(lambda x: x[0].update(nonce=v))
        bad(lambda x: x[0].pop("nonce"))
        bad(lambda x: x[0].update(more=None))
        bad(lambda x: x[1].update(nonce=nonce(self.a)))
        bad(lambda x: x[2].update(nonce="0x" + "ee" * 32))
        with self.assertRaisesRegex(ValueError, "a movement is malformed"):         # a nonce in format 2 is a member not known
            sp.read_statement(json.loads(json.dumps(good).replace(sp.FORMAT3, sp.FORMAT2)))


class OneOrderTwoSignatures(unittest.TestCase):
    """The buyer signs A, gets no answer and signs B for the same order; A is charged, and the seller answers B with the receipt of A.
    One payment, by A; B holds its amount until it can no longer be charged, and closes by itself (SPEC 32.48)."""
    @classmethod
    def setUpClass(cls):
        cls.m = F.Mandate()
        cls.a, cls.b = cls.m.pay(700, TX_AT, order="invented-order"), cls.m.pay(700, signed=NOW + 28, order="invented-order")
        cls.until = int(cls.b["payment_payload"]["payload"]["authorization"]["validBefore"])
        cls.early, cls.late = (F.two(cls.m, [cls.a], end=t) for t in (cls.until - 1, cls.until + 1))

    def test_one_payment_and_the_second_closes_by_itself(self):
        self.assertNotEqual(nonce(self.a), nonce(self.b))
        for docs in itertools.permutations((self.a, self.b)):
            r = ask(self.m, docs, self.late)
            self.assertEqual((r["verdict"], r["payments"], r["total"], r["held"], sorted(x["state"] for x in r["by_payment"])), ("mandate_respected", 1, 700, 0, ["counted", "not_paid"]))
            self.assertEqual(len({x["purchase"]["transaction_id"] for x in r["by_payment"]}), 1)
            r = ask(self.m, docs, self.early)
            self.assertEqual((r["verdict"], r["reason"].split(":")[0], r["payments"], r["total"], r["held"]), ("not_established", "an_attempt_can_still_be_paid", 1, 700, 700))

    def test_the_receipt_of_a_is_not_one_of_b(self):
        """with A's transaction and logs, with the reply alone, with B's nonce written in A's log, or beside statements that name the nonce: refused, and still one payment"""
        whole = dict(self.b, bundle_version="apc-0.2", settlement=self.a["settlement"], chain_tx=self.a["chain_tx"])
        forged = copy.deepcopy(whole)
        forged["chain_tx"]["log_authorization_used"]["topics"][2] = nonce(self.b)
        named = says(self.m, [(self.a["settlement"]["transaction"], 1, nonce(self.a), -7 * 10 ** 6)])
        other = "check_failed:C1=failed:tx_arguments_differ_from_authorization"
        for false, why in ((whole, other), ({k: v for k, v in whole.items() if k != "chain_tx"}, "payment_not_shown_executed_under_the_mandate"), (forged, other)):
            for sts in (self.late, named):
                for docs in itertools.permutations((self.a, false)):
                    r = ask(self.m, docs, sts)
                    self.assertEqual((r["verdict"], r["reason"], r["payments"], r["total"]), ("not_established", why, 1, 700))
                r = ask(self.m, [false], sts)
                self.assertEqual((r["verdict"], r["reason"], "total" in r), ("not_established", why, False))

    def test_the_receipt_of_a_when_a_contract_settled_it(self):
        a, = batch(self.m, [{k: v for k, v in self.a.items() if k not in ("settlement", "chain_tx")}])
        false = dict(self.b, bundle_version="apc-0.2", settlement=a["settlement"], chain_tx=a["chain_tx"])
        forged = copy.deepcopy(false)
        forged["chain_tx"]["log_authorization_used"]["topics"][2] = nonce(self.b)         # nothing in the bundle contradicts it: the nodes do
        sts = says(self.m, [(a["settlement"]["transaction"], 1, nonce(a), -7 * 10 ** 6)])
        for d, why in ((false, "check_failed:C2=failed:log_nonce_mismatch"), (forged, "payment_inside_another_call:" + a["settlement"]["transaction"])):
            for docs in itertools.permutations((a, d)):
                r = ask(self.m, docs, sts)
                self.assertEqual((r["verdict"], r["reason"], r["payments"], r["total"]), ("not_established", why, 1, 700))


if __name__ == "__main__":
    unittest.main()
