"""The mandate signed before, between or after the payments of its account: one answer for each payment, whatever the mandate says of its own date.

The nonce of a payment is the hash of the signed chain of the mandate, so a payment whose nonce is that hash was signed after the mandate. Every
place of the signature among one to four payments, with the true date, an earlier one and none, and every way of showing an early payment.
"""
import itertools
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import test_spend as S

T = S.T


class SigningOrder(S.Terms):
    def early(self, o, how):
        """A payment made before the mandate was signed: its nonce could not be the hash of a chain that did not exist."""
        d = self.pay(o)
        true = T.payload("made before the mandate %d" % self.n, 1000 * 10000)
        if how == "nonce_rewritten":                # the hash written afterwards over the signed nonce: the wallet's signature no longer holds
            true["payload"]["authorization"]["nonce"] = d["payment_payload"]["payload"]["authorization"]["nonce"]
        return dict(d, payment_payload=true)

    def test_every_place_of_the_signature(self):
        for n in range(1, 5):
            for place, date, how in itertools.product(range(n + 1), ("true", "earlier", "none"), ("not_shown", "shown", "nonce_rewritten")):
                if not place and how != "not_shown":
                    continue                        # no early payment to show
                times = [T.NOW + 10 * (i + 1) for i in range(n)]
                signed = T.NOW + 10 * place + 5     # after `place` payments
                o = self.opened(**{"iat": {"true": signed, "earlier": T.NOW, "none": None}[date], "exp": T.NOW + 3600})
                before, after = [self.early(o, how) for _ in range(place)], [self.pay(o) for _ in range(n - place)]
                if not after and how == "not_shown":
                    continue                        # nothing to ask about
                r = self.ask((before if how != "not_shown" else []) + after, self.said(list(zip(before + after, times)), start=0), whole=True)
                case = (n, place, date, how)
                counted = {x["transaction"] for x in r.get("by_payment", []) if x["state"] == "counted"}
                self.assertFalse(counted & {d["settlement"]["transaction"] for d in before}, case)
                if not place or (date == "true" and how == "not_shown"):
                    self.assertEqual((r["verdict"], counted), ("mandate_respected", {d["settlement"]["transaction"] for d in after}), case)
                else:
                    self.assertNotEqual(r["verdict"], "mandate_respected", case)


for name in dir(S.Terms):                           # only the test above, not those of the class whose helpers it uses
    if name.startswith("test_"):
        setattr(SigningOrder, name, None)

if __name__ == "__main__":
    unittest.main()
