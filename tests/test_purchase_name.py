"""What names a purchase in x402's `payment-identifier` extension. Payloads built here, no bundle of the corpus."""
import unittest

import apc_payid

ID = "pay_7d5d747be160e280504c099d984bcfe0"         # the example id of x402 payment_identifier.md


class Operation(unittest.TestCase):
    """SPEC 15 and 32.48 (a): the merchant of an identifier (network, payTo, the resource's origin) and the request it is bound to."""

    def test_the_merchant_and_the_request(self):
        A = "0x" + "aB" * 20

        def op(version="apc-0.1", url="https://shop.example/a", given=None, required=None, **acc):
            pp = {"accepted": dict({"scheme": "exact", "network": "eip155:1", "payTo": A, "asset": A, "amount": "5"}, **acc), "resource": {"url": url},
                  "extensions": {"payment-identifier": {"info": {"required": False, "id": ID}}}}
            return apc_payid.operation(dict({"bundle_version": version, "payment_payload": pp}, **({} if required is None else {"payment_required": {"resource": {"url": required}}})), given)
        base = op()
        self.assertEqual(base, ((ID, ("eip155:1", A.lower(), "https://shop.example")), ("exact", "5", A.lower(), "https://shop.example/a")))
        for kw in ({"network": "eip155:2"}, {"payTo": "0x" + "11" * 20}, {"url": "https://other.example/a"}):
            self.assertNotEqual(op(**kw)[0], base[0], kw)
        for kw in ({"amount": "6"}, {"asset": "0x" + "11" * 20}, {"scheme": "upto"}, {"url": "https://shop.example/b"}):
            self.assertEqual((op(**kw)[0], op(**kw)[1] == base[1]), (base[0], False), kw)
        self.assertEqual(op(payTo=A.lower(), asset=A.lower()), base)
        self.assertEqual(op(url="https://b\u00fccher.example/a")[0], op(url="https://xn--bcher-kva.example/a")[0])
        for v in ("apc-0.5", "apc-0.12", "apc-0.16", "apc-0.26"):          # addresses in which upper and lower case differ
            self.assertNotEqual(op(v)[0], op(v, payTo=A.lower())[0], v)
        self.assertEqual(op(url=None, required="https://shop.example/a"), base)
        self.assertEqual(op(url="https://other.example/a", given="https://shop.example/a"), base)
        self.assertIsNone(op(url=None)[0][1][2])
        self.assertIsNone(apc_payid.operation({"bundle_version": "apc-0.1", "payment_payload": {}}))


if __name__ == "__main__":
    unittest.main()
