"""SPEC 10.3: X7 builds the field parameters sf, bs and tr (RFC 9421 2.1.1, 2.1.3, 2.1.4) and reads `trailers`. Oracles
from outside this work: the examples of RFC 9421 (sources/http_20261025) and the IANA HTTP field name registry updated
2026-11-02 (the digest of its typed names). The signatures are ours, with the RFC 9421 B.1.4 key, over bases written out
here by hand. The generative classes write a canonical value and a loose spelling of it from one structure, without
apc_http. No real corpus needed."""
import base64
import hashlib
import json
import os
import random
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_http as h  # noqa: E402
import apc_solana as sol  # noqa: E402
import apc_verify as av  # noqa: E402
from tests.test_http9421_20261123 import ED_PUB, ED_SEED, b64, keys  # noqa: E402

KS = keys(k=("ed25519", ED_PUB))
RESULT = re.compile(r"(verified|failed:[a-z_]+(:.*)?|not_evaluated:[a-z_]+(:.*)?)\Z")


def result(comps, fields, values=None, trailers=None, params=';keyid="k"', response=None):
    """the X7 entry of a request label (of a response label with `response`, its fields) covering comps, signed over the
    component values given (none: not signed)"""
    p = "(%s)%s" % (" ".join(comps), params)
    sig = "AAAA"
    if values is not None:
        base = "\n".join(["%s: %s" % x for x in zip(comps, values)] + ['"@signature-params": ' + p])
        sig = b64(sol.ed25519_sign(ED_SEED, base.encode()))
    mine = [["Signature-Input", "s=" + p], ["Signature", "s=:%s:" % sig]]
    rq = {"method": "GET", "target_uri": "https://a.example/p", "fields": [["Host", "a.example"]] + fields}
    ex = {"request": rq}
    if response is None:
        rq["fields"] = rq["fields"] + mine
    else:
        ex["response"] = {"status": 200, "fields": response + mine}
    if trailers is not None:
        ex["request" if response is None else "response"]["trailers"] = trailers
    return h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"][0]["result"]


class RfcExamples(unittest.TestCase):
    def test_sf_2_1_1(self):
        line = "a=1,    b=2;x=1;y=2,   c=(a   b   c)"
        self.assertEqual(h.ser_field(line, "dictionary"), "a=1, b=2;x=1;y=2, c=(a b c)")
        with mock.patch.dict(h.FIELD_TYPES, {"example-dict": "dictionary"}):     # its type "is known by the application"
            c = ['"example-dict";sf', '"example-dict"']
            self.assertEqual(result(c, [["Example-Dict", line]], ["a=1, b=2;x=1;y=2, c=(a b c)", line]), "verified")
            self.assertEqual(result(c, [["Example-Dict", line]], [line, line]), "failed:signature_invalid")
        # not in the registry: not judged, whatever the signature
        for v in (line, "a=1, b=2;x=1;y=2, c=(a b c)"):
            self.assertEqual(result(['"example-dict";sf'], [["Example-Dict", line]], [v]),
                             'not_evaluated:component_not_supported:"example-dict";sf')

    def test_bs_2_1_3(self):
        two = [["Example-Header", "value, with, lots"], ["Example-Header", "of, commas"]]
        one = [["Example-Header", "value, with, lots, of, commas"]]
        v2, v1 = ":dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:", ":dmFsdWUsIHdpdGgsIGxvdHMsIG9mLCBjb21tYXM=:"
        for fields, good, other in ((two, v2, v1), (one, v1, v2)):
            self.assertEqual(result(['"example-header";bs'], fields, [good]), "verified")
            self.assertEqual(result(['"example-header";bs'], fields, [other]), "failed:signature_invalid")
            self.assertEqual(result(['"example-header"'], fields, ["value, with, lots, of, commas"]), "verified")

    def test_tr_2_1_4(self):
        head = [["Content-Type", "text/plain"], ["Transfer-Encoding", "chunked"], ["Trailer", "Expires"]]
        day = "Wed, 9 Nov 2022 07:28:00 GMT"
        c, v = ['"@status"', '"trailer"', '"expires";tr'], ["200", "Expires", day]
        self.assertEqual(result(c, [], v, [["Expires", day]], response=head), "verified")
        # "The values of header fields and trailer fields of the same name MUST NOT be combined"
        both = head + [["Expires", "0"]]
        self.assertEqual(result(c, [], v, [["Expires", day]], response=both), "verified")
        self.assertEqual(result(c + ['"expires"'], [], v + ["0"], [["Expires", day]], response=both), "verified")
        self.assertEqual(result(c, [], v, [["Expires", "0"]], response=head + [["Expires", day]]),
                         "failed:signature_invalid")


class Rules(unittest.TestCase):
    def test_types_are_the_registry(self):
        """the 39 names with a Structured Type in field-names.csv (sha256 4f96c608...), "name type" lines, sorted; its
        one "Token" is an Item (RFC 9651 3.3.4)"""
        t = "\n".join(sorted("%s %s" % x for x in h.FIELD_TYPES.items()))
        self.assertEqual((len(h.FIELD_TYPES), hashlib.sha256(t.encode()).hexdigest()),
                         (39, "91d964d9453d0cc839c19aa199edd863a7a354ac11ec8711a8666fa2e3e61ae7"))

    def test_sf_by_type(self):
        for name, lines, want in (("Priority", ["u=1,  i"], "u=1, i"), ("Priority", ["u=1", "i, u=5"], "u=5, i"),
                                  ("Priority", ["i=?1;a=?1"], "i;a"), ("Accept-CH", ["a ,b", '"c";q=00.50'], 'a, b, "c";q=0.5'),
                                  ("Cache-Groups", ["( a  b );x=-0.0, :YQ==:"], "(a b);x=0.0, :YQ==:"),
                                  ("Deprecation", ["@0001688169599"], "@1688169599"),
                                  ("Sec-Fetch-Storage-Access", ["active;  a=%\"%c3%bc\""], "active;a=%\"%c3%bc\"")):
            c = ['"%s";sf' % name.lower()]
            fields = [[name, x] for x in lines]
            self.assertEqual(result(c, fields, [want]), "verified", (name, lines))
            self.assertNotEqual(", ".join(lines), want)                 # positive control: not the value as received
            self.assertEqual(result(c, fields, [", ".join(lines)]), "failed:signature_invalid", (name, lines))
        for kind in NAMES:                                              # RFC 9651 4.2 step 2 (no field line starts so)
            self.assertEqual(h.ser_field("  a ", kind), "a")

    def test_sf_value_not_of_its_type(self):
        for name, lines in (("Priority", ["u=1,"]), ("Priority", ["(a)"]), ("Accept-CH", ["a b c"]), ("Accept-CH", ["a,"]),
                            ("Deprecation", ["@1", "@1"]), ("Deprecation", [""]), ("Incremental", ["?2"]),
                            ("Incremental", ["(?1)"])):
            i = '"%s";sf' % name.lower()
            self.assertEqual(result([i], [[name, x] for x in lines]), "failed:component_not_its_structured_type:" + i, lines)

    def test_sf_not_judged(self):
        """a type that is not known, or an empty List or Dictionary, which RFC 9651 4.1 does not serialize"""
        for name, v in (("Content-Type", "text/plain"), ("Signature-Agent", 's="https://a.test"'), ("X-A", "1"),
                        ("Accept-CH", ""), ("Priority", "")):
            i = '"%s";sf' % name.lower()
            for value in (None, v):
                self.assertEqual(result([i], [[name, v]], None if value is None else [value]),
                                 "not_evaluated:component_not_supported:" + i)
            self.assertEqual(result([i], []), "%s:%s" % ("failed:component_not_in_message" if name in ("Accept-CH", "Priority")
                                                         else "not_evaluated:component_not_supported", i))

    def test_sf_with_key_is_key(self):
        for name in ("Priority", "X-D"):                    # 2.1: redundant; a type that is not known is not asked
            f = [[name, "a=( 1  2 );p=00.5, b"]]
            n = name.lower()
            self.assertEqual(result(['"%s";sf;key="a"' % n], f, ["(1 2);p=0.5"]), "verified")
            self.assertEqual(result(['"%s";key="b";sf' % n], f, ["?1"]), "verified")
            self.assertEqual(result(['"%s";key="c";sf' % n], f), 'failed:component_not_in_message:"%s";key="c";sf' % n)
            self.assertEqual(result(['"%s";key="c";sf' % n], [[name, "(("]]),
                             'failed:component_not_a_dictionary:"%s";key="c";sf' % n)

    def test_key_on_a_field_known_not_to_be_a_dictionary(self):
        """RFC 9421 2.5: "that is not a Dictionary Structured Field", also where the value parses as one"""
        for name in (n for n, t in h.FIELD_TYPES.items() if t != "dictionary"):
            for ps in ('key="a"', 'key="a";sf', 'key="a";tr'):
                i = '"%s";%s' % (name, ps)
                self.assertEqual(result([i], [[name, "a"]], ["?1"], [[name, "a"]]), "failed:component_not_a_dictionary:" + i)
        self.assertEqual(result(['"priority";key="a"'], [["Priority", "a"]], ["?1"]), "verified")

    def test_one_member_once(self):
        """RFC 9421 2.1.2: "Each parameterized key for a given field MUST NOT appear more than once"; sf does not tell
        two of them apart, req and tr do (another field)"""
        f = [["X", "a=1"]]
        self.assertEqual(result(['"x";key="a"', '"x";key="a";sf'], f, ["1", "1"]), "failed:signature_input_malformed")
        self.assertEqual(result(['"x";key="a"', '"x";sf;key="a";tr'], f, ["1", "1"], f), "verified")
        self.assertEqual(result(['"x"', '"x";bs'], f, ["a=1", ":YT0x:"]), "verified")

    def test_a_component_name_is_a_string(self):
        """RFC 9421 2.5 ("a String Item value"): a Display String or a Token of the same characters is not"""
        for c, v in (('"x"', "verified"), ('%"x"', "failed:signature_input_malformed"), ("x", "failed:signature_input_malformed")):
            self.assertEqual(result([c], [["X", "1"]], ["1"]), v)
        self.assertEqual(result(['%"@method"'], [], ["GET"]), "failed:signature_input_malformed")

    def test_byte_sequence_padding(self):
        """RFC 9651 4.2.7: padding may be missing, never too long; the same on every Python (b64decode of 3.11.2 reads
        "AAAA=", that of 3.13 does not)"""
        for raw, want in (("", ""), ("YQ", "YQ=="), ("YQ=", "YQ=="), ("YQ==", "YQ=="), ("YR", "YQ=="), ("AAA", "AAA="),
                          ("AAAA", "AAAA"), ("AAAA=", None), ("AAAA==", None), ("AAAA====", None), ("YQ===", None),
                          ("A", None), ("AAAAA", None), ("=", None), ("====", None), ("Y=Q=", None), ("Y Q", None), ("Y-", None)):
            got = result(['"x";key="a"'], [["X", "a=:%s:" % raw]], [":%s:" % want])
            self.assertEqual(got, "verified" if want is not None else 'failed:component_not_a_dictionary:"x";key="a"', raw)

    def test_incompatible_parameters_and_flags(self):
        f, t = [["X", "a=1"]], [["X", "a=1"]]
        for ps in ("bs;sf", "sf;bs", 'bs;key="a"', 'key="a";bs', "bs;tr;sf", 'bs;sf;key="a"'):
            self.assertEqual(result(['"x";' + ps], f, trailers=t), 'failed:component_not_valid:"x";' + ps)
        for ps in ("sf", "bs", "tr"):
            self.assertEqual(result(['"@method";' + ps], f, trailers=t), 'failed:component_not_valid:"@method";' + ps)
            for v in ("?0", "1", '"a"', "a", ":AAAA:", "@1", "1.0"):
                self.assertEqual(result(['"x";%s=%s' % (ps, v)], f, trailers=t), "failed:signature_input_malformed", (ps, v))
            self.assertEqual(result(['"x";%s;req' % ps], f, trailers=t), "failed:signature_input_malformed")    # 2.4

    def test_one_component_whatever_the_order_of_its_parameters(self):
        f = [["Priority", "u=1"]]
        for a, b in (('"priority";tr;bs', '"priority";bs;tr'), ('"priority";sf;tr', '"priority";tr;sf'),
                     ('"priority";key="u";tr', '"priority";tr;key="u"'), ('"priority";bs', '"priority";bs'),
                     ('"priority";key="u";sf', '"priority";sf;key="u"')):
            self.assertEqual(result([a, b], f, trailers=f), "failed:signature_input_malformed", a)
        self.assertEqual(result(['"priority";bs;req', '"priority";req;bs'], f, response=[]), "failed:signature_input_malformed")
        self.assertEqual(result(['"priority";bs', '"x";bs'], f + [["X", "a"]], [":dT0x:", ":YQ==:"]), "verified")   # two names
        c = ['"priority"', '"priority";sf', '"priority";bs', '"priority";tr', '"priority";sf;tr', '"priority";tr;bs',
             '"priority";key="u";tr', '"priority";key="i";tr']
        self.assertEqual(result(c, f, ["u=1", "u=1", ":dT0x:", "i, u=2", "i, u=2", ":aQ==:, :dT0y:", "2", "?1"],
                                [["Priority", "i"], ["priority", "u=2"]]), "verified")

    def test_every_scalar_is_written_as_rfc_9651_4_1_says(self):
        """SPEC 10.3 (e): a member read with `key`, and the signature parameters (until 10.3 a Decimal kept its leading
        zeros and its negative zero)"""
        for raw, want in (("00.50", "0.5"), ("-00.5", "-0.5"), ("-0.0", "0.0"), ("-00.000", "0.0"), ("0.001", "0.001"),
                          ("010.100", "10.1"), ("999999999999.999", "999999999999.999"), ("1.0", "1.0"), ("007", "7"),
                          ("-0", "0"), ("-042", "-42"), ("000000000000000", "0"), ("@001", "@1"), ("@-0", "@0"),
                          ("@-01", "@-1"), ('"a\\"\\\\ b"', '"a\\"\\\\ b"'), ('%"%c3%bc%25%22 a"', '%"%c3%bc%25%22 a"'),
                          ('%"%61"', '%"a"'), ("T/a:b", "T/a:b"), (":YQ:", ":YQ==:"), ("?0", "?0"), ("?1", "?1")):
            f = [["X", "a=%s;p=%s, b=( %s  %s;p=%s )" % ((raw,) * 5)]]
            p = "" if want == "?1" else "=" + want          # 4.1.1.2: a parameter that is true has no value
            c = ['"x";key="a"', '"x";key="b"']
            good = ["%s;p%s" % (want, p), "(%s %s;p%s)" % (want, want, p)]
            self.assertEqual(result(c, f, good), "verified", raw)
            if raw != want:
                self.assertEqual(result(c, f, [good[0].replace(want, raw), good[1]]), "failed:signature_invalid", raw)
            for said, r in ((p, "verified"), ("=" + raw, "verified" if "=" + raw == p else "failed:signature_invalid")):
                line = '("x");keyid="k";x=%s' % raw          # an unknown signature parameter: in the base, as serialized
                base = '"x": 1\n"@signature-params": ("x");keyid="k";x%s' % said
                ex = {"request": {"method": "GET", "target_uri": "https://a.example/p", "fields": [
                    ["X", "1"], ["Signature-Input", "s=" + line],
                    ["Signature", "s=:%s:" % b64(sol.ed25519_sign(ED_SEED, base.encode()))]]}}
                self.assertEqual(h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"][0]["result"], r, raw)

    def test_order_of_parameters_without_sf_bs_tr(self):
        """RFC 9421 2, SPEC 10.3 (e): one component in two orders is repeated; in either order alone it is signed as
        received"""
        f = [["X", "a=1, b=2"]]
        a, b = '"x";key="a";req', '"x";req;key="a"'
        self.assertEqual(result([a, b], f, ["1", "1"], response=[]), "failed:signature_input_malformed")
        for c in (a, b):
            self.assertEqual(result([c, '"x";key="b";req', '"x";req'], f, ["1", "2", "a=1, b=2"], response=[]), "verified")
        ex = {"request": {"method": "GET", "target_uri": "https://a.example/p?a=1", "fields": [["X", "1"]]}, "response": {
            "status": 200, "fields": [["Signature-Input", 's=("@query-param";name="a";req "@query-param";req;name="a");keyid="k"'],
                                      ["Signature", "s=:AAAA:"]]}}
        self.assertEqual(h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"][0]["result"],
                         "failed:signature_input_malformed")

    def test_req_reads_the_request_and_its_trailers(self):
        c = ['"x";req;bs', '"x";tr;req', '"x";tr', '"priority";sf;req']
        ex = {"request": {"method": "GET", "target_uri": "https://a.example/p", "trailers": [["X", "rq-t"]],
                          "fields": [["X", "rq"], ["Priority", "u=1 ,i"]]},
              "response": {"status": 200, "fields": [["X", "rs"]], "trailers": [["X", "rs-t"]]}}
        p = '(%s);keyid="k"' % " ".join(c)
        base = '"x";req;bs: :cnE=:\n"x";tr;req: rq-t\n"x";tr: rs-t\n"priority";sf;req: u=1, i\n"@signature-params": ' + p
        ex["response"]["fields"] += [["Signature-Input", "s=" + p],
                                     ["Signature", "s=:%s:" % b64(sol.ed25519_sign(ED_SEED, base.encode()))]]
        got = lambda: h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"][0]["result"]   # noqa: E731
        self.assertEqual(got(), "verified")
        del ex["request"]["trailers"]
        self.assertEqual(got(), 'not_evaluated:trailers_not_recorded:"x";tr;req')


def md_bundle():
    """the example of x402 http.md @0aee759 (sources/http_20261025), as in tests/test_http.py"""
    with open(os.path.join(ROOT, "sources", "http_20261025", "http.md"), encoding="utf-8") as fh:
        md = fh.read()
    raw = dict(reversed(re.findall(r"^(PAYMENT-[A-Z]+): (\S+)$", md, re.M)))
    req, pay, done = [json.loads(b) for b in re.findall(r"```json\n(.*?)```", md, re.S)][:3]
    return {"bundle_version": "apc-0.3", "payment_payload": pay, "payment_required": req, "settlement": done, "exchange": {
        "request": {"method": "POST", "target_uri": "https://api.example.com/premium-data",
                    "fields": [["PAYMENT-SIGNATURE", raw["PAYMENT-SIGNATURE"]]]},
        "response": {"status": 200, "fields": [["Content-Type", "application/json"],
                                               ["PAYMENT-RESPONSE", raw["PAYMENT-RESPONSE"]]]}}}


class Trailers(unittest.TestCase):
    def test_absent_is_not_empty(self):
        for ps in ("tr", "tr;bs", "sf;tr", 'key="a";tr'):
            i = '"priority";' + ps
            f = [["Priority", "a=1"]]                       # a header of that name never stands in for the trailer
            self.assertEqual(result([i], f), "not_evaluated:trailers_not_recorded:" + i)
            self.assertEqual(result([i], f, trailers=[]), "failed:component_not_in_message:" + i)
            self.assertEqual(result([i], f, trailers=[["X", "1"]]), "failed:component_not_in_message:" + i)
        self.assertEqual(result(['"x"'], [], trailers=[["X", "1"]]), 'failed:component_not_in_message:"x"')

    def test_a_contradicted_window_still_fails(self):
        """SPEC 10.1 (a): whether the label is judged or not"""
        self.assertEqual(result(['"x";tr'], [], params=';created=2;expires=1;keyid="k"'), "failed:expires_before_created")

    def test_signature_fields_in_the_trailers(self):
        """RFC 9421 4.1, 4.2: "MAY include the Signature[-Input] field as a trailer"; labels unique in the message"""
        p = '("expires";tr);keyid="k"'
        s = "s=:%s:" % b64(sol.ed25519_sign(ED_SEED, ('"expires";tr: 1\n"@signature-params": ' + p).encode()))
        i, g, x = ["Signature-Input", "s=" + p], ["signature", s], ["Expires", "1"]
        for head, tail, want in (([i, g], [x], ["verified"]), ([i], [x, g], ["verified"]), ([g], [i, x], ["verified"]),
                                 ([], [x, i, g], ["verified"]), ([i, g], [x, g], ["failed:signature_input_malformed"]),
                                 ([i, g], [x, i], ["failed:signature_input_malformed"]),
                                 ([i], [x], ["failed:signature_missing"]), ([], [x, g], ["failed:signature_without_input"]),
                                 ([i, g], [x, ["Signature", "t=:AAAA:"]], ["verified", "failed:signature_without_input"]),
                                 ([], [x], [])):
            ex = {"request": {"method": "GET", "target_uri": "https://a.example/p", "fields": [["H", "1"]] + head, "trailers": tail}}
            self.assertEqual([e["result"] for e in h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"]], want)
            ex["response"] = dict(status=200, fields=head, trailers=tail)
            del ex["request"]["trailers"]
            ex["request"]["fields"] = [["H", "1"]]
            self.assertEqual([e["result"] for e in h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"]], want)

    def test_grammar(self):
        for where in ("request", "response"):
            for bad in (None, {}, "", [["X"]], [["X", 1]], [["X", " a"]], [["X", "a\r\nb"]], [["X", "\xe9"]], [["X:", "a"]],
                        [["", "a"]], [["X", "a"]] * 257):
                d = md_bundle()
                d["exchange"][where]["trailers"] = bad
                with self.assertRaisesRegex(av.Refusal, r"^exchange\.%s\.trailers" % where, msg=repr(bad)[:60]):
                    av.verify_bundle(d)
            d = md_bundle()
            d["exchange"][where]["trailer"] = []            # closed: no other name
            with self.assertRaises(av.Refusal):
                av.verify_bundle(d)

    def test_no_other_check_reads_them(self):
        want = av.verify_bundle(md_bundle())
        self.assertEqual([want["checks"][c] for c in ("X1", "X2", "X3", "X4", "X6")], ["verified"] * 5)   # they do read
        d = md_bundle()
        d["exchange"]["request"]["trailers"] = [list(x) for x in d["exchange"]["request"]["fields"]] + [["Content-Digest", "x"]]
        d["exchange"]["response"]["trailers"] = [["Payment-Response", "!"], ["Content-Digest", "x"], ["Content-Type", "x"]]
        self.assertEqual(av.verify_bundle(d), want)
        d["exchange"]["response"]["trailers"] = [["X", "a"]] * 256
        self.assertEqual(av.verify_bundle(d), want)


# ------------------------------------------------------------------ generated values: one structure, two spellings
def number(r):
    n, f = r.choice([0, 1, 7, 10, 999, 123456789012]), r.choice(["0", "5", "05", "001", "25"])
    neg = r.random() < .3
    z = "0" * r.randint(0, 2) if len(str(n)) < 9 else ""
    if r.random() < .5:
        return ("-" if neg and n else "") + str(n), ("-" if neg else "") + z + str(n)
    tail = "0" * r.randint(0, 3 - len(f))
    return ("-" if neg and (n or f != "0") else "") + "%d.%s" % (n, f), ("-" if neg else "") + z + "%d.%s" % (n, f) + tail


def bare(r):
    """(canonical, loose) spellings of one bare item"""
    k = r.randrange(7)
    if k < 2:
        return number(r)
    if k == 2:
        s = "".join(r.choice('ab ,;="\\()') for _ in range(r.randint(0, 5)))
        return ('"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"',) * 2
    if k == 3:
        return (r.choice(["a", "*", "Text/Plain", "a:b", "x-y.z", "T!#$%&'*+^_`|~"]),) * 2
    if k == 4:
        b = bytes(r.randrange(256) for _ in range(r.randint(0, 5)))
        c = base64.b64encode(b).decode()
        return ":%s:" % c, ":%s:" % (c.rstrip("=") if r.random() < .5 else c)
    if k == 5:
        return (r.choice(["?0", "?1", '%"a%c3%bc %25"', '%""']),) * 2
    n = r.choice([0, 1, 1688169599, -62135596800])
    return "@%d" % n, "@%s%s%d" % ("-" if n < 0 else "", "0" * r.randint(0, 2), abs(n))


def sp(r, chars=" "):
    return "".join(r.choice(chars) for _ in range(r.choice([0, 0, 1, 2])))


def params(r):
    """parameters; a repeated key keeps the place of the first and the value of the last (RFC 9651 4.2.3.2)"""
    d, loose = {}, ""
    for _ in range(r.choice([0, 0, 1, 2, 3])):
        k = r.choice(["a", "b", "q", "*x", "a-b.c_1"])
        c, x = ("?1", r.choice(["", "=?1"])) if r.random() < .3 else (lambda t: (t[0], "=" + t[1]))(bare(r))
        d[k] = c
        loose += ";" + sp(r) + k + x
    return "".join(";" + k + ("" if c == "?1" else "=" + c) for k, c in d.items()), loose


def item(r):
    (c, x), (pc, px) = bare(r), params(r)
    return c + pc, x + px


def member(r):
    if r.random() < .6:
        return item(r)
    it, (pc, px) = [item(r) for _ in range(r.randint(0, 3))], params(r)
    return ("(" + " ".join(c for c, _ in it) + ")" + pc,
            "(" + sp(r) + "".join(x + " " + sp(r) for _, x in it) + ")" + px)


def value(r, kind):
    """(canonical value, loose field lines)"""
    if kind == "item":
        c, x = item(r)
        return c, [x]
    ms, d = [], {}
    for i in range(r.randint(1, 5)):
        c, x = member(r)
        if kind == "dictionary":
            k = r.choice(["a", "b", "u", "*", "k-1"])
            if r.random() < .3:
                c, x = params(r)
                d[k], x = k + c, k + r.choice(["", "=?1"]) + x
            else:
                d[k], x = (k + c[2:] if c.startswith("?1") else k + "=" + c), k + "=" + x
        else:
            d[i] = c
        ms.append(x)
    lines = [ms[0]]
    for x in ms[1:]:
        if r.random() < .3:
            lines.append(x)                                 # a new field line
        else:
            lines[-1] += sp(r, " \t") + "," + sp(r, " \t") + x
    return ", ".join(d.values()), lines


NAMES = {"item": "Deprecation", "list": "Accept-CH", "dictionary": "Priority"}


class Generated(unittest.TestCase):
    def test_sf_against_the_structure(self):
        r, loose = random.Random(9651), 0
        for n in range(6000):
            kind = r.choice(sorted(NAMES))
            want, lines = value(r, kind)
            self.assertEqual(h.ser_field(", ".join(lines), kind), want, lines)
            self.assertEqual(h.ser_field(want, kind), want)             # canonical: serialized again, the same
            loose += want != ", ".join(lines)
            if n % 60 == 0:                                             # the whole of X7, with a signature
                name = NAMES[kind]
                tr = r.random() < .5
                f = [[name, x] for x in lines]
                i = '"%s";sf%s' % (name.lower(), ";tr" if tr else "")
                self.assertEqual(result([i], [] if tr else f, [want], f if tr else None), "verified", lines)
        self.assertGreater(loose, 2000)                                 # the spellings do differ

    def test_bs_keeps_the_lines(self):
        """the value decodes to the lines it was made of, for any lines of the grammar (RFC 9421 2.1.3)"""
        r = random.Random(2113)
        for n in range(300):
            lines = ["".join(r.choice('a, :="\\\t~;') for _ in range(r.randint(0, 8))).strip(" \t") for _ in range(r.randint(1, 5))]
            want = ", ".join(":%s:" % b64(x.encode()) for x in lines)
            f = [[r.choice(["X", "x"]), x] for x in lines]
            f.insert(r.randrange(len(f) + 1), ["Y", "z"])
            self.assertEqual(result(['"x";bs'], f, [want]), "verified", lines)
            merged = [["X", ", ".join(lines).strip()]]
            self.assertEqual(result(['"x";bs'], merged, [want]),
                             "verified" if len(lines) == 1 else "failed:signature_invalid", lines)

    def test_any_input_gives_a_result(self):
        r, seen = random.Random(1211), set()
        chars = 'ab1.,;=()"\\ \t?:@%*-'
        for _ in range(3000):
            kind = r.choice(sorted(NAMES))
            lines = value(r, kind)[1]
            for _ in range(r.randint(0, 2)):
                j = r.randrange(len(lines))
                k = r.randint(0, len(lines[j]))
                lines[j] = (lines[j][:k] + r.choice(["", r.choice(chars)]) + lines[j][k + r.randint(0, 1):]).strip(" \t")
            ps = r.sample(["sf", "bs", "tr", 'key="a"', "req", "sf=?0"], r.randint(1, 3))
            f = [[NAMES[kind], x] for x in lines]
            i = '"%s";%s' % (NAMES[kind].lower(), ";".join(ps))
            got = result([i], f, trailers=r.choice([None, [], f]), response=r.choice([None, f]))
            self.assertRegex(got, RESULT)
            self.assertNotEqual(got, "verified")
            seen.add(":".join(got.split(":")[:2]))
        self.assertEqual(seen, {"failed:signature_invalid", "failed:signature_input_malformed", "failed:component_not_valid",
                                "failed:component_not_in_message", "failed:component_not_a_dictionary",
                                "failed:component_not_its_structured_type", "not_evaluated:trailers_not_recorded"})


class Cost(unittest.TestCase):
    def test_a_member_is_serialized_once_for_64_labels(self):
        """SPEC 29.2: until 10.3 once per label (2 MB of one Inner List under 64 labels: 47 s of CPU)"""
        fields = [["X", "a=(1 2), b=(3)"], ["Signature-Input", ", ".join('s%d=("x";key="a" "x";key="b");keyid="k"' % i for i in range(64))],
                  ["Signature", ", ".join("s%d=:%s==:" % (i, "A" * 86) for i in range(64))]]
        ex = {"request": {"method": "GET", "target_uri": "https://a.example/p", "fields": fields}}
        with mock.patch.object(h, "ser_member", side_effect=h.ser_member) as m:
            s = h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"]
        self.assertEqual(({x["result"] for x in s}, len(s), m.call_count), ({"failed:signature_invalid"}, 64, 2))

    def test_sf_is_serialized_once_for_64_labels(self):
        """SPEC 29.2: a field is parsed once per check, not once per label"""
        for val, want in (("a, b", "failed:signature_invalid"), ("a b", 'failed:component_not_its_structured_type:"accept-ch";sf')):
            fields = [["Accept-CH", val], ["Signature-Input", ", ".join('s%d=("accept-ch";sf);keyid="k"' % i for i in range(64))],
                      ["Signature", ", ".join("s%d=:%s==:" % (i, "A" * 86) for i in range(64))]]
            ex = {"request": {"method": "GET", "target_uri": "https://a.example/p", "fields": fields}}
            with mock.patch.object(h, "ser_field", side_effect=h.ser_field) as m:
                s = h.check({"payment_payload": {}, "exchange": ex}, KS)[2]["signatures"]
            self.assertEqual(({x["result"] for x in s}, len(s), m.call_count), ({want}, 64, 1))


if __name__ == "__main__":
    unittest.main()
