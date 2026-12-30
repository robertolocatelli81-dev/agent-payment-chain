"""SPEC 32.52: an HTTP reply cut before its end is an error and says so; a number written with digits other than 0 to 9 is no JSON number, on every Python."""
import contextlib
import http.server
import json
import json.scanner
import threading
import unittest
import urllib.request
from unittest import mock

import apc_registry
import apc_siglib

apc_siglib.guard("tests", False)
import apc_verify  # noqa: E402


@contextlib.contextmanager
def server(raw):
    """One that writes `raw`, head included, and closes."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.wfile.write(raw)
            self.close_connection = True

        def log_message(self, *a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    try:
        yield "http://127.0.0.1:%d/" % s.server_port
    finally:
        s.shutdown()
        s.server_close()
        t.join()


class Replies(unittest.TestCase):
    def get(self, raw, limit=100):
        with server(raw) as url, urllib.request.urlopen(url, b"{}", timeout=10) as r:
            return apc_siglib.read_reply(r, limit)

    def test_a_reply_cut_before_its_end(self):
        self.assertEqual(self.get(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345"), b"12345")
        self.assertEqual(self.get(b"HTTP/1.1 200 OK\r\n\r\n12345"), b"12345")                    # no length stated: nothing to compare
        self.assertEqual(self.get(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789", 4), b"12345")       # over the limit: the caller says so
        self.assertEqual(self.get(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n12\r\n0\r\n\r\n"), b"12")
        with self.assertRaisesRegex(OSError, "before its Content-Length"):
            self.get(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n12345")
        with self.assertRaisesRegex(OSError, "before its end"):
            self.get(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12")

    def test_the_register_names_a_cut_reply(self):
        """before 0.27.0: `the reply is not an RFC 3161 TimeStampResp`, or a traceback for a cut chunk"""
        for raw in (b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n12345", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n12"):
            with server(raw) as url, mock.patch.object(apc_registry, "tsa_trust", return_value=(None, None)), self.assertRaisesRegex(apc_registry.Bad, "no reply: OSError"):
                apc_registry.tsa_stamp(url, None, "11" * 32)

    def test_digits_of_another_script(self):
        """json without its C module, as some builds of Python have it: up to 3.11 its pattern of a number takes any digit"""
        self.assertEqual(apc_verify.strict_json('[12, 1.5, -3, 1e2]'), [12, 1.5, -3, 100.0])
        for text in ('[1\u0662]', '[1.\u0665]', '[1e\u0662]'):
            with mock.patch.object(json.decoder.scanner, "make_scanner", json.scanner.py_make_scanner):
                with self.assertRaises((ValueError, apc_verify.Refusal)):
                    apc_verify.strict_json(text)
                with self.assertRaises(ValueError):
                    json.loads(text, parse_int=apc_siglib.json_int, parse_float=apc_siglib.json_float)
        self.assertRaises(ValueError, apc_siglib.json_int, "1\u0662")
        self.assertRaises(ValueError, apc_siglib.json_float, "1.\u0665")


if __name__ == "__main__":
    unittest.main()
