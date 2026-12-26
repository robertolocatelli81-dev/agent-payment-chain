"""SPEC 32.29 (0.22.1), the cases the review of 2026-12-26 found untested: each test fails under one change of a new line
that tests/test_amend0221.py and the rest of the suite let pass (an argument too many dropped in silence, the two new
members of `show` exchanged, a time in the digits of another script, the exit status of a failed set)."""
import glob
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import apc_batch  # noqa: E402
import apc_registry as rg  # noqa: E402
import apc_report as rp  # noqa: E402
import apc_verify as av  # noqa: E402
from tests.test_amend0221 import run  # noqa: E402


class ArgumentsCounted(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.seed, self.rep, self.signed = (os.path.join(d.name, n) for n in ("seed", "r.json", "s.json"))
        for p, text in ((self.seed, "07" * 32), (self.rep, '{"a":1}')):
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        text = run(rp.main, "sign", self.seed, self.rep)[1]
        with open(self.signed, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        self.pub = json.loads(text)["public_key"]

    def test_one_argument_too_many_or_too_few(self):
        self.assertEqual(run(rp.main, "verify", self.signed, self.pub)[0], 0)      # control
        for args in (("verify", self.signed, self.pub, self.rep), ("verify", self.signed, self.pub, self.pub),
                     ("policy", self.rep), ("policy", self.rep, self.rep, self.rep),
                     ("policy", self.rep, self.rep, self.rep, "--payment-required", self.rep)):
            self.assertEqual(run(rp.main, *args)[0], 64, args)

    def test_an_option_is_not_a_value(self):
        for args in (("verify", self.signed, "--keys", "--keys"), ("sign", self.seed, self.rep, "--signed-at", "--signed-at"),
                     ("policy", self.rep, self.rep, "--payment-required", "--payment-required")):
            self.assertEqual(run(rp.main, *args)[0], 64, args)


class BatchExit(unittest.TestCase):
    def test_each_verdict_has_its_exit_status(self):
        for verdict, code in (("set_consistent", 0), ("set_failed", 1), ("set_incomplete", 3), ("anything_else", 3)):
            with mock.patch.object(apc_batch, "check_set", return_value={"verdict": verdict}):
                self.assertEqual(run(apc_batch.main, os.path.join(ROOT, "no_such_file.json"))[0], code, verdict)


class Show(unittest.TestCase):
    ENTRY = {"seq": 4, "body": {"declared": {"gps": {}, "clock_utc": "2026-12-26T10:00:00.000000Z",
                                             "place": {"status": "not_given"}, "region": None, "local": None},
                                "proven": {"verdict": "chain_verified", "report_sha256": "0" * 64, "rerun": None},
                                "tz": {"tzdata_version": "unknown"}}}

    def test_the_two_members_are_not_exchanged(self):
        s = rg.summary(self.ENTRY, [], {4: ("2026-12-26T10:00:02.005000Z", "2.005000")})
        self.assertEqual((s["check_time_proven_not_after"], s["check_time_accuracy_seconds"]),
                         ("2026-12-26T10:00:02.005000Z", "2.005000"))
        s = rg.summary(self.ENTRY, [], {})                                         # no token for this check
        self.assertEqual((s["check_time_proven_not_after"], s["check_time_accuracy_seconds"]), (None, None))

    def test_show_asks_the_token(self):
        """`show` gives each time-stamp entry to _not_after: with genTime alone the accuracy would be lost again."""
        body = {"of_seq": 4, "token_b64": "AA==", "gen_time_utc": "2026-12-26T10:00:00.000000Z"}
        entries = [{"kind": "timestamp", "body": body, "hash": "h"}]
        with tempfile.TemporaryDirectory() as d:
            reg = os.path.join(d, "r.jsonl")
            with open(reg, "wb"):
                pass
            with mock.patch.object(rg, "read_register", return_value=(entries, None)), \
                    mock.patch.object(rg, "_not_after", return_value=("L", "A")) as asked:
                code, out = run(rg.main, "show", reg)
        self.assertEqual((code, json.loads(out)["checks"]), (0, []))
        asked.assert_called_once_with(body)


class RegisterOfOneUser(unittest.TestCase):
    """SPEC 32.29 (e): the new register is for its user alone, and nothing else is left in its folder."""
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir, self.reg = d.name, os.path.join(d.name, "reg.jsonl")

    def test_for_this_user_alone(self):
        rg.cmd_init(self.reg)
        self.assertEqual(os.listdir(self.dir), ["reg.jsonl"])
        self.assertEqual(len(rg.read_register(self.reg)[0]), 1)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.reg).st_mode) & 0o077, 0)
            return
        sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")     # as the core's own tests read it
        out = subprocess.run([os.path.join(sysdir, "icacls.exe"), self.reg], capture_output=True).stdout.decode("utf-8", "replace")
        who = subprocess.run([os.path.join(sysdir, "whoami.exe")], capture_output=True).stdout.decode("utf-8", "replace").strip()
        aces = [x.strip() for x in out.replace(self.reg, "", 1).splitlines() if re.search(r":\(", x)]
        self.assertEqual(len(aces), 1, out)                    # the access list went with the file through os.rename
        name, _, rights = aces[0].partition(":")
        self.assertEqual((name.lower(), rights), (who.lower(), "(F)"), out)

    def test_never_over_a_file(self):
        rg.cmd_init(self.reg)
        with open(self.reg, "rb") as fh:
            first = fh.read()
        with self.assertRaises(OSError):
            rg.cmd_init(self.reg)
        with open(self.reg, "rb") as fh:
            self.assertEqual(fh.read(), first)
        self.assertEqual(os.listdir(self.dir), ["reg.jsonl"])  # on Windows: the new file at the random name is removed

    @unittest.skipIf(os.name == "nt", "there the lines run for real, in the two tests above")
    def test_the_lines_of_windows_run(self):
        """The branch of os.name "nt" with the access list replaced by a record of the call: created at a random name
        with the access list set before a byte is written, then renamed."""
        import ctypes.wintypes  # noqa: F401  before os.name is "nt", as the core's tests do
        from nucleo import files
        seen = []

        def owner_only(path, folder):
            seen.append((os.path.basename(path)[:13], os.path.getsize(path), folder))
        with mock.patch.object(files, "_owner_only", owner_only), mock.patch.object(os, "name", "nt"):
            rg.cmd_init(self.reg)
        self.assertEqual(seen, [("apc-register-", 0, False)])
        self.assertEqual(os.listdir(self.dir), ["reg.jsonl"])
        self.assertEqual(len(rg.read_register(self.reg)[0]), 1)


class AsciiDigitsOnly(unittest.TestCase):
    OTHER = "2026-12-٢٦T00:00:00Z"                    # ARABIC-INDIC DIGIT TWO, SIX: \d takes them, int() reads 26

    def test_no_pattern_of_the_verifier_uses_backslash_d(self):
        """Every pattern of the modules, not only the three the first test names: a `\\d` written again fails here."""
        for path in sorted(glob.glob(os.path.join(ROOT, "apc_*.py")) + glob.glob(os.path.join(ROOT, "nucleo", "*.py"))):
            with open(path, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    self.assertNotIn("\\d", line, "%s:%d" % (os.path.basename(path), n))

    def test_a_time_in_other_digits_is_refused(self):
        self.assertTrue(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", self.OTHER))   # control: \d took it
        self.assertIsNone(rg.GPSD_TIME.match(self.OTHER))
        doc = {"chain_tx": {}, "provenance": {"chain_tx": {"source": "s", "fetched": self.OTHER}}}
        with self.assertRaisesRegex(av.Refusal, "fetched"):
            av.provenance(doc)
        doc["provenance"]["chain_tx"]["fetched"] = "2026-12-26T00:00:00Z"
        self.assertEqual(av.provenance(doc)[0], doc["provenance"])                 # control


class MeasuredTokens(unittest.TestCase):
    """SPEC 32.29 (g): the 73 rows as measured again on 2026-12-26 by the review, with another reader and other
    endpoints. test_amount_rules takes the address, the name and the version from the table itself, so a row with a
    wrong digit, or no row at all, passed it. The separator is the one of the row's name, version, chain and address:
    64 of the 73 tokens give it from DOMAIN_SEPARATOR(), the other 9 have no such function and took a signature under it."""
    # (network, asset): (symbol, decimals, EIP-712 domain separator)
    ROWS = {
        ("eip155:84532", "0x808456652fdb597867f38412077a9182bf77359f"): ("EURC", 6, "0f014fc929bd4eb3577a01319a281f49da27c70057520f1e1debc8272d1ac57e"),
        ("eip155:9745", "0xb8ce59fc3717ada4c02eadf9682a9e934f625ebb"): ("USDT0", 6, "9b623ce5cf92b52a645d79ae1a57a50aa3d0506ebc752db1847ef4f21c7f8461"),
        ("eip155:988", "0x779ded0c9e1022225f8e0630b35a9b54be713736"): ("USDT0", 6, "f21cc02b28f1a6c8d5ae07aaf9d8954535a11acbaf36923aef1b21d0fc27b221"),
        ("eip155:2201", "0x78cf24370174180738c5b8e352b6d14c83a6c9a9"): ("USD\u20ae0", 6, "51b2f5f7a57a74ea3ce0d8f747d2b870190416bf6d25cf3c54bf2340d0411029"),
        ("eip155:1", "0x1abaea1f7c830bd89acc67ec4af516284b1bc33c"): ("EURC", 6, "99f188f447f0c6eaf68589359cd2ead8c2faaaaee984ab926fdb734d0040073b"),
        ("eip155:1", "0x70e8de73ce538da2beed35d14187f6959a8eca96"): ("XSGD", 6, "fc7bf3be3188dcd4191ed8ae6936df374db363aaed8b02049baa97dabd3bce1f"),
        ("eip155:1", "0xc08e7e23c235073c6807c2efe7021304cb7c2815"): ("XUSD", 6, "e0f204fe509ccf5a048e626ff927dabc549e944a46dba05ea6c9e27e8cc7da33"),
        ("eip155:14", "0xe7cd86e13ac4309349f30b3435a9d337750fc82d"): ("USD\u20ae0", 6, "4c53d754dcb2f406ecf83695856d8c10b13296a318d9a481043412bf253d43ae"),
        ("eip155:25", "0x3d7f2c478aafdb65542bcb44bceec05849999d2d"): ("USDC", 6, "dc920f27f78b02ee063db3e32126151a4cbc26af0cc69fc4dae670e0531f22c1"),
        ("eip155:25", "0xa6de01a2d62c6b5f3525d768f34d276652c554c8"): ("EURC", 6, "2e003558eeca85203587db54cfa95e671153e979919f49338dd68b2efcbb232d"),
        ("eip155:51", "0xb5ab69f7bbada22b28e79c8ffaece55ef1c771d4"): ("USDC", 6, "3835afe643ce123f3bc71a8e3123e24651d2d4309bbf3ba58329a1db60b9b2c3"),
        ("eip155:56", "0xf81ac2e1a0373dde1bce01e2fe694a9b7e3bfcb9"): ("XUSD", 6, "365ed89108c74c35855bc9fe1d4a63f998fe58df089d91472651e4b1c427598b"),
        ("eip155:130", "0x078d782b760474a361dda0af3839290b0ef57ad6"): ("USDC", 6, "565b4c4095d739dada6adeb9a89bc6dc4d102500ebd4a88bef1ec1d0f69d83b8"),
        ("eip155:137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"): ("USDC", 6, "caa2ce1a5703ccbe253a34eb3166df60a705c561b44b192061e28f2a985be2ca"),
        ("eip155:137", "0xdc3326e71d45186f113a2f448984ca0e8d201995"): ("XSGD", 6, "76d62e6e15f3dd69a524201f203e0f0a78a73ca0af091cde20f8fcd975ec64b7"),
        ("eip155:146", "0x29219dd400f2bf60e5a23d13be72b486d4038894"): ("USDC", 6, "47ff53f4cb866f027068ac56dedd98f6818c3ea4f1f60a1850d746944543ac12"),
        ("eip155:196", "0xb6ceceab302e2e4948951ee7843fc24e92933061"): ("USDC", 6, "c139aad82c94d0c30c92d2422f0805afad2a7b3e0c183678f5d96239acddc605"),
        ("eip155:324", "0x1d17cbcf0d6d143135ae902365d2e5e2a16538d4"): ("USDC", 6, "d9e272e79c93b6cd9ea1c49ca7650944094be6dda16adbb68986420bde637dcc"),
        ("eip155:338", "0x31f7538adb53cf16350e6b0c89d03d91b7d12c46"): ("EURC", 6, "c3f4be4982fbea3a10cf72f74962b9510e58400642cb9646286c153843d84466"),
        ("eip155:338", "0xeb33dc5fac03833e132593659e1de7256ab59794"): ("USDC", 6, "e8fa05a5c2f00d2c995d44f86e3c4c8fe04a4e820bb3d67c7f6762a7d886dfd2"),
        ("eip155:480", "0x1c60ba0a0ed1019e8eb035e6daf4155a5ce2380b"): ("EURC", 6, "b37c0093d90177d6cd31d2d13d126d322e6845b2404696c7ff3a30fbdd0fce1f"),
        ("eip155:480", "0x79a02482a880bce3f13e09da970dc34db4cd24d1"): ("USDC", 6, "936533d5f85622a8261854e20bb87f4e849dde486f429bc1fb66202b7cde09ec"),
        ("eip155:998", "0x2b3370ee501b4a559b57d449569354196457d8ab"): ("USDC", 6, "f26c39ac3b2040472381fddbd35212755a23586ffb86e608e151af6caa1d465e"),
        ("eip155:999", "0xb88339cb7199b77e23db6e890353e22632ba630f"): ("USDC", 6, "70a72998ad787d1a9152a8f88ccfe0766b1cb293b6b4011b34523035da10b0a3"),
        ("eip155:1301", "0x31d0220469e10c4e71834a79b1f276d740d3768f"): ("USDC", 6, "2a1fda83efdd0b06cf1a15e7ee9aa85aa7a1612ae5af0c599ecc6609e6afafa1"),
        ("eip155:1328", "0x4fcf1784b31630811181f670aea7a7bef803eaed"): ("USDC", 6, "154bb5980ce1d584a1067dc67730720e6046d0364a2ade0b692dd488e71fe653"),
        ("eip155:1329", "0xe15fc38f6d8c56af07bbcbe3baf5708a2bf42392"): ("USDC", 6, "0a19136106ae98d2c245cbbd451f3cb2bbbb1670e1ee191abacb5a5e255c0255"),
        ("eip155:1439", "0x0c382e685bbeefe5d3d9c29e29e341fee8e84c5d"): ("USDC", 6, "1be608619e63c5c161c99fc0aa20e10608108d4afbe66a75fed7a9428cf07bf5"),
        ("eip155:1776", "0xa00c59ff5a080d2b954d0c75e46e22a0c371235a"): ("USDC", 6, "95a1470c743949357795250dd5fe182b90d3a00e1a6eec8bc0cac69d42ae4113"),
        ("eip155:1952", "0xdec90b78111ba2fc6fc6d84d8b9ec159a2d4b9b3"): ("USDC", 6, "0c1e5ad297403c9eb03225f1a56e02bad850d8a268722362a5a1ad00cb6eb140"),
        ("eip155:2818", "0xcfb1186f4e93d60e60a8bdd997427d1f33bc372b"): ("USDC", 6, "160b84354139e5cd6e3d828fd0899bda6c038f25d8c5abb94dcf2fb390e378c0"),
        ("eip155:4663", "0x5fc5360d0400a0fd4f2af552add042d716f1d168"): ("USDG", 6, "7a3d7400b27830f4f91c2c16a082486d67c1befecaec2f53b33f1f35d5b62036"),
        ("eip155:4801", "0x66145f38cbac35ca6f1dfb4914df98f1614aea88"): ("USDC", 6, "098a2a995bf22e1ff883e9a586257a4a7de39135c9f62b98bf4060d6b8de8058"),
        ("eip155:4801", "0xe479eca5740ac65d6e1823bea2f1c08bc14e954f"): ("EURC", 6, "ba9222a783358ae4bbf06432a8c848ecfd2a5e90feb89558ecbd60cefdf5e4fe"),
        ("eip155:5042", "0x3600000000000000000000000000000000000000"): ("USDC", 6, "940506929bba468048a19b567f4f0d534714bc06604b5c3017e5d16785ccdf84"),
        ("eip155:5042", "0xbbe6aab0ed76e90aea0d1cd978ec231c8adcdf8b"): ("GBPA", 6, "6a520abd49cea979a3ae1a2880fdc446d63f24952ec07d371f688478ccffc825"),
        ("eip155:5042", "0xbef5f6d51cb62b58e6a8f77868681825c6fe21c1"): ("EURC", 6, "25fe3beaae16ef5c1cb9757c6efc1bf33f81ecd4c7dae191320372013b7d2175"),
        ("eip155:5042", "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29"): ("JPYC", 18, "ddf908fbf8447323899bc745f579c8631ba0440572d2b953b4fd40bbea833ad6"),
        ("eip155:5042", "0xf197ffc28c23e0309b5559e7a166f2c6164c80aa"): ("MXNB", 6, "73241d0ae927951d99bffe24ba12c01a68a98a1707ccaaae32a38c50e1edf8b2"),
        ("eip155:5042", "0xfb0705023603dc86325b83d9ff6b0da7921fec17"): ("TRYB", 18, "98844d249bc58613fd53dafba3a86969200d09f1ca36c0d1116d48a49efe5522"),
        ("eip155:8453", "0x0a4c9cb2778ab3302996a34befcf9a8bc288c33b"): ("XSGD", 6, "32f80efd11ee6435496bcb8c7417ac93de14c526e1f5f7bdc931861c7a111a6c"),
        ("eip155:9745", "0x2d661c89d812261039af9764eceaaee884f5f67f"): ("USDC", 6, "fa3461fed5cca77ddd7b8ea106c7bd3a0364ce57dbd7ba69e70ace21d77a56c2"),
        ("eip155:9745", "0x3ee196e78d4d4248b849b8e1c7f44c5457fafd2c"): ("EURC", 6, "dec8fbc4ce4e70c564374811d85d4d5222fc9dfca97b02eef1014df1f2778a40"),
        ("eip155:9746", "0x98afa0f93dd993b736399f9074edcebd1985a330"): ("EURC", 6, "44c3e4811fc6ceadb6bd2822bce283e2ac6183f49dc21fdb9deba9621e0d7128"),
        ("eip155:9746", "0xe67fb267022cba8064dd388cc2fed724f3120d9d"): ("USDC", 6, "5a34b72e8e64402d944480afda5e386f7dae7fe70578d7a1f5891c2891cacea1"),
        ("eip155:10143", "0x534b2f3a21130d7a60830c2df862319e593943a3"): ("USDC", 6, "f1090f5a61ddee19528cecc447be0f91c7205fc2b34dd271fc0de87809a0a48d"),
        ("eip155:36900", "0x9cb8142aebbcdc60af7c97af897a67a8f3ca71c2"): ("USDC.e", 6, "4369b2ef8a73be962c9aaf8dcddc38d022dca40af0729d7e4c80a3b44f6698fa"),
        ("eip155:42161", "0xe333e7754a2dc1e020a162ecab019254b9dab653"): ("XSGD", 6, "454b93315e70521270cec15b339de91ad04931ef6c3dd1706c4ee90707d33384"),
        ("eip155:43111", "0xad11a8beb98bbf61dbb1aa0f6d6f2ecd87b35afa"): ("USDC.e", 6, "6fe49ef2438be116233a7505f2b997466e49631ac8e197a2f1f208108d598a11"),
        ("eip155:43113", "0x5425890298aed601595a70ab815c96711a31bc65"): ("USDC", 6, "fe9fa105a0e9629446730e544caa6b8d05d8d4fc93451750dc50e2ddd6d374b3"),
        ("eip155:43113", "0x5e44db7996c682e92a960b65ac713a54ad815c6b"): ("EURC", 6, "b3ef8bca38c6b9787ed4fe10dbf62424e1635faa65e2575d7938387bd1dbc26e"),
        ("eip155:43114", "0x431d5dff03120afa4bdf332c61a6e1766ef37bdb"): ("JPYC", 18, "42cd1182e6e997c999d176326d6a17bea1fe18ea2d53459e791773dbf5dce4c0"),
        ("eip155:43114", "0xb2f85b7ab3c2b6f62df06de6ae7d09c010a5096e"): ("XSGD", 6, "1f07ee7296eb24d6190641c066643468de8ef15618d953754a3ecfcf3dec6528"),
        ("eip155:43114", "0xc891eb4cbdeff6e073e859e987815ed1505c2acd"): ("EURC", 6, "094e957ad84a5711a2d13ea2ddcfe3947fe1704472f07bf8a49718f55a65f4b1"),
        ("eip155:57073", "0x2d270e6886d130d724215a266106e6832161eaed"): ("USDC", 6, "f519297f2d44354cc4501c0409de6f010d00751a8bae0722beac00aeb58b0217"),
        ("eip155:57073", "0x7956db5b0e49d12cf9f1216bbb8f60e2d719a63f"): ("EURC", 6, "2399125d863c4a71f4506e905fbe523cd5320ce7174511bb1a40babcec87e2fe"),
        ("eip155:59144", "0x176211869ca2b568f2a7d4ee941e073a821ee1ff"): ("USDC", 6, "175b79ed2b358e1a27efa17563a81216a922ec7265bbb33e190840dc9e09c633"),
        ("eip155:80002", "0x41e94eb019c0762f9bfcf9fb1e58725bfb0e7582"): ("USDC", 6, "5cddc98319864e897e4469bd1d13c2288c677047b54b8cca12bd342adb6be9eb"),
        ("eip155:81224", "0xd996633a415985dbd7d6d12f4a4343e31f5037cf"): ("USDC", 6, "7216e8bb2125b5b2951e29049edfd4e9a03a7e9f9e916529056564c1740c01a6"),
        ("eip155:98866", "0x222365ef19f7947e5484218551b56bb3965aa7af"): ("USDC", 6, "2518d7d2cb33ed37eaf13d3957bf62c26d622704689a36175665d5b657ce5677"),
        ("eip155:98867", "0xcb5f30e335672893c7eb944b374c196392c19d18"): ("USDC", 6, "80cb41f9e54bab3a19193bfe0fede70779cdabe8437973dd5e57e49ff8ab660a"),
        ("eip155:181228", "0x401ecb1d350407f13ba348573e5630b83638e30d"): ("USDC.e", 6, "770326a81f629cc1072c47674445f4894838dbc10fb9e90abbb0f05c105ba4f2"),
        ("eip155:190415", "0x401ecb1d350407f13ba348573e5630b83638e30d"): ("USDC.e", 6, "ec205e80d13812cd615a90f0751d6abc05df7ebcbb86c5c50e6abb874d53df6a"),
        ("eip155:421614", "0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d"): ("USDC", 6, "85944e1292d007732838d6eadfa67589b78ffcededbd4df60488d0af251308bb"),
        ("eip155:763373", "0x14e4ae1e59676865c8c76362e2d13156880315d6"): ("EURC", 6, "dd44c68c869c6c4c15fd165ce55c4c6209944e3ef8a563579a75131fcd9038f0"),
        ("eip155:763373", "0xfabab97dce620294d2b0b0e46c68964e326300ac"): ("USDC", 6, "1116af707d948e6a3c3e5904ad9eabb4243087bfa0230c8e5607f34fe30a3b75"),
        ("eip155:812242", "0x6d7f141b6819c2c9cc2f818e6ad549e7ca090f8f"): ("USDC", 6, "c1b35888ffe38ff5e2b3e0032c487a7a36027c07e40045432b356bc36de46262"),
        ("eip155:5042002", "0x3600000000000000000000000000000000000000"): ("USDC", 6, "361191522483d32a83e70ae7183b4b9629442c13a78bc9921d6f707911c8c6b0"),
        ("eip155:5042002", "0x89b50855aa3be2f677cd6303cec089b5f319d72a"): ("EURC", 6, "649ec6b0634bd74f28684781d2c9ae49dff14ba3d5f9bb5d70c1e1f0e1ebf160"),
        ("eip155:11142220", "0x01c5c0122039549ad1493b8220cabedd739bc44e"): ("USDC", 6, "23f491197bb8c5ea4fe8dd4c2293b600f073553f9814015e7a5eb57724df9578"),
        ("eip155:11155111", "0x08210f9170f89ab7658f0b5e3ff39b0e03c594d4"): ("EURC", 6, "94cfe799c9cae17cac3300418a4fc1764866b921f66f762b61d5e523fef9e5b6"),
        ("eip155:11155111", "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238"): ("USDC", 6, "b90e5057db141a932946e64d09ccb7ffc9b00bd79fec26f698d29af0c83320a6"),
        ("eip155:11155420", "0x5fd84259d66cd46123540766be93dfe6d43130d7"): ("USDC", 6, "09d038a3e46040fc37eb01174dbbcdb7981fbd8eafd9e1a857b1c67805dfb29e"),
    }

    def test_the_rows_of_g_and_their_separators(self):
        import apc_assets
        import apc_mandate
        from lib.eip712 import domain_separator
        got = {}
        for (net, asset), a in apc_assets.ASSETS.items():
            if a[5] == "32.29 (g)":
                dom = {"name": a[2], "version": a[3], "chainId": int(net.split(":")[1]), "verifyingContract": asset}
                got[(net, asset)] = (a[0], a[1], domain_separator(dom, av.DOMAIN4).hex())
                self.assertIs(a[4], True, net)
                self.assertGreaterEqual(a[1], apc_mandate.ISO4217_EXPONENT[apc_mandate.TOKEN_CURRENCY[a[0]]], net)
        self.assertEqual(got, self.ROWS)
        self.assertEqual(len(apc_assets.ASSETS), 85)
        self.assertEqual({s: apc_mandate.TOKEN_CURRENCY[s] for s in ("USDT0", "USD\u20ae0", "USDC.e", "USDG", "XUSD", "XSGD", "MXNB",
                                                                    "GBPA", "TRYB")},
                         {"USDT0": "USD", "USD\u20ae0": "USD", "USDC.e": "USD", "USDG": "USD", "XUSD": "USD", "XSGD": "SGD",
                          "MXNB": "MXN", "GBPA": "GBP", "TRYB": "TRY"})


class SystemLogInB3(unittest.TestCase):
    """SPEC 32.29 (h) on B3 itself, on a receipt built here: no corpus needed."""
    AU = {"from": "0x" + "aa" * 20, "to": "0x" + "bb" * 20, "value": 5}

    @staticmethod
    def pad(a):
        return "0x" + "0" * 24 + a[2:]

    def system(self, factor=10 ** 12):
        return {"address": "0x" + "ff" * 19 + "fe", "data": "0x%064x" % (self.AU["value"] * factor),
                "topics": [av.TRANSFER_TOPIC, self.pad(self.AU["from"]), self.pad(self.AU["to"])]}

    def b3(self, between, payment_anchor=False, au=None):
        au = au or self.AU
        token = "0x" + "36" * 20
        first = {"address": token, "topics": ["0x" + "98" * 32], "data": "0x"}
        second = {"address": token, "topics": [av.TRANSFER_TOPIC, self.pad(au["from"]), self.pad(au["to"])],
                  "data": "0x%064x" % au["value"]}

        def enc(lg):
            return [bytes.fromhex(lg["address"][2:]), [bytes.fromhex(t[2:]) for t in lg["topics"]], bytes.fromhex(lg["data"][2:])]
        raw = av._rlp([b"\x01", b"", b"", [enc(first)] + [enc(x) for x in between] + [enc(second)]])
        r = av._b3(raw, first, second, au, payment_anchor)
        return r[0], r[2]

    def test_one_such_log_and_only_for_the_tokens_own_pair(self):
        self.assertEqual(self.b3([]), ("verified", 0))
        self.assertEqual(self.b3([self.system()]), ("verified", 1))
        self.assertEqual(self.b3([self.system(1)]), ("verified", 1))
        no = ("failed:transfer_log_not_next_in_receipt", 0)
        self.assertEqual(self.b3([self.system()] * 2), no)
        self.assertEqual(self.b3([self.system(20)]), no)
        self.assertEqual(self.b3([self.system(0)]), no)
        # Permit2 and ERC-7710: the anchor is the payment's Transfer, nothing may stand between it and the next log
        self.assertEqual(self.b3([self.system()], payment_anchor=True), no)

    def test_a_payment_of_zero_has_no_such_log(self):
        zero = dict(self.AU, value=0)
        log = dict(self.system(), data="0x" + "0" * 64)
        self.assertEqual(self.b3([log], au=zero), ("failed:transfer_log_not_next_in_receipt", 0))


if __name__ == "__main__":
    unittest.main()
