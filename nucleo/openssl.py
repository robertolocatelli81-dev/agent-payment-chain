# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""A check made by the openssl program: its answer, or NotRun. The rule is README.md, "A check by openssl".

Unified from ap2-evidence-pack `_run_openssl`, `_crashed`, `_anchors_above` (commit ec5e608), omega-evidence
`_tsa_keyid.anchors_above` (dac3d5b) and agent-payment-chain `apc_registry._signing_cas` (498b715); DIFFERENZE.md."""
import os
import re
import subprocess
from typing import Callable, List, Mapping, Optional, Sequence

from .programs import run_program

CHAIN = ("-auth_level", "1", "-propquery", "")   # for `verify` and `ts -verify`; rule 2
NOT_RUN = ("absent", "not_started", "timeout", "crashed", "unknown_option")
_UNKNOWN = re.compile(rb"(?:[a-z0-9]+: )?(?:(?:Option )?[Uu]nknown option|Unrecognized flag)\b")
_BLOCK = re.compile(rb"^-----BEGIN (?:X509 )?CERTIFICATE-----[ \t\r]*\n.*?^-----END (?:X509 )?CERTIFICATE-----", re.S | re.M)


class NotRun(Exception):
    """openssl made no check: `reason` is one of NOT_RUN. It says nothing of the input."""

    def __init__(self, reason: str, detail: str):
        super().__init__("openssl: %s" % detail)
        self.reason = reason


def crashed(returncode: int, windows: Optional[bool] = None) -> bool:
    """Ended by a crash, not by an answer: a signal on POSIX; on Windows an NTSTATUS error as the exit code."""
    return returncode < 0 or ((os.name == "nt" if windows is None else windows) and returncode >= 0xC0000000)


def run_openssl(args: Sequence[str], *, env: Mapping[str, str],
                timeout: float) -> "subprocess.CompletedProcess[bytes]":
    """`openssl args`: its answer, whatever the exit status, or NotRun. `args` without the program's name."""
    what = args[0] if args else ""
    try:
        r = run_program(["openssl", *args], env=env, timeout=timeout)
    except FileNotFoundError:
        raise NotRun("absent", "not found on an absolute folder of PATH") from None
    except subprocess.TimeoutExpired:
        raise NotRun("timeout", "`%s` gave no answer within %g s" % (what, timeout)) from None
    except OSError as e:
        why = os.strerror(e.errno) if e.errno else type(e).__name__
        raise NotRun("not_started", "`%s` did not start: %s" % (what, why)) from None
    if crashed(r.returncode):
        raise NotRun("crashed", "`%s` ended by a crash (%d)" % (what, r.returncode))
    if r.returncode != 0 and _UNKNOWN.match(r.stderr):
        raise NotRun("unknown_option", "this version does not know an option of `%s`" % what)
    return r


def _certificates(pem: bytes) -> List[bytes]:
    """The certificates of `pem` when openssl reads these blocks and nothing else, else none (rule 4)."""
    found = _BLOCK.findall(pem)
    return found if pem.count(b"-----BEGIN") == len(found) else []


def anchors_above(cert: str, ca_file: str, options: Sequence[str], folder: str,
                  run: Callable[[List[str]], "subprocess.CompletedProcess[bytes]"]) -> Optional[str]:
    """Rule 3: the file, in `folder`, of the certificates of `ca_file` that signed `cert` (a PEM path) or one another,
    through the certificates `options` may give (`-untrusted`, with `-attime`); None when there is nothing to try again.
    `run` takes the arguments of openssl, as run_openssl with the caller's environment and time. `folder` is private."""
    try:
        with open(ca_file, "rb") as f:
            certs = _certificates(f.read())
    except OSError:
        return None   # openssl read it already, and said so
    if len(certs) < 2:
        return None

    def verify(anchors: str, leaf: str) -> int:
        return run(["verify", *CHAIN, "-partial_chain", "-CAfile", anchors, "-no-CApath", "-no-CAstore", *options,
                    leaf]).returncode

    def put(name: str, data: bytes) -> str:
        path = os.path.join(folder, name)
        with open(path, "wb") as f:
            f.write(data + b"\n")
        return path
    if verify(ca_file, cert) not in (0, 2):
        return None   # exit 1: openssl cannot load the file (a damaged block); 0 and 2 are its answers
    found: List[bytes] = []
    todo: List[Optional[bytes]] = [None]
    while todo:
        child = todo.pop()
        leaf = cert if child is None else put("nucleo_below.pem", child)
        for c in certs:
            if c not in found and verify(put("nucleo_one.pem", c), leaf) == 0:
                found.append(c)
                todo.append(c)
    return put("nucleo_anchors.pem", b"\n".join(found)) if 0 < len(found) < len(certs) else None
