"""Python interface for Z-Jail.

The sandbox binary ships inside the wheel (``zjail/_bin/z_jail`` on
Linux x86_64). :func:`run` executes a target inside the sandbox and
returns a :class:`Result` parsed from the audit record.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

__version__ = "1.2.0"

__all__ = ["run", "Result", "__version__"]


@dataclass
class Result:
    exit_code: int
    verdict: str | None = None
    duration_ns: int | None = None
    fingerprint: str | None = None
    stdout: str = ""
    stderr: str = ""


def _find_binary() -> str:
    bundled = Path(__file__).parent / "_bin" / "z_jail"
    if bundled.is_file():
        return str(bundled)
    found = shutil.which("z_jail")
    if found:
        return found
    raise FileNotFoundError(
        "z_jail binary not found: expected zjail/_bin/z_jail inside the "
        "wheel, or a z_jail executable on PATH"
    )


def run(
    root,
    argv,
    *,
    dynamic: bool = False,
    seccomp: bool = False,
    profile_auto: bool = False,
    timeout_sec: int | None = None,
    as_mb: int | None = None,
    self_hash: str | None = None,
    audit_anchor: str | None = None,
    quiet: bool = False,
    no_audit: bool = False,
    env: dict | None = None,
    cwd=None,
) -> Result:
    """Run ``argv`` inside a Z-Jail sandbox rooted at ``root``.

    ``argv[0]`` is the in-jail executable path. Flags map to the CLI:
    ``dynamic`` selects the dynamic-v1 profile, ``seccomp`` the static
    whitelist, ``profile_auto`` PT_INTERP-based selection. With none of
    them the target runs without the syscall whitelist (namespaces,
    capability drop and the PDEATHSIG guard only). ``audit_anchor`` is an
    absolute path to an executable that receives each committed audit
    chain tip; it requires auditing to stay enabled.
    """
    cmd = [_find_binary(), f"--root={root}"]
    if dynamic:
        cmd.append("--dynamic")
    elif profile_auto:
        cmd.append("--profile=auto")
    elif seccomp:
        cmd.append("--seccomp-enforce")
    if timeout_sec is not None:
        cmd.append(f"--timeout-sec={timeout_sec}")
    if as_mb is not None:
        cmd.append(f"--as-mb={as_mb}")
    if self_hash is not None:
        cmd.append(f"--self-hash={self_hash}")
    if audit_anchor is not None:
        cmd.append(f"--audit-anchor={audit_anchor}")
    if quiet:
        cmd.append("--quiet")
    if no_audit:
        cmd.append("--no-audit")
    cmd.append("--")
    cmd.extend(str(a) for a in argv)

    merged_env = {**os.environ, **(env or {})}
    proc = subprocess.run(
        cmd, capture_output=True, text=True, env=merged_env, cwd=cwd
    )

    verdict = duration_ns = fingerprint = None
    if not no_audit and argv:
        audit_path = (
            Path(cwd or ".")
            / "build"
            / "audits"
            / f"{Path(str(argv[0])).name}.audit.json"
        )
        try:
            last = audit_path.read_text().strip().splitlines()[-1]
            rec = json.loads(last)
            verdict = rec.get("verdict")
            duration_ns = rec.get("duration_ns")
            fingerprint = rec.get("content_fingerprint")
        except Exception:
            pass

    return Result(
        exit_code=proc.returncode,
        verdict=verdict,
        duration_ns=duration_ns,
        fingerprint=fingerprint,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
