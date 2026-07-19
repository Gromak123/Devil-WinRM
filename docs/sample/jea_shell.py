#!/usr/bin/env python3
"""
Minimal standalone demonstration of talking to a JEA (Just Enough
Administration) PSRP endpoint with pypsrp: a persistent RunspacePool bound to
a -ConfigurationName, with client-side rendering of returned objects (since
Out-String/Format-* are not guaranteed to be visible on a JEA endpoint).

This is the prototype that devil-winrm's native `-N/--configuration-name`
support (see docs/usage.md) is built on. Kept here as a minimal reference
outside of the main tool.

Usage:
    JEA_HOST=files01 JEA_USER='CORP\\username' JEA_PASSWORD=... JEA_CONFIG=jea-endpoint-name \
        python docs/sample/jea_shell.py
"""
import os
import warnings

warnings.filterwarnings("ignore")  # hides ARC4 warnings (cosmetic)

from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan

HOST = os.environ.get("JEA_HOST", "files01")
USERNAME = os.environ.get("JEA_USER", "CORP\\username")
PASSWORD = os.environ.get("JEA_PASSWORD", "")
CONFIG = os.environ.get("JEA_CONFIG", "jea-endpoint-name")  # -ConfigurationName


def render(obj):
    # .NET primitives (strings, ints, ReadAllText output, ...) print directly.
    # Complex objects (e.g. from Select-Object) are flattened to key=value.
    if obj is None:
        return ""
    if isinstance(obj, (str, int, float, bool)):
        return str(obj)
    props = getattr(obj, "adapted_properties", None)
    if props:
        pairs = [f"{k}={v}" for k, v in props.items() if v is not None]
        if pairs:
            return "  ".join(pairs)
    return str(obj)


def run_command(pool, cmd):
    ps = PowerShell(pool)
    ps.add_script(cmd)
    for item in ps.invoke():
        text = render(item)
        if text:
            print(text)
    if ps.had_errors:
        for err in ps.streams.error:
            print(f"[!] {err}")


def main():
    wsman = WSMan(HOST, username=USERNAME, password=PASSWORD, ssl=False, auth="negotiate")
    # A single RunspacePool reused across the loop -> persistent session state.
    with wsman, RunspacePool(wsman, configuration_name=CONFIG) as pool:
        run_command(pool, "$ExecutionContext.SessionState.LanguageMode")
        while True:
            try:
                cmd = input("JEA> ")
            except (EOFError, KeyboardInterrupt):
                break
            if cmd.strip().lower() in ("exit", "quit"):
                break
            if not cmd.strip():
                continue
            run_command(pool, cmd)


if __name__ == "__main__":
    main()
