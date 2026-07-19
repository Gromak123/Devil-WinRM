# devil-winrm 😈

**Break out of Just Enough Administration, from Python.**
by **@Gromak123** (and **LLM** ❤️)

`devil-winrm` (**JEAilbreak Edition**) is a Python WinRM/PSRP shell — a fork of [`evil-winrm-py`](https://github.com/adityatelange/evil-winrm-py) focused on **JEA (Just Enough Administration)** endpoints. It connects to a JEA session configuration (`-N`/`--configuration-name`) just like `Enter-PSSession -ConfigurationName`, then gives you a **13-technique jailbreak toolkit** to work around an over-permissive role, a **security auditor** (`jea-audit`) that maps exactly what an endpoint exposes, and everything you'd expect from a WinRM shell: file transfer, in-memory DLL/EXE loading, PowerShell script loading, and a rich colorized UI.

It installs as its own `devil-winrm` (short: `dwr`) command, so it lives **alongside** an existing `evil-winrm-py` install without touching it.

> ⚠️ **Strictly for authorized use.** This tool is for educational purposes, security research, and penetration tests you have explicit permission to run. Unauthorized access to systems is illegal. You are responsible for how and where you run it.

---

## ✨ Features

- 🐍 **Everything evil-winrm-py does** — interactive shell, `upload`/`download` (single file, wildcard, or whole directory — recursive, MD5-verified, resumable-looking progress bars), `loadps`/`runps` (dot-source or run a local `.ps1`), `loaddll`/`runexe` (in-memory, via .NET reflection), `services`, command history, tab-completion, `!<cmd>` to shell out locally, and NTLM / Pass-the-Hash / Certificate / Kerberos auth over HTTP or HTTPS.
- 🎯 **JEA-aware connections** — `-N <endpoint>` targets a constrained session configuration directly; the shell auto-switches to JEA-compatible rendering (raw script pipeline, client-side object formatting) since JEA roles aren't guaranteed to expose `Out-String`/`Invoke-Expression`.
- 🔓 **A 13-technique jailbreak registry** — `runjail`/`runblind` auto-pick a **validated** escape by `LanguageMode` + visible cmdlets: raw .NET, `Start-Process`, WMI/CIM process & service creation (2 run **as SYSTEM** — privilege escalation), scheduled tasks, an allowed external shell, weaponized [LOLBAS](https://lolbas-project.github.io/) binaries, a `Copy-Item` overwrite, a scriptblock that reaches hidden/Private cmdlets, and — as a last resort when *nothing* spawns a process — a fully automatic **JEA role-config rewrite + reconnect**. See [🔓 Jailbreak Techniques](#-jailbreak-techniques) below.
- 🛡️ **`unrestrict`** — a persistent full-access shell for the rest of the session: a real nested runspace under `FullLanguage`, or (under `Constrained`/`NoLanguage`) transparently backed by whichever jailbreak technique works here. `jail` switches back. `escalate` is the LPE step: flip an existing per-command unrestrict into a real persistent runspace.
- 🕵️ **`jea-audit`** — a security assessment of the endpoint: run-as identity/privilege, `LanguageMode`, every exposed cmdlet/function/alias/provider/external-command cross-referenced against [Microsoft's documented JEA escape vectors](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations), severity-scored findings with *how to abuse them*, and the breakout techniques usable right now. Severity reflects **confirmed** exploitability (a route is only rated `high`/`critical` when it's actually reachable here), not a blanket worst-case guess.
- 🎨 **Rich terminal UI** — framed banner, a consolidated connection/session panel, tabular menus, colorized output, file-transfer progress bars (powered by [rich](https://github.com/Textualize/rich)).

---

## 📦 Installation

Requires Python 3.9+.

```bash
git clone https://github.com/Gromak123/devil-winrm
cd devil-winrm
pip install .
pip install ".[kerberos]"   # optional, for Kerberos auth on Linux
```

> On Linux, Kerberos support needs build prerequisites first: `sudo apt install gcc python3-dev libkrb5-dev krb5-pkinit`.
> Prefer an isolated install? Use [pipx](https://pipx.pypa.io/) or [uv](https://docs.astral.sh/uv/) instead of `pip` — same commands.

Full details, including `pipx`/`uv` and uninstalling: [docs/install.md](docs/install.md).

---

## 🚀 Quick Start

```bash
# Normal (non-JEA) session
devil-winrm -i 192.168.1.100 -u Administrator -p 'P@ssw0rd' --ssl

# JEA / constrained endpoint
devil-winrm -i 192.168.1.100 -u operator -p 'P@ssw0rd' -N MyJeaEndpoint
```

```
╭────────────────────────────────────────────────────────────╮
│                     JEAilbreak Edition v1.0 by @Gromak123  │
╰────────────────────────────────────────────────────────────╯
[*] Connecting to 192.168.1.100:5985 as operator ...
[%] Using JEA-compatible execution mode for configuration 'MyJeaEndpoint'.
[%] LanguageMode: ConstrainedLanguage
[operator]: PS> jea-audit
[operator]: PS> runjail whoami /all
[operator]: PS> unrestrict
```

Authentication also supports NT-hash Pass-the-Hash (`-H`), certificates (`--priv-key-pem`/`--cert-pem`), and Kerberos (`-k`, password- or ticket-based). Full auth/connection reference: [docs/usage.md](docs/usage.md).

---

## 🔓 Jailbreak Techniques

`jailbreak` lists which of these are usable on the endpoint you're connected to; `runjail`/`runblind`/`unrestrict` auto-pick the best one, or force a specific one with `-m <name>`.

| Technique | `-m` name | Language modes | Needs | Notes |
| --- | --- | --- | --- | --- |
| Raw .NET child process | `process` | Full | — | `[Diagnostics.Process]` directly, no cmdlet at all |
| `Start-Process` | `startprocess` | Full, Constrained | `Start-Process` | |
| WMI process create | `wmi` | Full, Constrained, **NoLanguage** | `Invoke-WmiMethod` | structured call, no script needed |
| CIM process create | `cim` | Full, Constrained, **NoLanguage** | `Invoke-CimMethod` | structured call, no script needed |
| New service | `newservice` | Full, Constrained, **NoLanguage** | `New-Service` | 🔺 runs as **SYSTEM**, self-cleaning |
| Scheduled task | `scheduledtask` | Full, Constrained, **NoLanguage** | `Register-ScheduledTask` | 🔺 runs as **SYSTEM**, self-cleaning |
| CIM service create | `cimservice` | Full, Constrained | `Invoke-CimMethod` | 🔺 runs as **SYSTEM** even if run-as isn't admin |
| WMI service create | `wmiservice` | Full, Constrained | `Invoke-WmiMethod` | 🔺 runs as **SYSTEM** even if run-as isn't admin |
| Allowed external shell | `externalcmd` | any, incl. **NoLanguage** | cmd/powershell in `VisibleExternalCommands` | |
| LOLBin | `lolbin` | any, incl. **NoLanguage**\* | a whitelisted [LOLBAS](https://lolbas-project.github.io/) binary | argument-injection (`wmic`, `scriptrunner`, `wt`) or a dropped payload (`cscript`/`wscript`/`msbuild`) |
| `Copy-Item` overwrite | `copyitem` | Full, Constrained | `Copy-Item` + a writable non-shell allowed exe | ⚠️ destructive — overwrites the target with `cmd.exe` |
| Scriptblock funcwrap | `funcwrap` | Full, Constrained | — | reaches a hidden/Private cmdlet — works even when nothing is exposed by name |
| JEA config rewrite | `conf` (unrestrict only) | any | any file-write cmdlet | last resort: rewrites the role config, reconnects |

\* the argument-injection LOLBins only.

The last resort (`unrestrict -m conf`) is for an endpoint that exposes *nothing* but a file-write cmdlet: it discovers the role's `.psrc`, stands up a local SMB share, rewrites the role permissive, and reconnects into a now-escapable session — fully automatic, no reboot required. See [docs/usage.md](docs/usage.md#working-around-an-overly-permissive-jea-role-runjail--unrestrict) for the full mechanics.

### PowerShell language modes, at a glance

| Mode | What's blocked | What still gets through |
| --- | --- | --- |
| `FullLanguage` | Nothing at the language level — only *named* cmdlets can be hidden (`VisibleCmdlets`) | Raw .NET type/member access (`[Type]::Method()`) is unaffected by any cmdlet allowlist → `runjail -m process`, `unrestrict` |
| `ConstrainedLanguage` | .NET method calls on non-approved types, some script constructs | Structured cmdlet calls (WMI/CIM/services/tasks), scriptblocks reaching hidden cmdlets (`funcwrap`) |
| `NoLanguage` | Scripts, pipelines, variables — *everything* except a single structured cmdlet call | `wmi`/`cim`/`newservice`/`scheduledtask`/`externalcmd`/argument-injection `lolbin` |

`jea-audit` tells you exactly which mode an endpoint is in and which of the table above is actually reachable there.

---

## 🖥️ Menu Commands

```
services                                          Show running (non-system) services
upload <local> <remote>  /  download <remote> <local>   File, wildcard, or whole-directory transfer
loadps / runps <path>.ps1                         Dot-source / run a local script on the target
loaddll <path>.dll  /  runexe <path>.exe [args]   In-memory DLL/EXE via .NET reflection
runjail  [-m <name>] <cmd>                        Capture output outside the JEA allowlist
runblind [-m <name>] <cmd>                        Fire-and-forget spawn, no output (works in NoLanguage)
jailbreak                                         List every technique and what's usable here
unrestrict [-m <name>]                            Persistent full-access shell for the rest of the session
escalate                                          Upgrade an existing unrestrict to a real persistent runspace
jail                                               Back to the JEA-restricted runspace
jea-audit                                          Security audit of the endpoint
!<local command>                                   Run something on your own machine
menu / clear / exit
```

`menu` only lists what's actually usable in the current mode. Full walkthrough: [docs/usage.md](docs/usage.md).

---

## 📚 Documentation

- [Usage Guide](docs/usage.md) — auth methods, JEA connections, the full jailbreak/audit walkthrough
- [Installation Guide](docs/install.md)
- [Development Guide](docs/development.md)
- [Knowledge Base](docs/knowledgebase.md) — WinRM/PSRP reference notes

---

## ❤️ Credits

This is a fork — full credit to the projects it's built on:

- [**evil-winrm-py**](https://github.com/adityatelange/evil-winrm-py) by [@adityatelange](https://github.com/adityatelange) — the Python WinRM shell this fork is built on. Everything that isn't JEA-specific comes from here.
- [**evil-winrm**](https://github.com/Hackplayers/evil-winrm) (Hackplayers) — the original Ruby tool that started it all.
- [**pypsrp**](https://github.com/jborean93/pypsrp) by [@jborean93](https://github.com/jborean93) — PowerShell Remoting Protocol for Python.
- [**prompt_toolkit**](https://github.com/prompt-toolkit/python-prompt-toolkit) and [**rich**](https://github.com/Textualize/rich) — the interactive shell and terminal UI.
- [**LOLBAS**](https://lolbas-project.github.io/) — the living-off-the-land binary reference the `lolbin` technique draws from.
- Microsoft's [JEA security considerations](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations) docs — the escape-vector checklist `jea-audit` is built against.

Built by **@Gromak123** and **LLM**. If this saved you time on an engagement or CTF, a mention is always appreciated.
