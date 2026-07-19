# -*- coding: utf-8 -*-
"""
Centralised terminal UI for devil-winrm, built on `rich`.

Everything that is *chrome* -- the banner, the connection panel, the menu,
status lines, progress bars and the JEA audit report -- lives here so the main
module stays focused on protocol/PSRP logic and so the whole tool shares one
coherent theme (and one honest `--no-colors` switch).

Design rules:
  - Raw *remote command output* is never routed through rich (it can contain
    "[" which rich would treat as markup, and PowerShell's own coloring is
    already gone by the time we see it); callers print that with the builtin
    print(). This module is only for the tool's own UI.
  - Status helpers keep the tool's historic glyphs ([+]/[-]/[*]/[%]) so logs,
    screenshots and muscle memory stay stable -- we only make them prettier.
  - `--no-colors` produces a genuinely plain, ANSI-free stream (rich
    Console(no_color=True)); the glyphs still carry the meaning.
"""

import sys
import typing

from rich.box import ROUNDED
from rich.columns import Columns
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

# --- Theme -------------------------------------------------------------------
# One palette used everywhere. `note`/`warn` share the historic magenta/yellow
# split the tool already used for JEA advisories vs. soft warnings.
_THEME = Theme(
    {
        # status glyph colours
        "success": "bold green",
        "error": "bold red",
        "info": "bold cyan",
        "warn": "bold yellow",
        "note": "bold magenta",
        # generic accents
        "accent": "bold cyan",
        "muted": "dim",
        "value": "default",  # plain, readable on light & dark terminals
        # semantic inline highlights for values embedded in messages/panels
        "val.host": "bold cyan",
        "val.user": "bold green",
        "val.cmd": "bold yellow",
        "val.path": "cyan",
        "val.cfg": "bold magenta",
        "val.on": "bold green",
        "val.off": "bold yellow",
        "val.danger": "bold red",
        # JEA audit severities
        "sev.critical": "bold white on red",
        "sev.high": "bold red",
        "sev.medium": "bold yellow",
        "sev.low": "cyan",
        "sev.info": "dim",
        # banner
        "banner": "bold red",
        "banner.sub": "bold red",
    }
)

# Maps a status "kind" to its glyph and glyph style, used by line().
_KIND = {
    "ok": ("[+]", "success"),
    "err": ("[-]", "error"),
    "info": ("[*]", "info"),
    "warn": ("[%]", "warn"),
    "note": ("[%]", "note"),
}

# Single shared console; reconfigured once at startup via init_console().
console: Console = Console(theme=_THEME, highlight=False)


def init_console(no_colors: bool = False) -> None:
    """(Re)configure the shared console. Called once from main()."""
    global console
    # Best-effort UTF-8 so rich's rounded box drawing (and any unicode in remote
    # output) renders correctly on modern Windows terminals instead of being
    # downgraded to ASCII / turned into mojibake. Harmless where already UTF-8.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            pass
    console = Console(
        theme=_THEME,
        highlight=False,
        no_color=no_colors,
        # Emit color even when stdout isn't a TTY (e.g. tee'd to a file) unless
        # the user explicitly opted out -- matches the old always-on ANSI behaviour.
        force_terminal=None if no_colors else True,
    )


# --- Status lines ------------------------------------------------------------
# markup=False so a "[" in a path/message is never mis-parsed; style colours the
# whole line and the glyph carries the semantics.
def _status(glyph: str, msg: str, style: str) -> None:
    console.print(f"{glyph} {msg}", style=style, markup=False, highlight=False)


def ok(msg: str) -> None:
    _status("[+]", msg, "success")


def err(msg: str) -> None:
    _status("[-]", msg, "error")


def info(msg: str) -> None:
    _status("[*]", msg, "info")


def warn(msg: str) -> None:
    _status("[%]", msg, "warn")


def note(msg: str) -> None:
    _status("[%]", msg, "note")


def hint(msg: str) -> None:
    """A dimmed, indented follow-up line under a status message."""
    console.print(f"    {msg}", style="muted", markup=False, highlight=False)


def val(text: typing.Any, style: str = "value") -> Text:
    """A styled inline value, for use as a segment in line() or a panel row."""
    return Text(str(text), style=style)


def line(kind: str, *segments: typing.Union[str, typing.Tuple[str, str], Text]) -> None:
    """
    Print a status line where ONLY the glyph carries the status colour and the
    message text stays default -- so long advisories are readable instead of a
    monochrome block -- while individual segments can be highlighted.

    Each segment is either a plain str (default colour), a ``(text, style)``
    tuple, or a pre-built rich ``Text``. Example::

        line("info", "Connecting to ", (host, "val.host"), " as ", (user, "val.user"))
    """
    glyph, glyph_style = _KIND[kind]
    out = Text()
    out.append(glyph + " ", style=glyph_style)
    for seg in segments:
        if isinstance(seg, Text):
            out.append_text(seg)
        elif isinstance(seg, tuple):
            out.append(seg[0], style=seg[1])
        else:
            out.append(seg)
    console.print(out, highlight=False)


def rule(title: str = "") -> None:
    console.rule(title, style="muted")


# --- Banner ------------------------------------------------------------------
_LOGO = r"""______           _ _        _    _ _      _________  ___
|  _  \         (_) |      | |  | (_)     | ___ \  \/  |
| | | |_____   ___| |______| |  | |_ _ __ | |_/ / .  . |
| | | / _ \ \ / / | |______| |/\| | | '_ \|    /| |\/| |
| |/ /  __/\ V /| | |      \  /\  / | | | | |\ \| |  | |
|___/ \___| \_/ |_|_|       \/  \/|_|_| |_\_| \_\_|  |_/"""


def banner(edition: str, edition_version: str, author: str = "@Gromak123") -> None:
    """Print the startup banner as a single framed panel."""
    logo = Text(_LOGO, style="banner")
    # Right-aligned subtitle under the logo, e.g.
    # "JEAilbreak Edition v1.0 by @Gromak123".
    subtitle = Text.assemble(
        (f"{edition} ", "banner.sub"),
        (f"v{edition_version}", "accent"),
        (" by ", "muted"),
        (author, "accent"),
        justify="right",
    )
    console.print(
        Panel(
            Group(logo, Text(""), subtitle),
            box=ROUNDED,
            border_style="banner",
            padding=(0, 2),
            expand=False,
        )
    )


# --- Connection panel --------------------------------------------------------
def connection_panel(rows: typing.List[typing.Tuple[str, str]]) -> None:
    """
    Render a compact "session facts" panel from (label, value) rows. `None`
    values are skipped so callers can build the row list unconditionally.
    """
    grid = Table.grid(padding=(0, 2))
    grid.add_column(justify="right", style="muted", no_wrap=True)
    grid.add_column()
    for label, value in rows:
        if value is None:
            continue
        # A pre-styled Text (via ui.val) is used as-is so each fact can carry
        # its own semantic colour; a plain str falls back to the default style.
        cell = value if isinstance(value, Text) else Text(str(value), style="value")
        grid.add_row(label, cell)
    console.print(
        Panel(
            grid,
            title="[accent]session[/accent]",
            title_align="left",
            box=ROUNDED,
            border_style="info",
            padding=(0, 1),
            expand=False,
        )
    )


# --- Menu --------------------------------------------------------------------
def menu(
    available: typing.List[typing.Tuple[str, str]],
    unavailable: typing.Optional[typing.List[typing.Tuple[str, str]]] = None,
    footnote: typing.Optional[str] = None,
) -> None:
    """
    Render the interactive menu. `available`/`unavailable` are lists of
    (syntax, info) tuples; `unavailable` (JEA-gated commands) is shown greyed
    with a heading if present.
    """
    table = Table(box=ROUNDED, border_style="muted", show_lines=True,
                  expand=False, pad_edge=False)
    table.add_column("Command", style="accent", no_wrap=True)
    table.add_column("Description", style="none")
    for syntax, desc in available:
        table.add_row(syntax, desc)
    console.print(table)

    if unavailable:
        # If `unrestrict` is itself an available command right now, colour it
        # like the other available commands (blue/accent) to signal it's the
        # actionable way to unlock these; otherwise leave it as a plain cmd hue.
        unrestrict_available = any(
            syntax.split()[0] == "unrestrict" for syntax, _ in available
        )
        console.print()
        console.print(
            Text.assemble(
                ("Unavailable here — these need a persistent runspace, i.e. a "
                 "FullLanguage ", "note"),
                ("unrestrict", "accent" if unrestrict_available else "val.cmd"),
                (" (or ", "note"),
                ("unrestrict -m runspace", "val.cmd"),
                ("); a jailbreak-backed unrestrict runs each command in a fresh "
                 "child, so it can't do file transfer / in-memory loading:", "note"),
            )
        )
        greyed = Table(box=ROUNDED, border_style="muted", show_lines=True,
                       expand=False, pad_edge=False)
        greyed.add_column("Command", style="warn", no_wrap=True)
        greyed.add_column("Description", style="muted")
        for syntax, desc in unavailable:
            greyed.add_row(syntax, desc)
        console.print(greyed)

    if footnote:
        console.print(footnote, style="muted")


# --- Transfer progress -------------------------------------------------------
def make_transfer_progress():
    """
    Build a rich Progress for file up/download: spinner, bar, byte counter,
    speed and ETA. Returned unstarted; use as a context manager.
    """
    from rich.progress import (
        BarColumn,
        DownloadColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeRemainingColumn,
        TransferSpeedColumn,
    )

    return Progress(
        SpinnerColumn(style="accent"),
        TextColumn("[accent]{task.description}[/accent]"),
        BarColumn(bar_width=None),
        DownloadColumn(),
        TransferSpeedColumn(),
        TimeRemainingColumn(),
        console=console,
        transient=False,
    )


# --- JEA audit report --------------------------------------------------------
def jea_audit_report(data: dict) -> None:
    """
    Render the security assessment gathered by `jea-audit`: a facts panel
    (identity/privilege/language mode/exposure counts), a severity-scored list
    of findings (dangerous commands/providers cross-referenced against
    Microsoft's documented JEA escape vectors), the breakout techniques
    available, and the raw visible-command lists.
    """
    privileged = data.get("is_system") or data.get("is_admin")
    facts = Table.grid(padding=(0, 2))
    facts.add_column(justify="right", style="muted", no_wrap=True)
    facts.add_column()

    def add(label, value, style=None):
        if value is None or value == "":
            value = "-"
        facts.add_row(label, Text(str(value), style=style) if style else Text(str(value)))

    add("Identity", data.get("identity"), "val.danger" if privileged else "accent")
    priv = (
        "SYSTEM" if data.get("is_system")
        else "local administrator" if data.get("is_admin")
        else "virtual account" if data.get("is_virtual")
        else "-"
    )
    add("Privilege", priv, "val.danger" if privileged else "muted")
    lm = data.get("language_mode")
    add("LanguageMode", lm, "val.danger" if lm == "FullLanguage" else "val.off")
    add("ConfigurationName", data.get("configuration_name"), "val.cfg")
    add(
        "Visible cmd/func/alias",
        f"{data.get('cmdlet_count')} / {data.get('function_count')} / {data.get('alias_count')}",
    )
    providers = data.get("providers") or []
    add("Providers", ", ".join(providers) if providers else "-")
    apps = data.get("applications") or []
    if apps:
        shown = ", ".join(apps[:6]) + (" ..." if len(apps) > 6 else "")
        add("External commands", shown, "val.off")

    console.print(
        Panel(
            facts,
            title="[accent]JEA endpoint audit[/accent]",
            title_align="left",
            box=ROUNDED,
            border_style="note",
            padding=(0, 1),
            expand=False,
        )
    )

    # Severity-scored findings. show_lines draws a rule between rows so a
    # multi-line "why -> how" cell doesn't blur into the next finding.
    findings = data.get("findings") or []
    if findings:
        console.print()
        console.print("Security findings (most severe first):", style="note")
        table = Table(box=ROUNDED, border_style="muted", show_lines=True,
                      expand=False, pad_edge=False)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Finding", no_wrap=True)
        table.add_column("Why it matters  /  how to abuse")
        for f in findings:
            sev = f.get("severity", "info")
            why = Text(f.get("why", ""))
            how = f.get("how", "-")
            if how and how != "-":
                why.append("\n-> ", style="muted")
                why.append(how, style="val.cmd")
            table.add_row(Text(f" {sev.upper()} ", style=f"sev.{sev}"),
                          Text(f.get("subject", "")), why)
        console.print(table)
    else:
        console.print(
            "No dangerous exposure detected -- endpoint looks hardened.",
            style="success",
        )

    # Breakout techniques usable right now, as a table (one row each, separated).
    bypasses = data.get("bypasses") or []
    if bypasses:
        console.print()
        console.print("Breakout techniques available here (one-click):", style="error")
        bt = Table(box=ROUNDED, border_style="sev.high", show_lines=True,
                   expand=False, pad_edge=False)
        bt.add_column("Technique", style="val.cmd", no_wrap=True)
        bt.add_column("How it works")
        for key, desc in bypasses:
            if key == "runspace":
                cmd = "unrestrict"
            elif key == "conf":
                cmd = "unrestrict -m conf"
            else:
                cmd = f"runjail -m {key}"
            bt.add_row(key, desc)
            bt.add_row("", Text("-> " + cmd, style="muted"))
        console.print(bt)
        console.print(
            Text("These are one-click via runjail/unrestrict. Findings above may "
                 "instead be loot (read secrets) or need a reconnect (-N) -- their "
                 "'-> ' line says which.", style="muted")
        )
    else:
        console.print(
            "No one-click breakout technique here -- see the findings for loot / "
            "reconnect (-N) / manual vectors.", style="warn")

    # Visible commands, laid out in aligned columns instead of one long blob;
    # anything that doubles as an escape vector is highlighted (bold red).
    dangerous = data.get("dangerous") or set()
    dangerous_aliases = data.get("dangerous_aliases") or set()

    for heading, key in (("cmdlets", "cmdlets"), ("functions", "functions")):
        items = data.get(key) or []
        if not items:
            continue
        console.print()
        console.print(f"Visible {heading} ({len(items)}):", style="accent")
        renders = [
            Text(c, style="error" if c in dangerous else "muted") for c in items
        ]
        console.print(Columns(renders, padding=(0, 3), equal=True, column_first=True))

    aliases = data.get("aliases") or []
    if aliases:
        console.print()
        console.print(f"Visible aliases ({len(aliases)}):", style="accent")
        renders = []
        for entry in aliases:
            # entry is (alias, target); tolerate a bare string too.
            if isinstance(entry, (list, tuple)):
                a, t = (entry + ("",))[:2] if len(entry) < 2 else entry
            else:
                a, t = entry, ""
            label = f"{a} → {t}" if t else str(a)
            renders.append(Text(label, style="error" if a in dangerous_aliases else "muted"))
        console.print(Columns(renders, padding=(0, 3), equal=True, column_first=True))
    if dangerous or dangerous_aliases:
        console.print(
            Text("Legend: highlighted commands are flagged above as an escape / loot vector.",
                 style="muted")
        )


def jailbreak_report(
    language_mode, available: list, all_techniques: list, runjail_pick, blind_pick
) -> None:
    """
    Advanced view: every jailbreak technique, whether it's usable on this
    endpoint (LanguageMode + visible cmdlets), and the auto-picks runjail /
    runblind will use. `available` and `all_techniques` are technique dicts.
    """
    avail = {t["name"] for t in available}
    console.print(
        Text.assemble(
            ("Jailbreak techniques  ", "note"),
            ("(LanguageMode = ", "muted"),
            (str(language_mode), "val.danger" if language_mode == "FullLanguage" else "val.off"),
            (")", "muted"),
        )
    )
    table = Table(box=ROUNDED, border_style="muted", show_lines=True,
                  expand=False, pad_edge=False)
    table.add_column("Technique", no_wrap=True)
    table.add_column("Usable", justify="center", no_wrap=True)
    table.add_column("Run via", no_wrap=True)
    table.add_column("Language modes", no_wrap=True)
    table.add_column("How it escapes")
    for t in all_techniques:
        ok = t["name"] in avail
        run_via = "unrestrict -m {}".format(t["name"]) if t.get("unrestrict_only") \
            else "runjail -m {}".format(t["name"])
        table.add_row(
            Text(t["name"], style="val.cmd" if ok else "muted"),
            Text("yes", style="val.on") if ok else Text("no", style="muted"),
            Text(run_via, style="muted"),
            Text(", ".join(m.replace("Language", "") for m in t["modes"])),
            Text(t["desc"]),
        )
    console.print(table)
    console.print(
        Text.assemble(
            ("runjail (one-off, captures) auto -> ", "muted"),
            (runjail_pick or "none", "val.cmd" if runjail_pick else "warn"),
        )
    )
    console.print(
        Text.assemble(
            ("unrestrict (persistent shell) picks the best of the above automatically; "
             "force one with ", "muted"),
            ("runjail -m <t>", "val.cmd"), (" / ", "muted"),
            ("unrestrict -m <t>", "val.cmd"), (".", "muted"),
        )
    )
    console.print(
        Text.assemble(
            ("After 'unrestrict', ", "muted"),
            ("escalate", "val.cmd"),
            (" is the LPE step: flips the endpoint to FullLanguage for a persistent "
             "runspace, using whatever's currently carrying the unrestrict.", "muted"),
        )
    )
    if blind_pick:
        console.print(
            Text.assemble(
                ("For a fire-and-forget payload with no output (reverse shell, add-user): ",
                 "muted"),
                ("runblind -m " + blind_pick + " <cmd>", "val.cmd"),
            )
        )


def raw(text: str) -> None:
    """Print raw text verbatim (no markup/highlight) -- used for plain output."""
    console.print(text, markup=False, highlight=False)
