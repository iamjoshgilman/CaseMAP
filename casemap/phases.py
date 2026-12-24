"""Phases: the Master Timeline's Phase column, in order, each with the colour slot the viewer draws it in (#55, #52).

Standard library only. casemap.py loads this module by path.

A phase is the case's own word for where a row sits in the attack ("Initial access", "Lateral movement"), kept as
written (trimmed). Nothing is renamed. A name matches an ATT&CK Enterprise tactic when, with case, spaces, hyphens,
underscores and `&` (read as "and") set aside, it is the tactic's name, or one of the few short forms in ALIASES
("C2"). A matched phase takes its tactic's fixed place and colour. Any other name is an **unknown phase**: it comes
after every tactic, in order of first appearance in the timeline, and takes the next fallback colour (`fallback`:
0, 1, 2 ... in that order; the viewer cycles its fallback palette). A row with no phase has none: it is listed with
an empty phase and its line is drawn in the "no phase" colour.

Two names for one tactic ("Lateral movement", "lateral-movement") are two phases, as written, with the tactic's one
colour, in order of first appearance.

The multi-phase rule: a Story line whose rows span several phases is drawn in the phase of its **earliest row** (by
time, then by its place on the edge, which is time then first citation) among the rows that name one and that it
shows; its pill says "+N" for the others, and the panel names every phase on it. No colour is mixed or split along
the line. `line_phase` is that rule over an edge's occurrences, and the viewer runs the same rule
(CaseMapTime.linePhase) over the rows in its time range, so a narrowed range recolours a line by the rows it shows.
"""

import re

# ATT&CK Enterprise tactics, in the matrix's order: (key, name as ATT&CK writes it).
TACTICS = (
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
)
TACTIC_ORDER = {key: i for i, (key, _name) in enumerate(TACTICS)}
# Short forms analysts write for a tactic, folded as `fold` folds them.
ALIASES = {"c2": "command-and-control", "cnc": "command-and-control"}

_NOT_ALNUM = re.compile(r"[^0-9a-z]+")


def fold(name):
    """A phase name with case, spaces, hyphens, underscores and punctuation set aside, `&` read as "and"."""
    return _NOT_ALNUM.sub("", name.casefold().replace("&", "and"))


_BY_FOLD = {fold(name): key for key, name in TACTICS}
_BY_FOLD.update(ALIASES)


def tactic_of(name):
    """The ATT&CK tactic key a phase name matches, or None."""
    return _BY_FOLD.get(fold(name)) if name else None


def order(names):
    """The phases, in order, from the phase names of the timeline's rows in timeline order (empty ones skipped).

    Each phase is {"name", "rows", and "tactic" (its key) or "fallback" (its index among the unknown phases)}.
    Tactics first in ATT&CK order (two names for one tactic by first appearance), then the unknown phases by first
    appearance."""
    first, rows = {}, {}
    for i, name in enumerate(names):
        if not name:
            continue
        first.setdefault(name, i)
        rows[name] = rows.get(name, 0) + 1
    known = sorted((n for n in first if tactic_of(n)), key=lambda n: (TACTIC_ORDER[tactic_of(n)], first[n]))
    unknown = sorted((n for n in first if not tactic_of(n)), key=lambda n: first[n])
    out = [{"name": n, "tactic": tactic_of(n), "rows": rows[n]} for n in known]
    out += [{"name": n, "fallback": i, "rows": rows[n]} for i, n in enumerate(unknown)]
    return out


def edge_phases(occurrences, rank):
    """An edge's phases, each once, in phase order: rank is {name: its place in `order`'s list}."""
    return sorted({o["phase"] for o in occurrences if o.get("phase")}, key=lambda n: rank[n])


def line_phase(occurrences):
    """The multi-phase rule: the phase a line is drawn in, its earliest row's (occurrences sorted as casemap/1 sorts
    them: time, then first citation), skipping rows with none; None when no row names one."""
    for o in sorted(occurrences, key=lambda o: (o["time"], o["cites"][0] if o.get("cites") else 0)):
        if o.get("phase"):
            return o["phase"]
    return None


def line_kind(kind, from_type, to_type):
    """What an edge's line is, for the viewer's colours (an Environment line is tinted by it): signin-source (a
    sign-in from an IP), signin-app (an Account's sign-in to an App), device (a Device's sign-in), tenant (home or
    resource tenant), logon, remote-exec, activity (an Account did something on a Host),
    contact (a source is recorded at a Host, with no Account)."""
    if kind in ("home-tenant", "resource-tenant"):
        return "tenant"
    if kind == "signin":
        if from_type == "Device":
            return "device"
        if to_type == "App":
            return "signin-app"
        return "signin-source"
    return kind


def report_lines(phases):
    if not phases:
        return []
    return ["phases: " + ", ".join(f"{p['name']} ({p['rows']})" for p in phases)]
