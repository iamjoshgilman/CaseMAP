"""The case's own lists on the map: Host Scope hosts, zones and IOC badges. Standard library only.

The full rules, and why, are in docs/zones-and-iocs.md. In short:

- Host Scope (the case's Host Scope, wherever discover.py finds it): each row's Host becomes a Host node, edges or
  not, and the node carries the row's fields as written (`scope`). A row names an existing Host node
  when its Host is the node's label with ASCII letters case-folded (Windows host names are case-
  insensitive); nothing else is changed, so `WS01.corp.example.com` is not `WS01`. The same row's
  coverage columns say how far that host's logs cover the timeline (`coverage`); the rules are in
  docs/zones-and-iocs.md.
- Zones: every node sits in one: internal (the client's network, when nothing says where a machine
  runs), cloud (with the Tenant whose box it sits in, when the evidence gives one) or internet, by
  fixed rules (ZONE_RULES below), or on-prem, azure or aws, only when something says so. A Host the
  case's Azure VM list names (azure.py) is in azure. A Host Scope row whose Role names a place or a
  perimeter role overrides the zone of its Host node and of the IP nodes its IP Address column
  lists; the node keeps the row, the Role, and the zone the rules alone gave, and the VM list's row
  too when it has one. An Account that belongs to one Host sits in the box that Host was put in.
  A cloud account named as a Host is a box of its own (cards.py), with the Hosts the evidence puts in it.
- IOC badges (the case's IOC List, found the same way): an IPv4, IPv6, Account or Device entry that
  matches a node badges it with the row's Type, Indicator, Context, Confidence and Action, citing the
  row. Every entry, of any type, also says which timeline rows name it, by Host and column (mentions.py), which says
  nothing about the evidence itself.

IP addresses compare as addresses; Host and Device names/IDs ignore ASCII case. Account IOCs ignore
ASCII case for every name and badge every fitting card. Whole names win over host annotations and
semicolon splitting. Badges never merge accounts. Values are trimmed as every adapter trims them.

Rows are counted from 1 after the header, every CSV record a row (a blank one too), so row numbers
match the citations and the checks.
"""

import csv
import ipaddress
import re
import string
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("casemap_names", Path(__file__).with_name("names.py"))
names = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(names)
_spec = importlib.util.spec_from_file_location("lists_mentions", Path(__file__).with_name("mentions.py"))
mentions = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mentions)
_spec = importlib.util.spec_from_file_location("lists_report", Path(__file__).with_name("report.py"))
report_text = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report_text)

SCOPE_REQUIRED = ("Host", "Role", "IP Address")
IOC_REQUIRED = ("Type", "Indicator", "Context", "Confidence")

ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

# A Role is read as words (ASCII letters and digits, case-folded): "Firewall (SSL-VPN)" is firewall, ssl, vpn.
# A row whose Role has a tenant word is a tenant, not a host: it is not drawn as a Host. Otherwise a cloud
# word puts its nodes in Azure, AWS or the cloud, and "on-prem" puts them on-prem. A Role with both names no one
# place, so it isn't read as either. A perimeter word puts its nodes in the internal network (an appliance's public
# address is the client's own, but the word doesn't say where the appliance runs). Any other Role (Workstation,
# Domain controller, ...) overrides nothing.
TENANT_WORDS = frozenset({"tenant"})
CLOUD_WORDS = frozenset({"cloud", "azure", "aws", "gcp", "m365", "o365", "entra", "saas"})
PROVIDER_WORDS = frozenset({"azure", "aws", "gcp"})  # the cloud words that name whose cloud it is
ON_PREM_RE = re.compile(r"(?<![a-z0-9])on[^a-z0-9]*prem(?:ises|ise)?(?![a-z0-9])")  # on-prem, on premises, onprem
PERIMETER_WORDS = frozenset({"firewall", "vpn", "router", "proxy", "gateway"})

PRIVATE_V4 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
SHARED_V4 = ipaddress.ip_network("100.64.0.0/10")  # carrier-grade NAT (RFC 6598)
ULA_V6 = ipaddress.ip_network("fc00::/7")

# Which zone rules a map was built by (casemap.json's zone_rules). A map without it is from before #135, when these
# four rules said on-prem; in 2, an Account didn't sit with its Host; in 3, every Host was drawn as a server (cards.py).
ZONE_RULES_VERSION = 4

# rule -> the zone it gives (the rule "role" is a Host Scope override, and gives what its Role says; "vm-list" is a
# row of the Azure VM list, and gives azure; "vm-subscription" is a Host whose name is the ID of a subscription in that
# list, and gives azure; "with-host" is an Account of one Host, and gives that Host's zone)
ZONE_RULES = {
    "host": "internal",           # a Host
    "logon-account": "internal",  # an Account seen only in the timeline (its logons, or what it did on a host)
    "private-ip": "internal",     # an RFC 1918 address: it says nothing about where the machine runs
    "local-ip": "internal",       # loopback, link-local, carrier-grade NAT, IPv6 unique local
    "entra-account": "cloud",    # an Account seen in Entra sign-ins
    "app": "cloud",
    "tenant": "cloud",
    "device": "cloud",           # a Device: Entra knows it by its device ID
    "public-ip": "internet",     # any other address
    "unreadable-ip": "internet", # an IP node whose label isn't an address: not shown to be inside
}

HOST_COLUMN = "Host"  # the Master Timeline's: where a row happened

# IOC List types drawn as badges, and the node types each can match.
IOC_TYPES = {"ipv4": ("IP",), "ipv6": ("IP",), "account": ("Account",), "device": ("Device", "Host")}


class ListError(Exception):
    """A list can't be read: missing columns."""


def fold(text):
    """A name with ASCII letters lowered, nothing else changed."""
    return text.translate(ASCII_LOWER)


def scope_hosts(pick):
    """Host names from the held scope input, excluding rows that describe a Tenant."""
    if pick is None:
        return set()
    return {(r.get("Host") or "").strip() for r in pick.dictionaries()[1]
            if role_zone((r.get("Role") or "").strip()) != "tenant"} - {""}


def address(text):
    """The IP address in text (an IPv4-mapped IPv6 address as its IPv4 one), or None."""
    try:
        a = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        return a.ipv4_mapped
    return a


def same_address(a, b):
    """Two IP values are the same address; values that aren't addresses must be equal as written."""
    x, y = address(a), address(b)
    if x is None or y is None:
        return a.strip() == b.strip()
    return x == y


def ip_rule(label):
    a = address(label)
    if a is None:
        return "unreadable-ip"
    if a.version == 4:
        if any(a in n for n in PRIVATE_V4):
            return "private-ip"
        if a.is_loopback or a.is_link_local or a in SHARED_V4:
            return "local-ip"
        return "public-ip"
    if a.is_loopback or a.is_link_local or a in ULA_V6:
        return "local-ip"
    return "public-ip"


def role_words(role):
    return set(re.findall(r"[a-z0-9]+", fold(role or "")))


def role_unclear(role):
    """Whether a Role says both on-prem and cloud, so it names no one place."""
    return bool(ON_PREM_RE.search(fold(role or "")) and role_words(role) & CLOUD_WORDS)


def role_zone(role):
    """'tenant', 'azure', 'aws', 'cloud', 'on-prem', 'internal' or None, from a Role's words."""
    words = role_words(role)
    if words & TENANT_WORDS:
        return "tenant"
    if not role_unclear(role):
        if words & CLOUD_WORDS:
            named = words & PROVIDER_WORDS
            return next(iter(named)) if named in ({"azure"}, {"aws"}) else "cloud"
        if ON_PREM_RE.search(fold(role or "")):
            return "on-prem"
    if words & PERIMETER_WORDS:
        return "internal"
    return None


def role_against_azure(role):
    """Whether a Role says its host is somewhere Azure isn't: on-prem, or another provider's cloud."""
    named = role_words(role) & PROVIDER_WORDS
    zone = role_zone(role)
    return zone == "on-prem" or (zone in ("aws", "cloud") and bool(named) and "azure" not in named)


def read_csv(pick, required):
    """(header, [(row, {column: value as written}, [{column, value}] in the header's order)]) or None when the case
    has no such list. pick: discover.py's Pick (its path, its path relative to the root, and its columns). The dict
    is keyed by the canonical column names (discover.py reads other names by meaning); the list keeps the header as
    the file writes it, first of a repeat."""
    if pick is None:
        return None
    rel = pick.rel
    reader = pick.reader()
    header = next(reader, None)
    if header is None:
        raise ListError(f"{rel} is empty: it needs its header row")
    header = [h.strip() for h in header]
    names = pick.header(header)
    missing = [c for c in required if c not in names]
    if missing:
        raise ListError(f"{rel} is missing columns: {', '.join(missing)}")
    rows = []
    for row, values in enumerate(reader, 1):
        rec, fields, seen = {}, [], set()
        for i, (col, name) in enumerate(zip(header, names)):
            value = values[i] if i < len(values) else ""
            if name and name not in rec:
                rec[name] = value
            if col and col not in seen:
                seen.add(col)
                fields.append({"column": col, "value": value})
        rows.append((row, rec, fields))
    return header, rows


def ip_list(text):
    """The addresses a Host Scope IP Address cell lists (`;`-separated), trimmed, empties dropped."""
    return [p.strip() for p in (text or "").split(";") if p.strip()]


# ---- Host Scope -----------------------------------------------------------------------------------

def add_scope(pick, nodes, skip):
    """Attach each Host Scope row to its Host node, adding the host if no edge drew it.

    nodes: {id: node}, changed in place. Returns (report or None, overrides, roles): the casemap's
    `lists.host_scope` object, [(row, host, role, zone, [host node ids], [addresses])] for each
    row whose Role overrides a zone, and {host node id: (row, host, role, [its cells])} for cards.py.
    """
    got = read_csv(pick, SCOPE_REQUIRED)
    if got is None:
        return None, [], {}
    header, rows = got
    report = {"file": pick.rel, "rows": len(rows), "not_drawn": []}
    by_name = {}
    for nid in sorted(nodes):
        if nodes[nid]["type"] == "Host":
            by_name.setdefault(fold(nodes[nid]["label"]), []).append(nid)
    seen = {}
    overrides, roles = [], {}

    def not_drawn(row, value, reason):
        report["not_drawn"].append({"row": row, "value": value, "reason": reason})

    for row, rec, written in rows:
        if not any(v.strip() for v in rec.values()):
            continue  # a blank row
        host, role = rec.get("Host", "").strip(), rec.get("Role", "")
        if not host:
            not_drawn(row, host, "no host")
            skip("host scope: no host")
            continue
        zone = role_zone(role)
        if zone == "tenant":
            not_drawn(row, host, "tenant row")
            continue
        if fold(host) in seen:
            not_drawn(row, host, "repeated host")
            skip("host scope: repeated host")
            continue
        seen[fold(host)] = row
        ids = by_name.get(fold(host))
        if not ids:
            nid = f"host:{host}"
            nodes[nid] = {"id": nid, "type": "Host", "label": host}
            ids = [nid]
        fields = written  # the header as the file writes it, in its order, first of a repeat
        for nid in ids:
            nodes[nid]["scope"] = {"row": row, "fields": fields}
            roles[nid] = (row, host, role.strip(), [f["value"] for f in fields])
        if role_unclear(role):
            report.setdefault("role_unclear", []).append({"row": row, "host": host, "role": role.strip()})
        if zone:
            overrides.append((row, host, role.strip(), zone, ids, ip_list(rec.get("IP Address"))))
    return report, overrides, roles


# ---- coverage (docs/zones-and-iocs.md) ----------------------------------------------------------
# How far a Host Scope host's logs cover the timeline. Values are trimmed before they are read, as
# every adapter trims them; the scope fields stay as written. A value that doesn't match is reported
# and left unread: nothing here invents a span, a clear or a "still in".

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
_CLOCK = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"
SPAN_RE = re.compile(rf"^(?:(?P<name>.+?) )?(?P<frm>{_CLOCK}) to (?P<to>{_CLOCK})(?P<rolled> \(rolled\))?$")
CLEAR_RE = re.compile(
    rf"^(?:Security 1102|System 104) at {_CLOCK}(?:; ?(?:Security 1102|System 104) at {_CLOCK})*$")
STILL_RE = re.compile(r"^yes: (.+)$")

LOG_COLUMNS = ("Security Log Covers", "TS Logs Cover", "Other Coverage")
# Two dates with "to" between them are meant as a span, so one that can't be read is reported. Any other text in Other
# Coverage is the analyst's note.
MEANT_AS_SPAN_RE = re.compile(r"[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}.* to .*[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}", re.S)
COVERAGE_RULES_VERSION = 2  # lists.host_scope.coverage_rules: a map without it had no notes and split inside brackets
PRIMARY_LOGS = frozenset({"Security Log Covers", "TS Logs Cover"})
STATUS_WORDS = frozenset({"touched", "not seen", "not collected", "cannot tell"})
_UNPARSED_ORDER = ("Status", "Collected (UTC)", "Security Log Covers", "TS Logs Cover", "Other Coverage",
                   "Log Cleared", "Still In?")


def timeline_window(times):
    """(first, last) of the times that are `yyyy-MM-dd HH:mm:ss`, or None. Other text is ignored."""
    good = []
    for t in times:
        if not isinstance(t, str):
            continue
        t = t.strip()
        if TIME_RE.match(t):
            good.append(t)
    if not good:
        return None
    return min(good), max(good)


def _span(text, labelled):
    """One cell, or one Other Coverage part: blank, none, a span, or unparsed."""
    if text == "":
        return {"text": "", "read": "blank"}
    if text == "none":
        return {"text": "none", "read": "none"}
    m = SPAN_RE.match(text)
    if not m or (m.group("name") and not labelled) or m.group("frm") > m.group("to"):
        return {"text": text, "read": "unparsed"}
    out = {"text": text, "read": "span", "from": m.group("frm"), "to": m.group("to")}
    if m.group("rolled"):
        out["rolled"] = True
    if m.group("name"):
        out["name"] = m.group("name")
    return out


def _log_parts(column, raw):
    text = (raw or "").strip()
    if column != "Other Coverage":
        return [_span(text, False)]
    if text == "":
        return [_span("", True)]
    parts = [p.strip() for p in split_parts(text) if p.strip()]
    if not parts:
        return [{"text": text, "read": "unparsed"}]
    out = [_span(p, True) for p in parts]
    for part in out:
        if part["read"] == "unparsed" and not MEANT_AS_SPAN_RE.search(part["text"]):
            part["read"] = "note"
    return out


def split_parts(text):
    """A cell's parts, split at each `;` that isn't inside a pair of brackets. A bracket that never closes, or closes
    nothing, is plain text."""
    ends, open_at = {}, []
    for i, c in enumerate(text):
        if c in "([{":
            open_at.append((c, i))
        elif c in ")]}":
            at = next((k for k in range(len(open_at) - 1, -1, -1) if open_at[k][0] + c in ("()", "[]", "{}")), None)
            if at is not None:
                ends[open_at[at][1]] = i
                del open_at[at:]
    parts, start, i = [], 0, 0
    while i < len(text):
        if i in ends:
            i = ends[i]
        elif text[i] == ";":
            parts.append(text[start:i])
            start = i + 1
        i += 1
    return parts + [text[start:]]


def _judge(entry, window):
    """Set covers/why. A span with no window is not judged. `none` on Security or TS is a gap anyway."""
    if entry["read"] == "none" and entry["column"] in PRIMARY_LOGS:
        entry["covers"] = False
        entry["why"] = ["none"]
        return
    if entry["read"] != "span" or window is None:
        return
    first, last = window
    why = []
    if entry["from"] > first:
        why.append("starts-after")
    if entry["to"] < last:
        why.append("ends-before")
    entry["covers"] = not why
    if why:
        entry["why"] = why


def _is_gap(entry):
    if entry["read"] == "none" and entry["column"] in PRIMARY_LOGS:
        return True
    return entry["read"] == "span" and entry.get("covers") is False


def _status(raw):
    text = (raw or "").strip()
    if text == "":
        return {"text": "", "read": "blank"}
    if text in STATUS_WORDS:
        return {"text": text, "read": "known"}
    return {"text": text, "read": "unparsed"}


def _collected(raw):
    text = (raw or "").strip()
    if text == "":
        return {"text": "", "read": "blank"}
    if TIME_RE.match(text):
        return {"text": text, "read": "time"}
    return {"text": text, "read": "unparsed"}


def _cleared(raw):
    text = (raw or "").strip()
    if text == "":
        return {"text": "", "read": "blank"}
    if text == "no":
        return {"text": text, "read": "no"}
    if CLEAR_RE.match(text):
        return {"text": text, "read": "cleared"}
    return {"text": text, "read": "unparsed"}


def _still(raw):
    text = (raw or "").strip()
    if text == "":
        return {"text": "", "read": "blank"}
    if text in ("no", "unknown"):
        return {"text": text, "read": text}
    m = STILL_RE.match(text)
    if m and m.group(1).strip():
        return {"text": text, "read": "yes", "detail": m.group(1).strip()}
    return {"text": text, "read": "unparsed"}


def coverage_of(fields, window, row, columns=None):
    """The host's `coverage` plus an `unparsed` list, from its scope fields.

    window is (first, last) or None. A missing coverage column is a blank: nothing was stated.
    `unparsed` is for the report; cover_hosts takes it off before the object goes on the node. columns:
    {field: header text} as discovery read the Host Scope (the node carries its row as written), so each field is
    found under whatever name the file gives it; its notes name the field.
    """
    by = {}
    for f in fields:
        by.setdefault(f["column"], f["value"])
    if columns:
        by = {field: by.get(header, "") for field, header in columns.items()}
    status = _status(by.get("Status", ""))
    collected = _collected(by.get("Collected (UTC)", ""))
    cleared = _cleared(by.get("Log Cleared", ""))
    still = _still(by.get("Still In?", ""))
    logs, unparsed = [], []

    def note(column, value):
        if value != "":
            unparsed.append({"row": row, "column": column, "value": value})

    if status["read"] == "unparsed":
        note("Status", status["text"])
    if collected["read"] == "unparsed":
        note("Collected (UTC)", collected["text"])
    for column in LOG_COLUMNS:
        for part in _log_parts(column, by.get(column, "")):
            entry = {"column": column, **part}
            _judge(entry, window)
            logs.append(entry)
            if entry["read"] == "unparsed":
                note(column, entry["text"])
    if cleared["read"] == "unparsed":
        note("Log Cleared", cleared["text"])
    if still["read"] == "unparsed":
        note("Still In?", still["text"])

    marks = []
    if status["read"] == "known" and status["text"] == "not collected":
        marks.append("not-collected")
    gap = any(_is_gap(log) for log in logs)
    if gap:
        marks.append("gap")
    if cleared["read"] == "cleared":
        marks.append("cleared")
    if still["read"] == "yes":
        marks.append("still-in")
    unread = (status["read"] == "unparsed" or cleared["read"] == "unparsed" or still["read"] == "unparsed"
              or any(log["read"] == "unparsed" for log in logs))
    covered = any(log["column"] in PRIMARY_LOGS and log["read"] == "span" and log.get("covers") is True
                  for log in logs)
    if status["read"] == "known" and status["text"] == "not collected":
        completeness = "not-collected"
    elif gap:
        completeness = "gap"
    elif cleared["read"] == "cleared":
        completeness = "cleared"
    elif unread:
        completeness = "unknown"
    elif covered:
        completeness = "covers"
    else:
        completeness = "unknown"
    return {"row": row, "status": status, "collected": collected, "logs": logs, "cleared": cleared,
            "still_in": still, "marks": marks, "completeness": completeness, "unparsed": unparsed}


def cover_hosts(nodes, window, report, columns=None):
    """Set `coverage` on each Host add_scope gave a row, and the report's window and unparsed list.

    Reads the fields already on the node, not the file again. report is lists.host_scope, or None
    when the case has no Host Scope. window is the case window's pair (spans.py), or None.
    """
    if report is None:
        return
    if window:
        report["window"] = {"first": window[0], "last": window[1]}
    seen, unparsed = set(), []
    ranked = sorted((n for n in nodes.values() if n.get("type") == "Host" and "scope" in n),
                    key=lambda n: (n["scope"]["row"], n["id"]))
    for n in ranked:
        cov = coverage_of(n["scope"]["fields"], window, n["scope"]["row"], columns)
        bad = cov.pop("unparsed")
        n["coverage"] = cov
        if n["scope"]["row"] not in seen:
            seen.add(n["scope"]["row"])
            unparsed.extend(bad)
    report["unparsed"] = unparsed
    report["coverage_rules"] = COVERAGE_RULES_VERSION


# ---- zones --------------------------------------------------------------------------------------

def rule_of(node, entra_accounts):
    t = node["type"]
    if t == "Host":
        return "host"
    if t == "IP":
        return ip_rule(node["label"])
    if t == "Account":
        return "entra-account" if node["id"] in entra_accounts else "logon-account"
    if t == "App":
        return "app"
    if t == "Tenant":
        return "tenant"
    return "device"


def tenants_of(nodes, edges):
    """{node id: (Tenant id, via)} for the cloud nodes the evidence ties to exactly one Tenant.

    A Tenant is its own; an App's is where its resource-tenant edges go; an Account's where its
    home-tenant edges go, or, only when it has no home-tenant edge at all, the one Tenant of the Apps it
    signs in to; a Device's the one Tenant of the Accounts it signs in as. Ties to several give none,
    and so does any App or Account in the chain whose own Tenant is unknown: a weaker signal stands in
    only for absent evidence, never for evidence that disagrees.
    """
    out = {nid: (nid, "self") for nid, n in nodes.items() if n["type"] == "Tenant"}
    reach = {}
    for e in edges:
        reach.setdefault((e["from"], e["kind"]), set()).add(e["to"])

    def one(ids):
        return next(iter(ids)) if len(ids) == 1 else None

    for nid, n in nodes.items():
        if n["type"] == "App":
            t = one(reach.get((nid, "resource-tenant"), set()))
            if t:
                out[nid] = (t, "resource-tenant")
    for nid, n in nodes.items():
        if n["type"] == "Account":
            homes = reach.get((nid, "home-tenant"), set())
            if homes:  # its sign-ins name its home tenant: that decides, even when they disagree
                t = one(homes)
                if t:
                    out[nid] = (t, "home-tenant")
                continue
            apps = {a for a in reach.get((nid, "signin"), set()) if nodes[a]["type"] == "App"}
            t = one({out[a][0] for a in apps if a in out}) if apps and all(a in out for a in apps) else None
            if t:
                out[nid] = (t, "apps")
    for nid, n in nodes.items():
        if n["type"] == "Device":
            accts = reach.get((nid, "signin"), set())
            t = one({out[a][0] for a in accts if a in out}) if accts and all(a in out for a in accts) else None
            if t:
                out[nid] = (t, "accounts")
    return out


def assign_zones(nodes, edges, entra_accounts, overrides, vms=None, boxes=None):
    """Give every node its `zone`. nodes: {id: node}, changed in place; edges: the final edge list;
    entra_accounts: ids of Accounts holding a name the Entra adapter saw; overrides from add_scope;
    vms: {Host node id: the Azure VM list row that names it} from azure.match; boxes: {Host node id: the node id of the
    cloud account whose box it sits in} from cards.read, which has set `drawn_as`.

    Role beats the VM list where the two disagree, and the node carries both. Where the Role only says
    "cloud" or names a perimeter device, the VM list says more, so it places the host."""
    vms, boxes = vms or {}, boxes or {}
    tenants = tenants_of(nodes, edges)
    for nid in sorted(nodes):
        n = nodes[nid]
        rule = rule_of(n, entra_accounts)
        zone = {"name": ZONE_RULES[rule], "rule": rule}
        if zone["name"] == "cloud" and nid in tenants:
            zone["tenant"], zone["tenant_via"] = tenants[nid]
        n["zone"] = zone
    for nid, vm in vms.items():
        before = nodes[nid]["zone"]
        nodes[nid]["zone"] = {"name": "azure", "rule": "vm-list", "vm": vm,
                              "instead_of": {"name": before["name"], "rule": before["rule"]}}
    by_id = {nid for nid, n in nodes.items() if n.get("drawn_as", {}).get("by") == "vm-list"}
    for nid in by_id:
        before = nodes[nid]["zone"]
        nodes[nid]["zone"] = {"name": "azure", "rule": "vm-subscription",
                              "instead_of": {"name": before["name"], "rule": before["rule"]}}
    moved = set()
    for row, host, role, name, host_ids, addrs in overrides:
        targets = list(host_ids)
        targets += [nid for nid in sorted(nodes) if nodes[nid]["type"] == "IP"
                    and any(same_address(nodes[nid]["label"], a) for a in addrs)]
        for nid in targets:
            if nid in moved:
                continue  # the first row that names a node wins
            moved.add(nid)
            vm, against = vms.get(nid), role_against_azure(role)
            if (vm or nid in by_id) and name != "azure" and not against:
                continue  # the Role doesn't say where; the VM list does
            before = nodes[nid]["zone"]
            nodes[nid]["zone"] = {"name": name, "rule": "role",
                                  "scope": {"row": row, "host": host, "role": role},
                                  "instead_of": (before["instead_of"] if vm or nid in by_id else
                                                 {"name": before["name"], "rule": before["rule"]})}
            if vm:
                nodes[nid]["zone"]["vm"] = vm
                if against:
                    nodes[nid]["zone"]["differs"] = True
    for nid, box in boxes.items():
        # a Role that puts a VM somewhere Azure isn't takes it out of its subscription's box too
        if nid == box or "drawn_as" in nodes[nid] and nodes[nid]["drawn_as"]["kind"] != "appliance" \
                or nodes[nid]["zone"]["name"] == "azure":
            nodes[nid]["zone"]["box"] = box
    follow_hosts(nodes, entra_accounts)


def one_host(node):
    """The folded name of the one Host every name of an Account is local to (docs/merges.md), or None."""
    if "members" in node:
        hosts = {fold(m.get("host") or "") for m in node["members"]}
    else:
        hosts = {fold(h) for h in node.get("account_hosts", [])}
    return (hosts.pop() or None) if len(hosts) == 1 else None


def follow_hosts(nodes, entra_accounts):
    """Put each Account that belongs to one Host in the box something placed that Host in; its zone names the Host.

    It stays by its own rule when Entra knows it, when any of its names isn't local or they belong to several Hosts,
    and when its Host isn't drawn or is still in the internal network."""
    hosts = {}
    for nid in sorted(nodes):
        if nodes[nid]["type"] == "Host":
            hosts.setdefault(fold(nodes[nid]["label"]), nid)  # spellings of one name are always in one box
    for nid in sorted(nodes):
        n = nodes[nid]
        if n["type"] != "Account" or nid in entra_accounts:
            continue
        host = hosts.get(one_host(n))
        if host and nodes[host]["zone"]["name"] != "internal":
            before = n["zone"]
            n["zone"] = {"name": nodes[host]["zone"]["name"], "rule": "with-host", "host": host,
                         "instead_of": {"name": before["name"], "rule": before["rule"]}}
            if "box" in nodes[host]["zone"]:
                n["zone"]["box"] = nodes[host]["zone"]["box"]


# ---- IOC List -----------------------------------------------------------------------------------

class CardValues:
    """The values an IOC List entry can match on the cards, indexed once for the whole list."""

    def __init__(self, nodes):
        self.accounts = names.AnalystAccounts(nodes)
        self.ips, self.machines = {}, {}
        for node in nodes:
            if node["type"] in IOC_TYPES["ipv4"]:
                self.ips.setdefault(address(node["label"]) or node["label"].strip(), {})[node["id"]] = node["label"]
            elif node["type"] in IOC_TYPES["device"]:
                values = [node["label"]] + [m["name"] for m in node.get("members", [])]
                if node["type"] == "Device" and node["id"].startswith("device:"):
                    values.append(node["id"][len("device:"):])
                for value in values:
                    self.machines.setdefault(fold(value), {}).setdefault(node["id"], value)

    def matching(self, type_key, indicator):
        """{node id: its value the indicator matches (its label, a member's name or a device ID)}."""
        if type_key == "account":
            return self.accounts.iocs(indicator)
        if type_key == "device":
            return self.machines.get(fold(indicator), {})
        return self.ips.get(address(indicator) or address(mentions.read(indicator)[0]) or indicator, {})


# Which rules the IOC List's text matches were made by (casemap.json's lists.ioc_list.text_rules). A map without it
# is from before #164 and #137: it looked only for the entries that badge no card, by fewer rules.
TEXT_RULES_VERSION = 2
# An indicator named in more timeline rows than this keeps, and marks, only its first few on each Host. All are counted.
COMMON_ROWS = 100
COMMON_KEPT = 3
UNNAMED_COLUMN = "(no header)"


def named_in(found, hosts, nodes):
    """An entry's `timeline`: where the timeline names it. found: what mentions.rows_naming gives for it, or None.
    hosts: each timeline row's Host."""
    if not found:
        return {"count": 0}
    rows, by_host = found["rows"], {}
    for n, columns in rows.items():
        host = by_host.setdefault(hosts[n - 1], {"count": 0, "rows": [], "elsewhere": False})
        host["count"] += 1
        host["elsewhere"] = host["elsewhere"] or columns != [HOST_COLUMN]
        if len(rows) <= COMMON_ROWS or host["count"] <= COMMON_KEPT:
            host["rows"].append(n)
    out = {"count": len(rows), "hosts": [], "columns": {}}
    for name, host in by_host.items():
        item = {"name": name, "count": host["count"], "rows": host["rows"]}
        if name and f"host:{name}" not in nodes:
            item["off_map"] = True
        if not host["elsewhere"]:
            item["host_column_only"] = True
        out["hosts"].append(item)
    for n in sorted(n for host in by_host.values() for n in host["rows"]):
        for column in rows[n]:
            out["columns"].setdefault(column, []).append(n)
    if found["written"]:
        out["written"] = [{"text": text, "row": n} for text, n in found["written"].values()]
    return out


def add_iocs(pick, nodes, skip, timeline=()):
    """Badge the nodes each IOC List entry matches, and say where the timeline names every entry. nodes: {id: node},
    changed in place. timeline: each Master Timeline row in order, as (its Host, [(column, text)]) (casemap.timeline_cells).
    Returns the casemap's `lists.ioc_list` object, or None when the case has no IOC List."""
    got = read_csv(pick, IOC_REQUIRED)
    if got is None:
        return None
    _header, rows = got
    report = {"file": pick.rel, "rows": len(rows), "text_rules": TEXT_RULES_VERSION, "entries": [], "not_drawn": []}
    cards = CardValues([nodes[nid] for nid in sorted(nodes)])
    for row, rec, _written in rows:
        get = lambda col: rec.get(col, "").strip()  # noqa: E731
        if not any(v.strip() for v in rec.values()):
            continue  # a blank row
        kind, indicator = get("Type"), get("Indicator")
        entry = {"row": row, "type": kind, "indicator": indicator}
        said = {"context": get("Context"), "confidence": get("Confidence"), "action": get("Action")}
        report["entries"].append({**entry, **{k: v for k, v in said.items() if v}})
        if not indicator:
            report["not_drawn"].append({**entry, "reason": "no indicator"})
            skip("ioc list: no indicator")
            continue
        type_key = fold(kind)
        if type_key not in IOC_TYPES:
            report["not_drawn"].append({**entry, "reason": "type not drawn"})
            continue
        hits = cards.matching(type_key, indicator)
        for nid in sorted(hits):
            nodes[nid].setdefault("iocs", []).append({**entry, **said, "matches": hits[nid]})
        if not hits:
            report["not_drawn"].append({**entry, "reason": "no matching node"})
    wanted = [e for e in report["entries"] if e["indicator"]]
    hosts = []

    def cells():
        for host, row in timeline:
            hosts.append(host)
            yield row
    found = mentions.rows_naming((e["indicator"] for e in wanted), cells()) if wanted else {}
    for e in wanted:
        if mentions.is_short(e["indicator"]):
            e["short"] = True
        e["timeline"] = named_in(found.get(e["indicator"]), hosts, nodes)
    return report


def tally(items):
    counts = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return ", ".join(f"{k}: {n}" for k, n in sorted(counts.items()))


def report_lines(casemap):
    """The builder's report for the lists and the zones."""
    lists = casemap.get("lists") or {}
    lines = []
    if casemap.get("nodes") and all("zone" in n for n in casemap["nodes"]):
        lines.append("nodes by zone: " + tally(n["zone"]["name"] for n in casemap["nodes"]))
        moved = [n for n in casemap["nodes"] if n["zone"]["rule"] == "role"]
        if moved:
            lines.append(f"Host Scope Role set the zone of {len(moved)} nodes: " +
                         report_text.some((f"{n['label']} ({n['zone']['name']}, row {n['zone']['scope']['row']})"
                                           for n in moved), where="each card's panel says"))
        for n in casemap["nodes"]:
            if n["zone"].get("differs"):
                z = n["zone"]
                lines.append(f"! {n['label']}: Host Scope row {z['scope']['row']} says {z['scope']['role']}, but "
                             f"{z['vm']['file']} : {z['vm']['row']} lists it as an Azure VM; drawn by the Role")
        with_host = [n for n in casemap["nodes"] if n["zone"]["rule"] == "with-host"]
        if with_host:
            label = {n["id"]: n["label"] for n in casemap["nodes"]}
            lines.append(f"{len(with_host)} account{' sits' if len(with_host) == 1 else 's sit'} with "
                         f"{'its' if len(with_host) == 1 else 'their'} host: " +
                         report_text.some((f"{n['label']} ({n['zone']['name']}, with {label[n['zone']['host']]})"
                                           for n in with_host), where="each card's panel says"))
        for s in (lists.get("host_scope") or {}).get("role_unclear", []):
            lines.append(f"! Host Scope row {s['row']}: the Role says both on-prem and cloud, so it sets no place: "
                         f"{s['host']}, {s['role']}")
    scope = lists.get("host_scope")
    if scope:
        hosts = [n for n in casemap["nodes"] if n.get("scope")]
        touched = {e[end] for e in casemap.get("edges", []) for end in ("from", "to")}
        lines.append(f"read {scope['rows']} Host Scope rows from {scope['file']}: {len(hosts)} hosts, "
                     f"{sum(1 for n in hosts if n['id'] not in touched)} with no edge")
        for reason in ("no host", "repeated host", "tenant row"):
            left = [s for s in scope["not_drawn"] if s["reason"] == reason]
            mark = "" if reason == "tenant row" else report_text.PROBLEM
            lines += [f"{mark}Host Scope row {s['row']} not drawn ({reason}): {s['value']}"
                      for s in left[:report_text.SHOWN]]
            if left[report_text.SHOWN:]:
                lines.append(f"{mark}and {len(left) - report_text.SHOWN} more Host Scope rows not drawn ({reason}; "
                             "casemap.json, lists.host_scope.not_drawn)")
        covered = [n for n in casemap["nodes"] if n.get("coverage")]
        bad = scope.get("unparsed") or []
        if covered or bad:
            lines.append("coverage of " + str(len(covered)) + " hosts: " +
                         tally(n["coverage"]["completeness"] for n in covered))
            for u in bad[:report_text.SHOWN]:
                lines.append(f"! Host Scope row {u['row']}: couldn't parse {u['column']}: {u['value']}")
            if bad[report_text.SHOWN:]:
                lines.append(f"! and {len(bad) - report_text.SHOWN} more Host Scope cells that couldn't be parsed "
                             "(casemap.json, lists.host_scope.unparsed)")
        unread = scope.get("unread_times") or []
        for u in unread[:report_text.SHOWN]:
            lines.append(f"! Host Scope row {u['row']}: {u['column']} isn't a time CaseMAP reads: {u['value']}")
        if unread[report_text.SHOWN:]:
            lines.append(f"! and {len(unread) - report_text.SHOWN} more Host Scope times CaseMAP doesn't read, so dwell "
                         "is unchecked against them (casemap.json, lists.host_scope.unread_times)")
    iocs = lists.get("ioc_list")
    if iocs:
        badged = [n for n in casemap["nodes"] if n.get("iocs")]
        used = {b["row"] for n in badged for b in n["iocs"]}
        lines.append(f"read {iocs['rows']} IOC List rows from {iocs['file']}: {len(used)} rows badge "
                     f"{len(badged)} nodes")
        lines += ioc_lines(iocs["entries"], used)
    return lines


def ioc_lines(entries, badged):
    """Where the timeline names each IOC List entry: the ones it names, with their rows and Hosts, then the others.
    badged: the IOC List rows that badge a card."""
    lines = []
    blank = [e["row"] for e in entries if not e["indicator"]]
    if blank:
        lines.append(f"IOC List {report_text.rows_text(blank)}: no indicator, not used")
    entries = [e for e in entries if e["indicator"]]
    where = "casemap.json, lists.ioc_list.entries"

    def listed(group, text):
        lines.extend(f"    row {e['row']}: {e['type']} {e['indicator']}{text(e)}" for e in group[:report_text.SHOWN])
        if group[report_text.SHOWN:]:
            lines.append(f"    and {len(group) - report_text.SHOWN:,} more ({where})")

    def places(e):
        t = e["timeline"]
        rows = sorted(n for host in t["hosts"] for n in host["rows"])
        on = [host["name"] or "no Host" for host in t["hosts"]]
        return (", timeline " + report_text.rows_text(rows, t["count"]) + ", on " +
                report_text.some(on, shown=3) + (", shown on its card" if e["row"] in badged else ""))

    named = [e for e in entries if e["timeline"]["count"]]
    if named:
        lines.append(f"  in the timeline's text: {len(named):,} ({tally(e['type'] or '(no type)' for e in named)})")
        listed(named, places)
    common = [e for e in named if e["timeline"]["count"] > COMMON_ROWS]
    if common:
        lines.append(f"  in more than {COMMON_ROWS} timeline rows, so only the first {COMMON_KEPT} on each host are marked: " +
                     report_text.some((e["indicator"] for e in common), where=where))
    short = [e for e in named if e.get("short")]
    if short:
        lines.append(f"  fewer than {mentions.SHORT} letters and digits, so counted but marked nowhere: " +
                     report_text.some((e["indicator"] for e in short), where=where))
    absent = [e for e in entries if not e["timeline"]["count"]]
    if absent:
        lines.append(f"  not in the timeline's text, which doesn't mean not in the evidence: {len(absent):,} "
                     f"({tally(e['type'] or '(no type)' for e in absent)})")
        listed(absent, lambda e: ", but it has a card" if e["row"] in badged else "")
    return lines
