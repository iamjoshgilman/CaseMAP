"""The case's own lists on the map: Host Scope hosts, zones and IOC badges. Standard library only.

The full rules, and why, are in docs/zones-and-iocs.md. In short:

- Host Scope (the case's Host Scope, wherever discover.py finds it): each row's Host becomes a Host node, edges or
  not, and the node carries the row's fields as written (`scope`). A row names an existing Host node
  when its Host is the node's label with ASCII letters case-folded (Windows host names are case-
  insensitive); nothing else is changed, so `WS01.corp.example.com` is not `WS01`. The same row's
  coverage columns say how far that host's logs cover the timeline (`coverage`); the rules are in
  docs/zones-and-iocs.md.
- Zones: every node sits in one: on-prem, cloud (with the Tenant whose box it sits in, when the
  evidence gives one) or internet, by fixed rules (ZONE_RULES below). A Host Scope row whose Role
  names a perimeter or cloud role overrides the zone of its Host node and of the IP nodes its
  IP Address column lists; the node keeps the row, the Role, and the zone the rules alone gave.
- IOC badges (the case's IOC List, found the same way): an IPv4, IPv6, Account or Device entry that
  matches a node badges it with the row's Type, Indicator, Context, Confidence and Action, citing the
  row. Every other type is not drawn, and is counted as not drawn in the report.

Matching is exact, with two documented exceptions: IP addresses compare as addresses (so IPv6 letter
case and zero compression don't matter), and names (accounts, hosts, device names and IDs) compare with
ASCII letters case-folded and nothing else changed. Values are trimmed of surrounding whitespace, as
every adapter trims them.

Rows are counted from 1 after the header, every CSV record a row (a blank one too), so row numbers
match the citations and the checks.
"""

import csv
import ipaddress
import re
import string

SCOPE_REQUIRED = ("Host", "Role", "IP Address")
IOC_REQUIRED = ("Type", "Indicator", "Context", "Confidence")

ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

# A Role is read as words (ASCII letters and digits, case-folded): "Firewall (SSL-VPN)" is firewall, ssl, vpn.
# A row whose Role has a tenant word is a tenant, not a host: it is not drawn as a Host. Otherwise a cloud
# word puts its nodes in the cloud, and a perimeter word puts them on-prem (an appliance's public address
# is the client's own). Any other Role (Workstation, Domain controller, ...) overrides nothing.
TENANT_WORDS = frozenset({"tenant"})
CLOUD_WORDS = frozenset({"cloud", "azure", "aws", "gcp", "m365", "o365", "entra", "saas"})
PERIMETER_WORDS = frozenset({"firewall", "vpn", "router", "proxy", "gateway"})

PRIVATE_V4 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
SHARED_V4 = ipaddress.ip_network("100.64.0.0/10")  # carrier-grade NAT (RFC 6598)
ULA_V6 = ipaddress.ip_network("fc00::/7")

# rule -> the zone it gives (the rule "role" is a Host Scope override, and gives what its Role says)
ZONE_RULES = {
    "host": "on-prem",           # a Host
    "logon-account": "on-prem",  # an Account seen only in on-prem logons (the timeline)
    "private-ip": "on-prem",     # an RFC 1918 address
    "local-ip": "on-prem",       # loopback, link-local, carrier-grade NAT, IPv6 unique local
    "entra-account": "cloud",    # an Account seen in Entra sign-ins
    "app": "cloud",
    "tenant": "cloud",
    "device": "cloud",           # a Device: Entra knows it by its device ID
    "public-ip": "internet",     # any other address
    "unreadable-ip": "internet", # an IP node whose label isn't an address: not shown to be inside
}

# IOC List types drawn as badges, and the node types each can match.
IOC_TYPES = {"ipv4": ("IP",), "ipv6": ("IP",), "account": ("Account",), "device": ("Device", "Host")}


class ListError(Exception):
    """A list can't be read: missing columns."""


def fold(text):
    """A name with ASCII letters lowered, nothing else changed."""
    return text.translate(ASCII_LOWER)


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


def role_zone(role):
    """'tenant', 'cloud', 'on-prem' or None, from a Role's words."""
    words = set(re.findall(r"[a-z0-9]+", fold(role or "")))
    if words & TENANT_WORDS:
        return "tenant"
    if words & CLOUD_WORDS:
        return "cloud"
    if words & PERIMETER_WORDS:
        return "on-prem"
    return None


def read_csv(pick, required):
    """(header, [(row, {column: value as written}, [{column, value}] in the header's order)]) or None when the case
    has no such list. pick: discover.py's Pick (its path, its path relative to the root, and its columns). The dict
    is keyed by the canonical column names (discover.py reads other names by meaning); the list keeps the header as
    the file writes it, first of a repeat."""
    if pick is None:
        return None
    rel = pick.rel
    with open(pick.path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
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

    nodes: {id: node}, changed in place. Returns (report or None, overrides): the casemap's
    `lists.host_scope` object, and [(row, host, role, zone, [host node ids], [addresses])] for each
    row whose Role overrides a zone.
    """
    got = read_csv(pick, SCOPE_REQUIRED)
    if got is None:
        return None, []
    header, rows = got
    report = {"file": pick.rel, "rows": len(rows), "not_drawn": []}
    by_name = {}
    for nid in sorted(nodes):
        if nodes[nid]["type"] == "Host":
            by_name.setdefault(fold(nodes[nid]["label"]), []).append(nid)
    seen = {}
    overrides = []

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
        if zone:
            overrides.append((row, host, role.strip(), zone, ids, ip_list(rec.get("IP Address"))))
    return report, overrides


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
    parts = [p.strip() for p in text.split(";") if p.strip()]
    if not parts:
        return [{"text": text, "read": "unparsed"}]
    return [_span(p, True) for p in parts]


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
    when the case has no Host Scope. window is timeline_window's pair, or None.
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


def assign_zones(nodes, edges, entra_accounts, overrides):
    """Give every node its `zone`. nodes: {id: node}, changed in place; edges: the final edge list;
    entra_accounts: ids of Accounts holding a name the Entra adapter saw; overrides from add_scope."""
    tenants = tenants_of(nodes, edges)
    for nid in sorted(nodes):
        n = nodes[nid]
        rule = rule_of(n, entra_accounts)
        zone = {"name": ZONE_RULES[rule], "rule": rule}
        if zone["name"] == "cloud" and nid in tenants:
            zone["tenant"], zone["tenant_via"] = tenants[nid]
        n["zone"] = zone
    moved = set()
    for row, host, role, name, host_ids, addrs in overrides:
        targets = list(host_ids)
        targets += [nid for nid in sorted(nodes) if nodes[nid]["type"] == "IP"
                    and any(same_address(nodes[nid]["label"], a) for a in addrs)]
        for nid in targets:
            if nid in moved:
                continue  # the first row that names a node wins
            moved.add(nid)
            before = nodes[nid]["zone"]
            nodes[nid]["zone"] = {"name": name, "rule": "role",
                                  "scope": {"row": row, "host": host, "role": role},
                                  "instead_of": {"name": before["name"], "rule": before["rule"]}}


# ---- IOC List -----------------------------------------------------------------------------------

def ioc_matches(type_key, indicator, node):
    """The value of the node the indicator matches (its label, a member name or a device ID), or None."""
    if node["type"] not in IOC_TYPES[type_key]:
        return None
    if type_key in ("ipv4", "ipv6"):
        return node["label"] if same_address(indicator, node["label"]) else None
    names = [node["label"]] + [m["name"] for m in node.get("members", [])]
    if node["type"] == "Device" and node["id"].startswith("device:"):
        names.append(node["id"][len("device:"):])
    want = fold(indicator)
    return next((name for name in names if fold(name) == want), None)


def add_iocs(pick, nodes, skip):
    """Badge the nodes each IOC List entry matches. nodes: {id: node}, changed in place.
    Returns the casemap's `lists.ioc_list` object, or None when the case has no IOC List."""
    got = read_csv(pick, IOC_REQUIRED)
    if got is None:
        return None
    _header, rows = got
    report = {"file": pick.rel, "rows": len(rows), "not_drawn": []}
    for row, rec, _written in rows:
        get = lambda col: rec.get(col, "").strip()  # noqa: E731
        if not any(v.strip() for v in rec.values()):
            continue  # a blank row
        kind, indicator = get("Type"), get("Indicator")
        entry = {"row": row, "type": kind, "indicator": indicator}
        if not indicator:
            report["not_drawn"].append({**entry, "reason": "no indicator"})
            skip("ioc list: no indicator")
            continue
        type_key = fold(kind)
        if type_key not in IOC_TYPES:
            report["not_drawn"].append({**entry, "reason": "type not drawn"})
            continue
        hit = False
        for nid in sorted(nodes):
            value = ioc_matches(type_key, indicator, nodes[nid])
            if value is None:
                continue
            hit = True
            nodes[nid].setdefault("iocs", []).append(
                {**entry, "context": get("Context"), "confidence": get("Confidence"), "action": get("Action"),
                 "matches": value})
        if not hit:
            report["not_drawn"].append({**entry, "reason": "no matching node"})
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
                         ", ".join(f"{n['label']} ({n['zone']['name']}, row {n['zone']['scope']['row']})"
                                   for n in moved))
    scope = lists.get("host_scope")
    if scope:
        hosts = [n for n in casemap["nodes"] if n.get("scope")]
        touched = {e[end] for e in casemap.get("edges", []) for end in ("from", "to")}
        lines.append(f"read {scope['rows']} Host Scope rows from {scope['file']}: {len(hosts)} hosts, "
                     f"{sum(1 for n in hosts if n['id'] not in touched)} with no edge")
        for s in scope["not_drawn"]:
            lines.append(f"Host Scope row {s['row']} not drawn ({s['reason']}): {s['value']}")
        covered = [n for n in casemap["nodes"] if n.get("coverage")]
        bad = scope.get("unparsed") or []
        if covered or bad:
            window = scope.get("window")
            if window:
                lines.append(f"case window {window['first']} to {window['last']} (the timeline's span)")
            else:
                lines.append("no case window: the timeline has no time to compare")
            lines.append("coverage of " + str(len(covered)) + " hosts: " +
                         tally(n["coverage"]["completeness"] for n in covered))
            for u in bad:
                lines.append(f"Host Scope row {u['row']}: couldn't parse {u['column']}: {u['value']}")
    iocs = lists.get("ioc_list")
    if iocs:
        badged = [n for n in casemap["nodes"] if n.get("iocs")]
        used = {b["row"] for n in badged for b in n["iocs"]}
        lines.append(f"read {iocs['rows']} IOC List rows from {iocs['file']}: {len(used)} rows badge "
                     f"{len(badged)} nodes")
        by_type = [s["type"] or "(no type)" for s in iocs["not_drawn"] if s["reason"] == "type not drawn"]
        if by_type:
            lines.append(f"IOC List rows not drawn (their type isn't drawn): {len(by_type)} ({tally(by_type)})")
        for s in iocs["not_drawn"]:
            if s["reason"] != "type not drawn":
                lines.append(f"IOC List row {s['row']} not drawn ({s['reason']}): {s['type']} {s['indicator']}")
    return lines
