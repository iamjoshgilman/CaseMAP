"""Build a case map from a case root. Standard library only.

    python -I casemap.py --case "<CASE>" [--out DIR] [--inputs MANIFEST] [--timeline PATH] [--host-scope PATH]
                         [--ioc-list PATH] [--findings PATH] [--aliases PATH]

Finds its inputs under the case root by what they are (discover.py, beside this script; docs/inputs.md): the
Master Timeline and the case's other lists by their columns, Entra downloads by their shape, wherever they sit. Writes
<out>/casemap.json (out: <CASE>/Work/casemap when the case has Work, else <CASE>/casemap; format casemap/1) and
casemap.html, a single offline
viewer (floorplan's look, ELK layout, Inter and JetBrains Mono) with the map inlined.

The trust rules (ADR 0001): no citation means no edge; values are kept as the tool wrote them;
the same inputs always give the same map; nothing is fetched.

Timeline adapter: each row with a Source Host or Source IP becomes two Story edges,
Source -> Account and Account -> Host, both citing the row's Evidence citations unchanged.
When a row has both, the Source Host is the source. A remote execution row (REMOTE_EXEC: PsExec's
service install, a remote service or scheduled task, WinRM, WMI) that names its source is one edge,
Source -> Host, kind remote-exec. A row with no source isn't a connection (a process run, a file drop, a
remote execution that doesn't say from where): it is drawn as no edge, and listed in `rows`, in time order,
on its Host's panel (and its Account's), with its citations. Rows it can't use are counted in
`skipped` by reason, listed as written in `skipped_rows` with the reason, and never drawn. Each row is also one of the
edge's `occurrences`: its time, its `input` (which timeline row or sign-in record drew it: the edges one input
makes share it, so the attack-path query can pass an Account on that input alone), and
the indexes of its own citations, which the viewer's time filter recounts from. A row drawn as edges is also
listed in `connections`, in time order, with its Event and Detail as written and the occurrences it became, so the
viewer's Activity list can show the whole Master Timeline (its Story and Findings filters) a row at a time.

Cited row contents (contents.py, beside this script): the values of the rows the map cites, read from
the cited files and carried in `contents`, so the viewer shows them as the tool wrote them, offline.

Entra adapter (entra.py, beside this script): Entra sign-in log JSON anywhere under the case becomes
Environment edges. See that module and docs/entra-signins.md.

Merges (merge.py, beside this script): Accounts with the same UPN or Entra object ID are drawn as one
node, and so are the names the analyst joins in the aliases file. Edges re-point to
the merged node with their citations and occurrences. See docs/merges.md.

Story (story.py, beside this script): when the case has a Findings Tracker, each finding becomes a step of
the walk-through, pointing at the edge occurrences its Supporting Events' timeline rows made (after
merges, so a step follows its edges onto a merged Account). The matching rule is in that module's docstring.

The case's lists (lists.py, beside this script): hosts in the Host Scope become
Host nodes, edges or not, carrying their rows; the same row's coverage columns say how far that host's
logs cover the timeline's span (a value that doesn't parse is reported, not guessed); every node gets
its zone (on-prem, cloud with its Tenant, or internet) by fixed rules that a Host Scope Role can
override; and entries in the IOC List badge the nodes they match. See docs/zones-and-iocs.md.

Saved views (views.py, beside this script): the ready-made views the viewer offers, a "Story only" view and a
footprint for each Account named in the Findings, built from the map alone. The viewer keeps a view in its URL
fragment (views.js), so a view is kept by copying the link.

Attack paths (path.js, beside this script, inlined): the viewer answers "how did this card reach that one" in time
order over the lines it draws.

Toolbar (toolbar.js, beside this script, inlined): as the window narrows, the search shrinks first, then the
filters move into one menu, and the case name shortens. The CaseMAP name stays whole.

Corner (chrome.js, beside this script, inlined): the walk-through card sits above the colour key, and both stay
clear of the side panel, a bottom sheet and an overflow menu that reaches them. During a walk-through a key
that would squeeze the card folds to one line. The action row comes first, then the zoom bar, then the Key:
a side panel narrows before any of them overlap, and the Key hides before the zoom bar does.
"""

import argparse
import base64
import csv
import importlib.util
import json
import re
import sys
from pathlib import Path

FORMAT = "casemap/1"
HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "viewer.html"
TIMERANGE = HERE / "timerange.js"  # the viewer's time-range logic, inlined; tested under node
STORY_JS = HERE / "story.js"  # the story walk-through's logic, inlined; tested under node
VIEWS_JS = HERE / "views.js"  # saved views: the URL fragment, encoded and decoded; tested under node
PATH_JS = HERE / "path.js"  # the attack-path query: how one card reached another, in time order; tested under node
TOOLBAR_JS = HERE / "toolbar.js"  # how the toolbar gives way as the window narrows; tested under node
CHROME_JS = HERE / "chrome.js"  # where the walk-through card sits against the colour key; tested under node
VENDOR = HERE / "vendor"
ELK = VENDOR / "elk.bundled.js"
ELK_LICENSE = VENDOR / "elkjs-LICENSE.md"
# (family, licence, [(woff2 file, unicode-range)]): floorplan's subsets, inlined and loaded with FontFace.
FONT_RANGES = {
    "latin": "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,"
             "U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD",
    "latin-ext": "U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,"
                 "U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,"
                 "U+A720-A7FF",
}
FONTS = [("Inter", "inter"), ("JetBrains Mono", "jetbrains-mono")]


def _load_sibling(name):
    """Load a module beside this script by path (`python -I` keeps this folder off sys.path)."""
    spec = importlib.util.spec_from_file_location(f"casemap_{name}", HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


entra = _load_sibling("entra")
merge = _load_sibling("merge")
story = _load_sibling("story")
lists = _load_sibling("lists")
contents = _load_sibling("contents")
views = _load_sibling("views")
network = _load_sibling("network")
hops = _load_sibling("hops")
compromise = _load_sibling("compromise")
phases = _load_sibling("phases")
discover = _load_sibling("discover")


COL_TIME = "Date/Time (UTC)"
COL_HOST = "Host"
COL_USER = "User"
COL_SRC_IP = "Source IP"
COL_SRC_HOST = "Source Host"
COL_ARTIFACT = "Artifact"
COL_EVIDENCE = "Evidence (file : row)"
COL_EVENT_ID = "Event ID"
REQUIRED_COLUMNS = (COL_TIME, COL_HOST, COL_USER, COL_SRC_IP, COL_SRC_HOST, COL_ARTIFACT, COL_EVIDENCE,
                    COL_EVENT_ID)

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
CITATION_RE = re.compile(r"^\s*(?P<file>.+?)\s+:\s+(?P<row>\d+)\s*$")

# The result of a logon, from its Windows event ID. Anything else is "unknown", never guessed.
RESULT_BY_EVENT_ID = {"4624": "success", "4625": "failure"}

COL_EVENT = "Event"
COL_DETAIL = "Detail"
COL_PHASE = "Phase"  # optional: a timeline without it has no phases (phases.py)

# Remote execution: a timeline row is one when its Artifact starts with the channel and its Event ID is the
# event's, each recorded on the target host. A row like that with a Source Host or Source IP is an edge from
# the source to the Host, kind remote-exec; without one it can't be drawn, so it is listed on the Host like any
# row that isn't a connection. Every event here records something done (a service installed, a task
# registered, a shell or WMI operation started), so the edge's result is success.
REMOTE_EXEC = {
    ("system", "7045"),        # a service was installed: PsExec's PSEXESVC, or any remote service install
    ("security", "4697"),      # a service was installed (Security's copy)
    ("security", "4698"),      # a scheduled task was created
    ("taskscheduler", "106"),  # Task Scheduler Operational: a task was registered
    ("winrm", "91"),           # WinRM Operational: a WSMan shell was created (WinRM, PowerShell remoting)
    ("wmi-activity", "5857"),  # WMI-Activity Operational: a provider started for an operation
    ("wmi-activity", "5860"),  # a temporary WMI event subscription
    ("wmi-activity", "5861"),  # a permanent WMI event subscription
}
# How the Artifact column may spell each channel, longest first so "task scheduler" wins over "task".
CHANNEL_NAMES = (("task scheduler", "taskscheduler"), ("taskscheduler", "taskscheduler"),
                 ("wmi-activity", "wmi-activity"), ("wmi activity", "wmi-activity"),
                 ("security", "security"), ("system", "system"), ("winrm", "winrm"))


def is_remote_exec(artifact, event_id):
    """Whether a timeline row records remote execution (REMOTE_EXEC), read from its Artifact and Event ID."""
    a = artifact.lower()
    for name, channel in CHANNEL_NAMES:
        if a == name or a.startswith(name + " "):
            return (channel, event_id) in REMOTE_EXEC
    return False

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


class CaseError(Exception):
    """The case folder can't be read as a case."""


def parse_citations(text):
    """Split an Evidence cell into [(file, row)], file kept exactly as written.

    Parts that aren't `<file> : <row>` (a `comms:` note, say) are not citations and are dropped.
    """
    out = []
    for part in (text or "").split(";"):
        m = CITATION_RE.match(part)
        if m and int(m.group("row")) >= 1:
            out.append((m.group("file").strip(), int(m.group("row"))))
    return out


def read_timeline(inputs):
    """The Master Timeline's rows, each a dict keyed by the canonical column names (discover.py reads other names
    for them by meaning, or as the manifest maps them)."""
    pick = inputs.get("timeline")
    if pick is None:
        raise CaseError(f"no Master Timeline under {inputs.root}: no CSV there has a timeline's columns "
                        f"({', '.join(REQUIRED_COLUMNS)}, or their other names). Name it with --timeline, or in "
                        f"{discover.MANIFEST} (docs/inputs.md)")
    path = pick.path
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        header = next(csv.reader(f), None) or []
        reader = csv.DictReader(f, fieldnames=pick.header(header))
        missing = [c for c in REQUIRED_COLUMNS if c not in reader.fieldnames]
        if missing:
            raise CaseError(f"{path} is missing columns: {', '.join(missing)}")
        return list(reader)


def node_id(node_type, value):
    return f"{node_type.lower()}:{value}"


def occurrence_order(occ):
    """Occurrences sort by time, then by their first citation index (casemap/1)."""
    return (occ["time"], occ["cites"][0])


def build_map(case, inputs=None):
    """Case folder in, casemap/1 dict out. Deterministic: same inputs, same map."""
    inputs = inputs if inputs is not None else discover.find(case)
    rows = read_timeline(inputs)
    nodes = {}
    accounts = {}  # Account node id -> what merges may use: adapters, UPNs, object IDs
    drawn = []  # every add_edge call, in order; aggregated once merges are known
    edges = {}
    cite_index = {}  # edge key -> {citation: its index in the edge's citations}
    skipped = {}

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    def node_adder(adapter):
        def add_node(node_type, value, nid=None, upn=None, object_id=None):
            """The node's id; the first label given for an id is kept (inputs are read in a fixed order).

            For an Account: upn is the name when the source gives it as a user principal name, and
            object_id its Entra object ID; merge.py decides what they join.
            """
            nid = nid or node_id(node_type, value)
            nodes.setdefault(nid, {"id": nid, "type": node_type, "label": value})
            if node_type == "Account":
                facts = accounts.setdefault(nid, {"adapters": set(), "upns": set(), "object_ids": set()})
                facts["adapters"].add(adapter)
                if upn:
                    facts["upns"].add(upn)
                if object_id:
                    facts["object_ids"].add(object_id)
            return nid
        return add_node

    phase_of_call = {}  # drawn index -> the timeline row's Phase, for the calls whose row has one

    def add_edge(src, dst, kind, result, time, citations, layer="story", phase="", *, source):
        # source: the input row or record this call draws, as a key ("timeline", row) or ("entra", file, row); the
        # calls one input makes share it, and their occurrences carry it as `input` (numbered in reading order)
        drawn.append((src, dst, kind, result, time, citations, layer, input_ids.setdefault(source, len(input_ids))))
        if phase:
            phase_of_call[len(drawn) - 1] = phase
        return len(drawn) - 1  # which call this was, so the story can find the occurrence it becomes

    input_ids = {}  # input key -> its number, the occurrences' `input` (not `inputs`, the files discovery found)

    def aggregate(src, dst, kind, result, time, citations, layer, input_n, phase=""):
        key = (src, dst, kind, result, layer)
        e = edges.get(key)
        if e is None:
            e = edges[key] = {"from": src, "to": dst, "kind": kind, "result": result, "layer": layer,
                              "count": 0, "first": time, "last": time, "citations": [], "occurrences": []}
            cite_index[key] = {}
        e["count"] += 1
        e["first"] = min(e["first"], time)
        e["last"] = max(e["last"], time)
        index = cite_index[key]
        cites = set()
        for c in citations:
            ckey = (c["tool"], c["file"], c["row"])
            if ckey not in index:
                index[ckey] = len(e["citations"])
                e["citations"].append(c)
            cites.add(index[ckey])
        occ = {"time": time, "cites": sorted(cites), "input": input_n}
        if phase:
            occ["phase"] = phase
        e["occurrences"].append(occ)
        return occ

    add_node = node_adder("timeline")
    made_by_row = []  # per timeline row, its add_edge calls (indexes into drawn), for the story (story.py)
    listed = []  # timeline rows that aren't connections, listed on their Host (and Account)
    skipped_rows = []  # timeline rows the map can't use: never drawn, listed in the Activity list's Story
    for n, row in enumerate(rows, 1):
        made = []
        made_by_row.append(made)
        get = lambda col: (row.get(col) or "").strip()  # noqa: E731

        def skip_row(reason, n=n, get=get):
            skip(reason)
            skipped_rows.append({"row": n, "time": get(COL_TIME), "host": get(COL_HOST), "user": get(COL_USER),
                                 "event": get(COL_EVENT), "detail": get(COL_DETAIL), "phase": get(COL_PHASE),
                                 "reason": reason})
        src_host, src_ip = get(COL_SRC_HOST), get(COL_SRC_IP)
        user, host, time = get(COL_USER), get(COL_HOST), get(COL_TIME)
        cites = parse_citations(row.get(COL_EVIDENCE))
        if not src_host and not src_ip:
            # Not a connection: no edge, but listed in time order on its Host's panel, with its citations.
            if not host:
                skip_row("no host")
            elif not cites:
                skip_row("no citation")
            elif not TIME_RE.match(time):
                skip_row("bad time")
            else:
                listed.append({"time": time, "host": add_node("Host", host), "user": user,
                               "event": get(COL_EVENT), "detail": get(COL_DETAIL), "phase": get(COL_PHASE), "row": n,
                               "citations": [{"tool": get(COL_ARTIFACT), "file": f, "row": r} for f, r in cites]})
        elif is_remote_exec(get(COL_ARTIFACT), get(COL_EVENT_ID)):
            # Remote execution that names its source: one edge from the source to the Host it ran on.
            if not host:
                skip_row("no host")
            elif not cites:
                skip_row("no citation")
            elif not TIME_RE.match(time):
                skip_row("bad time")
            else:
                citations = [{"tool": get(COL_ARTIFACT), "file": f, "row": r} for f, r in cites]
                src = add_node("Host", src_host) if src_host else add_node("IP", src_ip)
                made.append(add_edge(src, add_node("Host", host), "remote-exec", "success", time, citations,
                                     phase=get(COL_PHASE), source=("timeline", n)))
        elif not user:
            skip_row("no account")
        elif not host:
            skip_row("no host")
        elif not cites:
            skip_row("no citation")
        elif not TIME_RE.match(time):
            skip_row("bad time")
        else:
            tool = get(COL_ARTIFACT)
            citations = [{"tool": tool, "file": f, "row": r} for f, r in cites]
            result = RESULT_BY_EVENT_ID.get(get(COL_EVENT_ID), "unknown")
            src = add_node("Host", src_host) if src_host else add_node("IP", src_ip)
            # A logon's User written as name@domain is a UPN (Windows' UPN name format); merge.py
            # checks the shape, so CORP\jsmith or jsmith is never taken for one.
            acct = add_node("Account", user, upn=user)
            dst = add_node("Host", host)
            made.append(add_edge(src, acct, "logon", result, time, citations, phase=get(COL_PHASE), source=("timeline", n)))
            made.append(add_edge(acct, dst, "logon", result, time, citations, phase=get(COL_PHASE), source=("timeline", n)))

    sources = [{"adapter": "timeline", "file": inputs.get("timeline").rel, "rows": len(rows)}]
    networks = network.Networks()  # each IP's ASN and country, from the sign-in records drawn (network.py)
    sources += entra.read(inputs, node_adder("entra"), add_edge, skip, networks)

    first_seen = {}
    for src, dst, _kind, _result, time, _cites, _layer, _input in drawn:
        for nid in (src, dst):
            first_seen[nid] = min(first_seen.get(nid, time), time)
    try:
        target, members, merges, alias_skips = merge.plan(
            inputs.get("aliases"), accounts, {nid: nodes[nid]["label"] for nid in accounts}, first_seen)
    except merge.AliasError as e:
        raise CaseError(str(e)) from None
    for reason in alias_skips:
        skip(reason)
    for nid, rep in target.items():
        if nid != rep:
            del nodes[nid]
    for rep, names in members.items():
        nodes[rep]["members"] = names
    occ_of_call = []  # drawn index -> the occurrence it became on its (possibly merged) edge
    for i, (src, dst, kind, result, time, citations, layer, input_n) in enumerate(drawn):
        occ_of_call.append(aggregate(target.get(src, src), target.get(dst, dst), kind, result, time, citations, layer,
                                     input_n, phase_of_call.get(i, "")))

    # The phases (phases.py): the timeline's Phase column in order, every row's phase counted; each edge's phases in
    # that order, and every edge's line kind, which the viewer colours by.
    phase_list = phases.order([(r.get(COL_PHASE) or "").strip() for r in rows])
    rank = {p["name"]: i for i, p in enumerate(phase_list)}
    edge_list = []
    for i, key in enumerate(sorted(edges), 1):
        e = edges[key]
        e["occurrences"].sort(key=occurrence_order)
        head = {k: e[k] for k in ("from", "to", "kind", "result", "layer")}
        head["line_kind"] = phases.line_kind(e["kind"], nodes[e["from"]]["type"], nodes[e["to"]]["type"])
        on = phases.edge_phases(e["occurrences"], rank)
        if on:
            head["phases"] = on
        edge_list.append({"id": f"e{i}", **head, **{k: v for k, v in e.items() if k not in head}})

    # The case's own lists and the zones (lists.py, docs/zones-and-iocs.md): Host Scope hosts join the
    # map with their rows, coverage is read from those rows against the timeline's span, every node
    # gets its zone, and IOC List entries badge the nodes they match.
    try:
        scope_report, overrides = lists.add_scope(inputs.get("host_scope"), nodes, skip)
        ioc_report = lists.add_iocs(inputs.get("ioc_list"), nodes, skip)
    except lists.ListError as e:
        raise CaseError(str(e)) from None
    window = lists.timeline_window((row.get(COL_TIME) or "").strip() for row in rows)
    lists.cover_hosts(nodes, window, scope_report,
                      inputs.get("host_scope").columns if inputs.get("host_scope") else None)
    entra_ids = {target.get(nid, nid) for nid, facts in accounts.items() if "entra" in facts["adapters"]}
    lists.assign_zones(nodes, edge_list, entra_ids, overrides)
    networks.finish(nodes, network.zone_key)  # after the zones: IPs share a network's group only in one zone
    case_lists = {}
    if scope_report:
        case_lists["host_scope"] = scope_report
    if ioc_report:
        case_lists["ioc_list"] = ioc_report
    row_list = list_rows(listed, nodes, target)
    made_occs = [[occ_of_call[i] for i in made] for made in made_by_row]
    refs_by_row = row_refs(made_occs, edge_list)
    compromise.attach(nodes, rows, {i + 1 for i, refs in enumerate(refs_by_row) if refs} |
                      {r["row"] for r in row_list}, target,
                      scope_report["file"] if scope_report else None,
                      inputs.get("timeline").rel, parse_citations,
                      inputs.get("host_scope").columns if inputs.get("host_scope") else None)
    out = {
        "format": FORMAT,
        "sources": sources,
        "nodes": [nodes[k] for k in sorted(nodes)],
        "edges": edge_list,
        # each logon row's two edges as one line, Source -> Host, for the viewer's hops toggle (hops.py)
        "hops": hops.build(refs_by_row, edge_list, [(r.get(COL_USER) or "").strip() for r in rows], rank),
        "phases": phase_list,
        "rows": row_list,
        "connections": list_connections(rows, refs_by_row, edge_list),
        "skipped_rows": list_skipped(skipped_rows, nodes),
        "contents": contents.carry(inputs, edge_list, row_list),
    }
    section = story_section(inputs.get("findings"), rows, refs_by_row, edge_list)
    if section is not None:
        out["story"] = section
    out["views"] = views.read(inputs.get("findings"), out)
    out["skipped"] = {"total": sum(skipped.values()), "by_reason": dict(sorted(skipped.items()))}
    out["merges"] = merges
    out["lists"] = case_lists
    out["inputs"] = inputs.record()  # last: the citations looked up above name the evidence folders and ambiguities
    return out


def row_refs(made_by_row, edge_list):
    """Per timeline row, the occurrences it became, as (edge id, index): found again by identity after the edges
    are sorted."""
    where = {id(o): (e["id"], i) for e in edge_list for i, o in enumerate(e["occurrences"])}
    return [[where[id(o)] for o in made] for made in made_by_row]


def story_section(findings, rows, refs_by_row, edge_list):
    """The Findings Tracker as story steps (story.py), or None when the case has none. refs_by_row: per
    timeline row, the occurrences it became, as (edge id, index) (row_refs)."""
    order = {e["id"]: i for i, e in enumerate(edge_list)}
    try:
        return story.read(findings, rows, refs_by_row, order)
    except story.FindingsError as e:
        raise CaseError(str(e)) from None


def list_rows(listed, nodes, target):
    """The timeline rows that aren't connections, in time order (then timeline order), each on its Host and,
    when the row's User is an Account the map draws, on that Account (merged, if it was). A User the map
    has no Account for stays a value on the row: a row that isn't a connection never makes an Account."""
    out = []
    for r in sorted(listed, key=lambda r: (r["time"], r["row"])):
        item = {"time": r["time"], "host": r["host"]}
        if r["user"]:
            acct = node_id("Account", r["user"])
            acct = target.get(acct, acct)
            if acct in nodes and nodes[acct]["type"] == "Account":
                item["account"] = acct
        item.update({"user": r["user"], "event": r["event"], "detail": r["detail"], "phase": r["phase"], "row": r["row"],
                     "citations": r["citations"]})
        out.append(item)
    return out


def list_connections(rows, refs_by_row, edge_list):
    """The timeline rows that are connections (drawn as edges), in time order (then timeline order): each with its
    Host, User, Event and Detail as written and the edge occurrences it became, in map order. The viewer's Activity
    list reads them for its Story and Findings filters, one entry per timeline row."""
    order = {e["id"]: i for i, e in enumerate(edge_list)}
    out = []
    for n, (row, refs) in enumerate(zip(rows, refs_by_row), 1):
        if not refs:
            continue
        get = lambda col: (row.get(col) or "").strip()  # noqa: E731, B023
        out.append({"time": get(COL_TIME), "host": node_id("Host", get(COL_HOST)), "user": get(COL_USER),
                    "event": get(COL_EVENT), "detail": get(COL_DETAIL), "phase": get(COL_PHASE), "row": n,
                    "occurrences": story.refs_json(refs, order)})
    out.sort(key=lambda c: (c["time"], c["row"]))
    return out


def list_skipped(skipped_rows, nodes):
    """The timeline rows the map couldn't use, in time order (then timeline order; a time that isn't one sorts as
    written): each with its Time, Host, User, Event and Detail as written, why it was skipped, and `node`, its Host's
    node id when that Host is on the map (left out when it isn't). Never drawn (ADR 0001); the Activity list's Story
    shows them."""
    out = []
    for r in skipped_rows:
        nid = node_id("Host", r["host"]) if r["host"] else None
        out.append(dict(r, node=nid) if nid in nodes else dict(r))
    out.sort(key=lambda r: (r["time"], r["row"]))
    return out


def json_for_html(casemap):
    """JSON safe to sit inside <script type="application/json">.

    `<` and `/` only occur inside JSON strings, and their escapes parse back to the same text, so
    case values can't close the script tag, and a URL in case data is not written as `https://`.

    The same goes for tool text that reads like code: a cited row's command line or script block may hold
    `fetch(`, `href=`, `@import` or `WebSocket`. The data block is never run, but the no-fetch check scans
    the whole page, so `(`, `=` and `@` are written as escapes, and so is the first letter of each name the
    check bans. Escapes already in the text are stepped over whole, so none is split.
    """
    text = json.dumps(casemap, ensure_ascii=False, sort_keys=False, separators=(",", ":"))  # compact: a big map is megabytes
    text = INERT_WORDS_RE.sub(lambda m: m.group(1) or f"\\u{ord(m.group(0)[0]):04x}{m.group(0)[1:]}", text)
    for c in "</(=@":
        text = text.replace(c, f"\\u{ord(c):04x}" if c != "/" else "\\/")
    return text


# An escape in JSON text (kept whole), or a name the no-fetch check bans without a `(` after it.
INERT_WORDS_RE = re.compile(r"(\\u[0-9a-fA-F]{4}|\\.)|(?i:xmlhttprequest|websocket|eventsource|sendbeacon|importscripts)")


def licence_comment(heading, path):
    """A licence notice as a `/*! ... */` comment (the no-fetch check's licence-comment exception)."""
    text = path.read_text(encoding="utf-8")
    if "*/" in text:
        raise CaseError(f"{path.name} would end its comment early")
    return f"/*! {heading} Its licence:\n\n{text}\n*/"


def fonts_script():
    """The fonts as a script: their OFL notices, then the woff2 files in base64 for the viewer's FontFace."""
    notices = [licence_comment(f"{family}, inlined unchanged (woff2, latin and latin-ext subsets).",
                               VENDOR / "fonts" / f"{stem}-LICENSE.txt") for family, stem in FONTS]
    fonts = [{"family": family, "range": FONT_RANGES[subset],
              "woff2": base64.b64encode((VENDOR / "fonts" / f"{stem}-{subset}-wght-normal.woff2").read_bytes()).decode("ascii")}
             for family, stem in FONTS for subset in FONT_RANGES]
    return "\n".join(notices) + "\nvar CASEMAP_FONTS = " + json.dumps(fonts, indent=0) + ";"


def render_html(casemap, title):
    template = TEMPLATE.read_text(encoding="utf-8")
    lib = ELK.read_text(encoding="utf-8")
    if "</script" in lib.lower():
        raise CaseError("the vendored ELK contains </script and can't be inlined")
    timerange = TIMERANGE.read_text(encoding="utf-8")
    if "</script" in timerange.lower():
        raise CaseError("timerange.js contains </script and can't be inlined")
    story_js = STORY_JS.read_text(encoding="utf-8")
    if "</script" in story_js.lower():
        raise CaseError("story.js contains </script and can't be inlined")
    views_js = VIEWS_JS.read_text(encoding="utf-8")
    if "</script" in views_js.lower():
        raise CaseError("views.js contains </script and can't be inlined")
    path_js = PATH_JS.read_text(encoding="utf-8")
    if "</script" in path_js.lower():
        raise CaseError("path.js contains </script and can't be inlined")
    toolbar_js = TOOLBAR_JS.read_text(encoding="utf-8")
    if "</script" in toolbar_js.lower():
        raise CaseError("toolbar.js contains </script and can't be inlined")
    chrome_js = CHROME_JS.read_text(encoding="utf-8")
    if "</script" in chrome_js.lower():
        raise CaseError("chrome.js contains </script and can't be inlined")
    parts = {
        "@@TIMERANGE_JS@@": timerange,
        "@@STORY_JS@@": story_js,
        "@@VIEWS_JS@@": views_js,
        "@@PATH_JS@@": path_js,
        "@@TOOLBAR_JS@@": toolbar_js,
        "@@CHROME_JS@@": chrome_js,
        "@@TITLE@@": html_escape(title),
        "@@CASEMAP_JSON@@": json_for_html(casemap),
        "@@ELK_NOTICE@@": licence_comment("ELK (elkjs 0.9.3, elk.bundled.js), inlined unchanged.", ELK_LICENSE),
        "@@ELK@@": lib,
        "@@FONTS@@": fonts_script(),
    }
    # One pass, so inserted text is never scanned for placeholders.
    return re.sub("|".join(map(re.escape, parts)), lambda m: parts[m.group(0)], template)


def html_escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def find_inputs(case, out=None, flags=None, manifest=None):
    """discover.find, its errors as CaseError."""
    try:
        return discover.find(case, out=out, flags=flags, manifest=manifest)
    except discover.InputError as e:
        raise CaseError(str(e)) from None


def build(case, inputs=None):
    """Build and write the map into the inputs' output folder; returns (casemap dict, json path, html path)."""
    case = Path(case)
    inputs = inputs if inputs is not None else find_inputs(case)
    casemap = build_map(case, inputs)
    out = inputs.out
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "casemap.json"
    html_path = out / "casemap.html"
    json_path.write_text(json.dumps(casemap, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    html_path.write_text(render_html(casemap, f"CaseMAP: {case.resolve().name}"), encoding="utf-8")
    return casemap, json_path, html_path


def summary(casemap):
    sk = casemap["skipped"]
    timeline_rows = sum(s["rows"] for s in casemap["sources"] if s["adapter"] == "timeline")
    entra_sources = [s for s in casemap["sources"] if s["adapter"] == "entra"]
    read = f"{timeline_rows} timeline rows"
    if entra_sources:
        read += (f" and {sum(s['rows'] for s in entra_sources)} Entra sign-in records "
                 f"in {len(entra_sources)} files")
    lines = [f"drew {len(casemap['nodes'])} nodes and {len(casemap['edges'])} edges from {read}"]
    if sk["total"]:
        reasons = ", ".join(f"{r}: {n}" for r, n in sk["by_reason"].items())
        lines.append(f"skipped {sk['total']} rows ({reasons})")
    else:
        lines.append("skipped 0 rows")
    return (lines + breakdown(casemap) + rows_report(casemap) + merge_report(casemap) +
            lists.report_lines(casemap) + network.report_lines(casemap["nodes"]) +
            hops.report_lines(casemap.get("hops")) + story.summary(casemap.get("story"))
            + views.summary(casemap.get("views")))


def rows_report(casemap):
    """The rows listed on nodes, and how many cited rows' contents the map carries and why any aren't."""
    lines = []
    if casemap.get("rows"):
        hosts = len({r["host"] for r in casemap["rows"]})
        lines.append(f"listed {len(casemap['rows'])} timeline rows that aren't connections on {hosts} hosts")
    c = casemap.get("contents")
    if c:
        carried = sum(len(f["rows"]) for f in c["files"])
        line = f"carried the contents of {carried} cited rows"
        if c["omitted"]["total"]:
            line += f", not {c['omitted']['total']} ({tally_counts(c['omitted']['by_reason'])})"
        lines.append(line)
    return lines


def tally_counts(counts):
    return ", ".join(f"{k}: {n}" for k, n in sorted(counts.items()))


def merge_report(casemap):
    """What merged and how, the aliases file read, and each of its rows not used."""
    merged = [n for n in casemap["nodes"] if n.get("members")]
    lines = []
    if merged:
        kinds = tally(merge.kind_of(n["members"]) for n in merged)
        lines.append(f"merged {sum(len(n['members']) for n in merged)} names into {len(merged)} Accounts ({kinds})")
    report = casemap.get("merges") or {}
    if report.get("aliases"):
        a = report["aliases"]
        lines.append(f"read {a['rows']} aliases rows from {a['file']}")
        for s in report["skipped"]:
            lines.append(f"aliases row {s['row']} not used ({s['reason']}): {s['name']}")
    return lines


def tally(items):
    """'a: 2, b: 1' from a list of labels, sorted by label, so the report is deterministic."""
    counts = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return ", ".join(f"{k}: {n}" for k, n in sorted(counts.items()))


def breakdown(casemap):
    """Counts by node type and by edge kind and result, read from the map itself, so new types
    from new adapters are reported without changes here."""
    lines = []
    if casemap["nodes"]:
        lines.append("nodes by type: " + tally(n["type"] for n in casemap["nodes"]))
    if casemap["edges"]:
        lines.append("edges by kind and result: " + tally(f"{e['kind']} {e['result']}" for e in casemap["edges"]))
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build a cited, offline case map for a case folder.")
    ap.add_argument("--case", required=True,
                    help="the case root: its inputs are found by what they are, wherever it keeps them")
    ap.add_argument("--out", help="the output folder (default <case>\\Work\\casemap when Work exists, else "
                                  "<case>\\casemap)")
    ap.add_argument("--inputs", help=f"an inputs manifest (default {discover.MANIFEST} at the case root or in the "
                                     "output folder): see docs/inputs.md")
    for role, flag in discover.FLAGS.items():
        ap.add_argument(flag, dest=role, metavar="PATH",
                        help=f"the {discover.ROLE_NAME[role]} file, over the manifest and discovery")
    args = ap.parse_args(argv)
    try:
        inputs = find_inputs(args.case, out=args.out, manifest=args.inputs,
                             flags={role: getattr(args, role) for role in discover.FLAGS})
        for line in inputs.report_head():
            print(line)
        casemap, json_path, html_path = build(args.case, inputs)
    except CaseError as e:
        print(f"casemap: {e}", file=sys.stderr)
        return 2
    for line in inputs.report_tail():
        print(line)
    for line in summary(casemap):
        print(line)
    print(f"wrote {json_path}")
    print(f"wrote {html_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
