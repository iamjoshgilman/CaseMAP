"""Build a case map from a case root. Standard library only.

    python -I casemap.py --case "<CASE>" [--out DIR] [--inputs MANIFEST] [--timeline PATH] [--host-scope PATH]
                         [--ioc-list PATH] [--findings PATH] [--aliases PATH] [--list-candidates]

Finds its inputs under the case root by what they are (discover.py, beside this script; docs/inputs.md): the
Master Timeline and the case's other lists by their columns, Entra downloads by their shape, wherever they sit. Writes
<out>/casemap.json (out: <CASE>/Work/casemap when the case has Work, else <CASE>/casemap; format casemap/2) and
casemap.html, a single offline
viewer (floorplan's look, ELK layout, Inter and JetBrains Mono) with the map inlined.

Formats (packing.py, beside this script): the map is built as casemap/1 and written as casemap/2, the same map with
its lines' citations and occurrences packed against shared tables, so a file's size follows what is drawn. Nothing is
left out: expanding a casemap/2 file gives the casemap/1 map, and everything below describes that map.

The trust rules (ADR 0001): no citation means no edge; values are kept as the tool wrote them;
the same inputs always give the same map; nothing is fetched.

Timeline adapter: each row with a Source Host or Source IP becomes two Story edges,
Source -> Account and Account -> Host, both citing the row's Evidence citations unchanged.
Whether the logon worked is read from the Artifact and Event ID together (logons.py), or is unknown.
When both name remote sources, Source Host wins; a remote IP wins over a loopback Source Host.
Loopback means the row's own Host only when neither field names a remote source.
A Source Host that holds an address is that IP on every kind of row, unless a host of the case has exactly that name
(contacts.names_ip; docs/merges.md, "An address in Source Host").
A remote execution row (REMOTE_EXEC: PsExec's
service install, a remote service or scheduled task, WinRM, WMI) that names its source is one edge,
Source -> Host, kind remote-exec. A row with no source isn't a connection (a process run, a file drop, a
remote execution that doesn't say from where): it is listed in `rows`, in time order, on its Host's panel (and
its Account's), with its citations. When its User names an account, the row is also on one edge from that Account to
the Host, kind activity: the account did something there. It never says the account logged on or came from anywhere,
so no path, blast radius or hop uses it. A failed logon and the like (logons.not_activity) and a row with no User
stay only listed. Rows it can't use are counted in
`skipped` by reason, listed as written in `skipped_rows` with the reason, and never drawn. A row that names a source
and a Host but nobody (a web request, a scan, a firewall's deny) is one edge, Source -> Host, kind contact (contacts.py):
something from the source was recorded at the Host. It says nothing about a logon, access or outcome, and is no movement
either. Each row is also one of the
edge's `occurrences`: its time, its `input` (which timeline row or sign-in record drew it: the edges one input
makes share it, so the attack-path query can pass an Account on that input alone), and
the indexes of its own citations, which the viewer's time filter recounts from. A row drawn as edges is also
listed in `connections`, in time order, with its Event and Detail as written and the occurrences it became, so the
viewer's Activity list can show the whole Master Timeline (its Story and Findings filters) a row at a time.

Cited row contents (contents.py, beside this script): the values of the rows the map cites, read from
the cited files and carried in `contents`, so the viewer shows them as the tool wrote them, offline.

Entra adapter (entra.py, beside this script): Entra sign-in logs anywhere under the case become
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
its zone (the internal network, cloud with its Tenant, or internet) by fixed rules; on-prem, Azure and AWS
only when a Host Scope Role or the Azure VM list says so, and an Account of one Host sits with it; and entries
in the IOC List badge the nodes they match. See docs/zones-and-iocs.md.

Times (spans.py, beside this script): the first and last time of each source's rows, the case window coverage is judged
against, what falls outside it, and a hint when a sign-in file is exactly as long as an export can be.

Azure VM list (azure.py, beside this script; cards.py for its subscriptions): `az vm list` JSON anywhere under the case puts the Hosts it names
in Azure, each citing its row. Near and ambiguous matches are reported, never joined.

Accounts the findings name (views.py, beside this script): a record for each Account named in the Findings' Accounts
column, built from the map alone. The viewer gives each a card of its own on the story's map. These were ready-made
saved views once; the viewer offers none now. It keeps a view in its URL fragment (views.js), so a view is kept by
copying the link.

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
import contextlib
import csv
import errno
import importlib.util
import json
import os
import re
import stat
import sys
import uuid
from pathlib import Path

FORMAT = "casemap/1"
HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "viewer.html"
DATA_JS = HERE / "data.js"  # how the viewer reads a line's citations and occurrences, packed or not; tested under node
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
names = _load_sibling("names")
story = _load_sibling("story")
lists = _load_sibling("lists")
spans = _load_sibling("spans")
azure = _load_sibling("azure")
cards = _load_sibling("cards")
contents = _load_sibling("contents")
views = _load_sibling("views")
network = _load_sibling("network")
hops = _load_sibling("hops")
compromise = _load_sibling("compromise")
contacts = _load_sibling("contacts")
addresses = _load_sibling("addresses")
logons = _load_sibling("logons")
phases = _load_sibling("phases")
discover = _load_sibling("discover")
progress = _load_sibling("progress")
report = _load_sibling("report")
packing = _load_sibling("packing")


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


def activity_names(user, artifact, event_id):
    """The accounts a timeline row with no source shows doing something on its Host: the User names, unless its event is
    a failed logon, a credential check or a lockout (logons.not_activity)."""
    if logons.not_activity(artifact, event_id):
        return []
    return contacts.people(names.split(user))


csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


class CaseError(Exception):
    """The case folder can't be read as a case."""


class OutputInterrupted(KeyboardInterrupt):
    """Ctrl-C while publishing, with the state of the two final names."""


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


def read_timeline(inputs, progress=None):
    """The Master Timeline's rows, each a dict keyed by the canonical column names (discover.py reads other names
    for them by meaning, or as the manifest maps them)."""
    pick = inputs.get("timeline")
    if pick is None:
        raise CaseError(f"no Master Timeline under {inputs.root}: no CSV there has a timeline's columns "
                        f"({', '.join(REQUIRED_COLUMNS)}, or their other names). Name it with --timeline, or in "
                        f"{discover.MANIFEST} (docs/inputs.md)")
    path = pick.path
    header, reader = pick.dictionaries(progress)
    missing = [c for c in REQUIRED_COLUMNS if c not in header]
    if missing:
        raise CaseError(f"{path} is missing columns: {', '.join(missing)}")
    return list(reader)


def quiet_progress():
    return progress.Progress(quiet=True)


def read_inputs(inputs, progress):
    """Read every input once, in one pass each: (timeline rows, {role: its Held pick or None}, [what entra.load gave
    for each of inputs.entra], [the same from azure.load for inputs.azure_vms], the case window as (first, last) or None).
    The timeline is first, so the window is known before a sign-in is read. What's held is what the map is built from, and build_map lets go of it: a sign-in file
    is reduced to its drawable records as it is read, so its size doesn't matter."""
    progress.root = inputs.root
    picks = {role: inputs.get(role) for role in discover.SINGLE if inputs.get(role)}
    total = len(picks) + len(inputs.entra) + len(inputs.azure_vms)
    first = next((p.path for p in picks.values()), inputs.entra[0][0] if inputs.entra else inputs.root)
    progress.start("Reading inputs", path=first, file=f"{1 if total else 0}/{total}", rows=0)
    rows = read_timeline(inputs, progress)
    window = inputs.case_window or lists.timeline_window(row.get(COL_TIME) for row in rows)
    held = dict.fromkeys(discover.SINGLE)
    for i, (role, pick) in enumerate(picks.items(), 1):
        if role != "timeline":
            progress.tick(path=pick.path, file=f"{i}/{total}", rows=0, bytes=(0, pick.path.stat().st_size))
            held[role] = pick.held(progress)
    loaded = []
    for i, (path, _rel) in enumerate(inputs.entra, len(picks) + 1):
        progress.tick(path=path, file=f"{i}/{total}", rows=0, bytes=(0, path.stat().st_size))
        # Repeat the containment check at the read, as the adapter does when used on its own.
        if inputs.usable(path)[0] is None:
            loaded.append(None)
            continue
        try:
            loaded.append(entra.load(path, progress=progress, named=inputs.entra_by != "discovery", window=window))
        except (ValueError, UnicodeDecodeError, OSError) as e:
            loaded.append(e)
    vm_lists = []
    for i, (path, _rel) in enumerate(inputs.azure_vms, len(picks) + len(inputs.entra) + 1):
        progress.tick(path=path, file=f"{i}/{total}", rows=0, bytes=(0, path.stat().st_size))
        try:
            vm_lists.append(azure.load(path, progress) if inputs.usable(path)[0] is not None else None)
        except (ValueError, OSError) as e:
            vm_lists.append(e)
    return rows, held, loaded, vm_lists, window


def node_id(node_type, value):
    """A node's id from its value; every spelling of one IP address gives one id (addresses.py)."""
    return f"{node_type.lower()}:{addresses.key(value) if node_type == 'IP' else value}"


def occurrence_order(occ):
    """Occurrences sort by time, then by their first citation index (casemap/1)."""
    return (occ["time"], occ["cites"][0])


def build_map(case, inputs=None, progress=None, no_contents=False):
    """Case folder in, casemap/1 dict out. Deterministic: same inputs, same map."""
    inputs = inputs if inputs is not None else discover.find(case)
    progress = progress or quiet_progress()
    rows, held, loaded, vm_lists, window = read_inputs(inputs, progress)
    progress.start("Building map", path=inputs.root, nodes=0, edges=0)
    nodes = {}
    accounts = {}  # Account node id -> what merges may use: adapters, UPNs, object IDs
    drawn = []  # every add_edge call, in order; aggregated once merges are known
    edges = {}
    cite_index = {}  # edge key -> {citation: its index in the edge's citations}
    spellings = addresses.Spellings()  # how the rows drawn wrote each IP address
    skipped = {}

    def skip(reason, count=1):
        skipped[reason] = skipped.get(reason, 0) + count

    def node_adder(adapter):
        def add_node(node_type, value, nid=None, upn=None, object_id=None, time=None, windows=None,
                     account_host=None, wrote=()):
            """The node's id; the first label given for an id is kept (inputs are read in a fixed order), except an IP's,
            which addresses.py chooses. For an IP, wrote is the rows that spell its address as value: timeline row numbers
            or sign-in citations.

            For an Account: upn is the name when the source gives it as a user principal name, and
            object_id its Entra object ID; merge.py decides what they join.
            """
            nid = nid or node_id(node_type, value)
            node = nodes.get(nid)
            if node is None:
                node = nodes[nid] = {"id": nid, "type": node_type, "label": value}
            if node_type == "IP":
                spellings.note(nid, value, wrote)
            if node_type == "Account":
                facts = accounts.setdefault(nid, {"adapters": set(), "upns": set(), "object_ids": set()})
                facts["adapters"].add(adapter)
                if upn:
                    facts["upns"].add(upn)
                if object_id:
                    facts["object_ids"].add(object_id)
                if windows:
                    facts.setdefault("windows", set()).add(windows)
                if account_host:
                    facts["host"] = account_host
                    node["account_hosts"] = [account_host]
                if time:
                    facts["first"] = min(facts.get("first", time), time)
            return node["id"]  # the node's own copy of the text: every edge on it shares the one string
        return add_node

    phase_of_call = {}  # drawn index -> the timeline row's Phase, for the calls whose row has one

    def add_edge(src, dst, kind, result, time, citations, layer="story", phase="", *, source):
        # source: the input row or record this call draws, as a key ("timeline", row) or ("entra", file, row); the
        # calls one input makes share it, and their occurrences carry it as `input` (numbered in drawing order)
        drawn.append((src, dst, kind, result, time, citations, layer, input_ids.setdefault(source, len(input_ids))))
        if len(drawn) % 256 == 0:
            progress.tick(nodes=len(nodes), edges=len(drawn))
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
    known_hosts = {(r.get(col) or "").strip() for r in rows for col in (COL_HOST, COL_SRC_HOST)} - {""}
    known_hosts.update(lists.scope_hosts(held["host_scope"]))
    known_hosts = names.host_index(known_hosts)
    # What the case itself calls a host: an address in Source Host is its IP unless it is one of these (contacts.names_ip)
    case_hosts = contacts.host_names({(r.get(COL_HOST) or "").strip() for r in rows} | lists.scope_hosts(held["host_scope"]))

    def add_account(name, host):
        """The Account a timeline row on this Host names, local ones kept on it (names.py). A User written as
        name@domain is a UPN (Windows' UPN name format); merge.py checks the shape, so CORP\\jsmith or jsmith is never
        taken for one."""
        nid, windows, account_host = names.describe(name, host, known_hosts)
        return add_node("Account", name, nid=nid, upn=name, windows=windows, account_host=account_host)

    made_by_row = []  # per timeline row, its add_edge calls (indexes into drawn), for the story (story.py)
    listed = []  # timeline rows that aren't connections, listed on their Host (and Account)
    skipped_rows = []  # timeline rows the map can't use: never drawn, listed in the Activity list's Story
    contact_rows = []  # rows with a source and no User, drawn last: (row, source, Host, citations)
    unnamed_rows = set()  # those rows, and the ones whose only source is the Host itself: no compromise state reads them
    logon_results = dict.fromkeys(("success", "failure", "unknown", "id_not_read"), 0)  # logon rows, by result
    for n, row in enumerate(rows, 1):
        if n % 256 == 1:
            progress.tick(path=inputs.get("timeline").path, nodes=len(nodes), edges=len(drawn))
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
        if names.loopback(src_host):
            src_host = ""
            if not src_ip or names.loopback(src_ip):
                src_host, src_ip = host, ""
        elif not src_host and names.loopback(src_ip):
            src_host, src_ip = host, ""
        if src_host and contacts.names_ip(src_host, case_hosts):
            src_host, src_ip = "", src_host  # the source is that IP: the cell won over Source IP, and is what is drawn
        cites = parse_citations(row.get(COL_EVIDENCE))
        accounts_named = contacts.people(names.split(user))
        by_nobody = bool(src_host or src_ip) and not accounts_named and not is_remote_exec(get(COL_ARTIFACT),
                                                                                           get(COL_EVENT_ID))
        contact = contacts.source(get(COL_SRC_HOST), get(COL_SRC_IP), host, case_hosts) if by_nobody else None
        if by_nobody:
            unnamed_rows.add(n)
        if (not src_host and not src_ip) or (by_nobody and contact is None):
            # Not a connection: listed in time order on its Host's panel, with its citations. When it names who did it,
            # it is also on the activity line from each of those Accounts to the Host: they did something there.
            if not host:
                skip_row("no host")
            elif not cites:
                skip_row("no citation")
            elif not TIME_RE.match(time):
                skip_row("bad time")
            else:
                citations = [{"tool": get(COL_ARTIFACT), "file": f, "row": r} for f, r in cites]
                dst = add_node("Host", host)
                listed.append({"time": time, "host": dst, "user": user,
                               "event": get(COL_EVENT), "detail": get(COL_DETAIL), "phase": get(COL_PHASE), "row": n,
                               "citations": citations})
                for account_name in activity_names(user, get(COL_ARTIFACT), get(COL_EVENT_ID)):
                    acct = add_account(account_name, host)
                    # no outcome is claimed: the row says what was done, not whether it worked
                    made.append(add_edge(acct, dst, "activity", "unknown", time, citations,
                                         phase=get(COL_PHASE), source=("timeline", n)))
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
                src = add_node("Host", src_host) if src_host else add_node("IP", src_ip, wrote=[n])
                made.append(add_edge(src, add_node("Host", host), "remote-exec", "success", time, citations,
                                     phase=get(COL_PHASE), source=("timeline", n)))
        elif not host:
            skip_row("no host")
        elif not cites:
            skip_row("no citation")
        elif not TIME_RE.match(time):
            skip_row("bad time")
        elif contact and contact[0] == contacts.BAD_SOURCE:
            skip_row(contacts.BAD_SOURCE)
        elif contact:
            contact_rows.append((n, contact, add_node("Host", host),
                                 [{"tool": get(COL_ARTIFACT), "file": f, "row": r} for f, r in cites]))
        else:
            tool = get(COL_ARTIFACT)
            citations = [{"tool": tool, "file": f, "row": r} for f, r in cites]
            result = logons.result(tool, get(COL_EVENT_ID))
            logon_results[result] += 1
            logon_results["id_not_read"] += logons.id_not_read(tool, get(COL_EVENT_ID))
            src = add_node("Host", src_host) if src_host else add_node("IP", src_ip, wrote=[n])
            dst = add_node("Host", host)
            for account_name in accounts_named:
                acct = add_account(account_name, host)
                made.append(add_edge(src, acct, "logon", result, time, citations,
                                     phase=get(COL_PHASE), source=("timeline", n)))
                made.append(add_edge(acct, dst, "logon", result, time, citations,
                                     phase=get(COL_PHASE), source=("timeline", n)))

    span = spans.Span(window)
    for row in rows:
        span.add_text(row.get(COL_TIME))
    sources = [{"adapter": "timeline", "file": inputs.get("timeline").rel, "rows": len(rows), **span.record(len(rows))}]
    encoding = discover.access.encoding_name(inputs.get("timeline").path)
    if encoding:
        sources[0]["encoding"] = encoding
    networks = network.Networks()  # each IP's ASN and country, from the sign-in records drawn (network.py)
    sources += entra.read(inputs, node_adder("entra"), add_edge, skip, networks, loaded=loaded, progress=progress,
                          window=window)
    for n, (kind, value), dst, citations in contact_rows:
        src = add_node(kind, value, wrote=[n])
        # no outcome is claimed, whatever the event: the line stands for refused and answered requests alike
        made_by_row[n - 1].append(add_edge(src, dst, contacts.KIND, "unknown", rows[n - 1][COL_TIME].strip(), citations,
                                           phase=(rows[n - 1].get(COL_PHASE) or "").strip(), source=("timeline", n)))
    contact_rows.clear()
    spellings.finish(nodes)
    progress.tick(nodes=len(nodes), edges=len(drawn))
    input_ids.clear()  # numbered: only the numbers are kept

    first_seen = {}
    for src, dst, _kind, _result, time, _cites, _layer, _input in drawn:
        for nid in (src, dst):
            first_seen[nid] = min(first_seen.get(nid, time), time)
    try:
        for nid, facts in accounts.items():
            if "first" in facts:
                first_seen[nid] = min(first_seen.get(nid, facts["first"]), facts["first"])
        target, members, merges, alias_skips = merge.plan(
            held["aliases"], accounts, {nid: nodes[nid]["label"] for nid in accounts}, first_seen)
    except merge.AliasError as e:
        raise CaseError(str(e)) from None
    for reason in alias_skips:
        skip(reason)
    for nid, rep in target.items():
        if nid != rep:
            del nodes[nid]
    for rep, member_names in members.items():
        nodes[rep]["members"] = member_names
        local_hosts = sorted(names.host_index(m["host"] for m in member_names if m.get("host")).values())
        if local_hosts:
            nodes[rep]["account_hosts"] = local_hosts
    occ_of_call = []  # drawn index -> the occurrence it became on its (possibly merged) edge
    row_input, row_lines = None, {}  # the timeline row being added, and its occurrence on each line so far
    for i, (src, dst, kind, result, time, citations, layer, input_n) in enumerate(drawn):
        if i % 256 == 0:
            progress.tick(nodes=len(nodes), edges=len(edges))
        src, dst = target.get(src, src), target.get(dst, dst)
        if input_n != row_input:
            row_input, row_lines = input_n, {}
        # A User cell can spell one Account several ways, or name two an alias joined: a timeline row still counts
        # once on each line (#144). A row's calls are together in `drawn`. Sign-ins keep their own counting (entra.py).
        occ = row_lines.get((src, dst, kind, result)) if layer == "story" else None
        if occ is None:
            occ = aggregate(src, dst, kind, result, time, citations, layer, input_n, phase_of_call.get(i, ""))
            row_lines[(src, dst, kind, result)] = occ
        occ_of_call.append(occ)
    drawn.clear()  # on the edges now, with every citation indexed
    cite_index.clear()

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
        scope_report, overrides, roles = lists.add_scope(held["host_scope"], nodes, skip)
        ioc_report = lists.add_iocs(held["ioc_list"], nodes, skip, map(timeline_cells, rows))
    except lists.ListError as e:
        raise CaseError(str(e)) from None
    lists.cover_hosts(nodes, window, scope_report,
                      inputs.get("host_scope").columns if inputs.get("host_scope") else None)
    entra_ids = {target.get(nid, nid) for nid, facts in accounts.items() if "entra" in facts["adapters"]}
    vm_report, vms, subscriptions = azure.match(inputs, vm_lists, nodes, skip)  # after add_scope: every Host is a node by now
    boxes = cards.read(nodes, roles, subscriptions, scope_report, vm_report)  # which Hosts aren't ordinary machines
    lists.assign_zones(nodes, edge_list, entra_ids, overrides, vms, boxes)
    networks.finish(nodes, network.zone_key)  # after the zones: IPs share a network's group only in one zone
    case_lists = {}
    if scope_report:
        case_lists["host_scope"] = scope_report
    if ioc_report:
        case_lists["ioc_list"] = ioc_report
    if vm_report:
        case_lists["azure_vms"] = vm_report
    evidence_accounts = names.EvidenceAccounts(accounts, target, known_hosts)
    made_occs = [[occ_of_call[i] for i in made] for made in made_by_row]
    refs_by_row = row_refs(made_occs, edge_list)
    listed_rows = {r["row"] for r in listed}
    accepted = {i + 1 for i, refs in enumerate(refs_by_row) if refs} | listed_rows
    row_accounts, unmatched_accounts = {}, []
    for number in sorted(accepted):
        row = rows[number - 1]
        host = (row.get(COL_HOST) or "").strip()
        resolved = [(user, evidence_accounts.account(user, host)) for user in contacts.people(names.split(row.get(COL_USER)))]
        row_accounts[number] = {card for _user, card in resolved if card is not None}
        unmatched_accounts.extend({"row": number, "user": user, "host": host, "reason": "account not drawn"}
                                  for user, card in resolved if card is None)
    row_list = list_rows(listed, row_accounts, refs_by_row, edge_list)
    connection_refs = [[] if n in listed_rows else refs for n, refs in enumerate(refs_by_row, 1)]
    hop_refs, hop_users = [], []
    for row, refs in zip(rows, connection_refs):
        spelt = {}  # an Account's two occurrences for this row -> every User spelling that reached them
        for i, user in enumerate(contacts.people(names.split(row.get(COL_USER)))):
            spelt.setdefault(tuple(refs[2 * i:2 * i + 2]), []).append(user)
        hop_refs.extend(spelt)
        hop_users.extend(spelt.values())
    refused = {n for n, r in enumerate(rows, 1)
               if logons.failed((r.get(COL_ARTIFACT) or "").strip(), (r.get(COL_EVENT_ID) or "").strip())}
    unread_times = compromise.attach(nodes, rows, accepted - unnamed_rows - refused, row_accounts,
                                     scope_report["file"] if scope_report else None,
                                     inputs.get("timeline").rel, parse_citations,
                                     inputs.get("host_scope").columns if inputs.get("host_scope") else None,
                                     local_source=names.loopback,
                                     read_time=lambda text: entra.utc_time(entra.portal_time(text)))
    if scope_report:
        scope_report["unread_times"] = unread_times
    out = {
        "format": FORMAT,
        "zone_rules": lists.ZONE_RULES_VERSION,
        "name_rules": names.NAME_RULES_VERSION,
        "address_rules": addresses.ADDRESS_RULES_VERSION,
        "sources": sources,
        "case_window": spans.case_window(window, inputs.case_window is not None,
                                         [t for row in rows if spans.TIME_RE.fullmatch(t := (row.get(COL_TIME) or "").strip())]),
        "nodes": [nodes[k] for k in sorted(nodes)],
        "edges": edge_list,
        # each logon row's two edges as one line, Source -> Host, for the viewer's hops toggle (hops.py)
        "hops": hops.build(hop_refs, edge_list, hop_users, rank),
        "phases": phase_list,
        "rows": row_list,
        "account_lookups": {"unmatched": unmatched_accounts},
        "connections": list_connections(rows, connection_refs, edge_list),
        "skipped_rows": list_skipped(skipped_rows, nodes),
    }
    by_edge = {e["id"]: e for e in edge_list}
    on_activity = sum(1 for r in row_list if r.get("occurrences"))
    on_contact = sum(1 for c in out["connections"] if by_edge[c["occurrences"][0]["edge"]]["kind"] == contacts.KIND)
    out["timeline_rows"] = {"read": len(rows), "connections": len(out["connections"]) - on_contact,
                            "contact": on_contact, "activity": on_activity,
                            "listed": len(row_list) - on_activity, "skipped": len(skipped_rows)}
    out["logon_results"] = logon_results
    section = story_section(held["findings"], rows, refs_by_row, edge_list, window)
    if section is not None:
        out["story"] = section
    contacts.own_cards(nodes, edge_list, row_list, section, contact_group)
    out["views"] = views.read(held["findings"], out, [row.get(COL_USER) for row in rows])
    out["skipped"] = {"total": sum(skipped.values()), "by_reason": dict(sorted(skipped.items()))}
    out["merges"] = merges
    out["lists"] = case_lists
    progress.tick(nodes=len(nodes), edges=len(edge_list))
    out["contents"] = contents.carry(inputs, edge_list, row_list, progress=progress, disabled=no_contents)
    inputs.cited_files({c["file"] for e in edge_list if e["layer"] == "story" for c in e["citations"]} |
                       {c["file"] for r in row_list for c in r["citations"]})
    inputs.note_times(sources, section)
    out["inputs"] = inputs.record()  # last: the citations looked up above name the evidence folders and ambiguities
    progress.finish()
    return out


def timeline_cells(row):
    """What a timeline row says, for finding a value in it (lists.add_iocs): its Host, and (column, text) for every cell
    with text but its Evidence citations, which name files and not what happened."""
    cells = []
    for column, value in row.items():
        if column != COL_EVIDENCE:
            values = value if isinstance(value, list) else [value]  # a list: cells past the header's last column
            cells += [(column or lists.UNNAMED_COLUMN, v) for v in values if v]
    return (row.get(COL_HOST) or "").strip(), cells


def contact_group(node):
    """The group the viewer draws an IP or a Host in (views.js groupId), and whether it is a network's."""
    net = node.get("network") or {}
    return ((cards.drawn_type(node), network.zone_key(node), node["zone"].get("box"),
             net["key"] if net.get("grouped") else None), bool(net.get("grouped")))


def row_refs(made_by_row, edge_list):
    """Per timeline row, the occurrences it became, as (edge id, index): found again by identity after the edges
    are sorted."""
    where = {id(o): (e["id"], i) for e in edge_list for i, o in enumerate(e["occurrences"])}
    return [[where[id(o)] for o in made] for made in made_by_row]


def story_section(findings, rows, refs_by_row, edge_list, window):
    """The Findings Tracker as story steps (story.py), or None when the case has none. refs_by_row: per
    timeline row, the occurrences it became, as (edge id, index) (row_refs). window: the case window, or None."""
    order = {e["id"]: i for i, e in enumerate(edge_list)}
    try:
        return story.read(findings, rows, refs_by_row, order, window)
    except story.FindingsError as e:
        raise CaseError(str(e)) from None


def list_rows(listed, row_accounts, refs_by_row, edge_list):
    """The timeline rows that aren't connections, in time order (then timeline order), each on its Host and,
    when the row's User is an Account the map draws, on that Account (merged, if it was), with the activity-line
    occurrences it became. A User the map has no Account for stays a value on the row (a failed logon's, say)."""
    order = {e["id"]: i for i, e in enumerate(edge_list)}
    out = []
    for r in sorted(listed, key=lambda r: (r["time"], r["row"])):
        item = {"time": r["time"], "host": r["host"]}
        if r["user"]:
            matched = row_accounts[r["row"]]
            if len(matched) == 1:
                item["account"] = next(iter(matched))
            elif matched:
                item["accounts"] = sorted(matched)
        item.update({"user": r["user"], "event": r["event"], "detail": r["detail"], "phase": r["phase"], "row": r["row"],
                     "citations": r["citations"]})
        if refs_by_row[r["row"] - 1]:
            item["occurrences"] = story.refs_json(refs_by_row[r["row"] - 1], order)
        out.append(item)
    return out


def list_connections(rows, refs_by_row, edge_list):
    """The timeline rows that are connections (a source reached a Host), in time order (then timeline order): each
    with its Host, User, Event and Detail as written and the edge occurrences it became, in map order. refs_by_row
    is empty for a row that isn't one. The viewer's Activity list reads them for its Story and Findings filters, one
    entry per timeline row."""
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
    return inert_json(json.dumps(casemap, ensure_ascii=False, separators=(",", ":")))


def inert_json(text):
    """Escape complete JSON tokens, never an arbitrary slice of a string or escape."""
    # Most map chunks contain no banned name. C substring searches avoid walking
    # every JSON backslash through a regex callback in that common case. Unicode
    # uses the original regex: re.I also matches e.g. dotted/dotless I and long S.
    lowered = text.lower() if text.isascii() else None
    if lowered is None or any(word in lowered for word in INERT_WORDS):
        text = INERT_WORDS_RE.sub(lambda m: m.group(1) or f"\\u{ord(m.group(0)[0]):04x}{m.group(0)[1:]}", text)
    for c in "</(=@":
        text = text.replace(c, f"\\u{ord(c):04x}" if c != "/" else "\\/")
    return text


# An escape in JSON text (kept whole), or a name the no-fetch check bans without a `(` after it.
INERT_WORDS_RE = re.compile(r"(\\u[0-9a-fA-F]{4}|\\.)|(?i:xmlhttprequest|websocket|eventsource|sendbeacon|importscripts)")
INERT_WORDS = ("xmlhttprequest", "websocket", "eventsource", "sendbeacon", "importscripts")


def read_asset(path, binary=False):
    with discover.access.open(path, "asset", "rb" if binary else "r", encoding="utf-8") as handle:
        return handle.read()


def licence_comment(heading, path, read=read_asset):
    """A licence notice as a `/*! ... */` comment (the no-fetch check's licence-comment exception)."""
    text = read(path)
    if "*/" in text:
        raise CaseError(f"{path.name} would end its comment early")
    return f"/*! {heading} Its licence:\n\n{text}\n*/"


def fonts_script(read=read_asset):
    """The fonts as a script: their OFL notices, then the woff2 files in base64 for the viewer's FontFace."""
    notices = [licence_comment(f"{family}, inlined unchanged (woff2, latin and latin-ext subsets).",
                               VENDOR / "fonts" / f"{stem}-LICENSE.txt", read) for family, stem in FONTS]
    fonts = [{"family": family, "range": FONT_RANGES[subset],
              "woff2": base64.b64encode(read(VENDOR / "fonts" / f"{stem}-{subset}-wght-normal.woff2", True)).decode("ascii")}
             for family, stem in FONTS for subset in FONT_RANGES]
    return "\n".join(notices) + "\nvar CASEMAP_FONTS = " + json.dumps(fonts, indent=0) + ";"


def html_parts(title, progress=None):
    """Read the fixed viewer assets, without encoding any of the map."""
    total = 10 + len(FONTS) * (1 + len(FONT_RANGES))
    i = 0
    if progress:
        progress.start("Reading viewer assets", path=Path("casemap") / TEMPLATE.name, file=f"1/{total}")

    def read(path, binary=False):
        nonlocal i
        i += 1
        shown = Path("casemap") / path.relative_to(HERE)
        kwargs = {"progress": progress, "display_path": shown, "file": f"{i}/{total}"} if progress is not None else {}
        with discover.access.open(path, "asset", "rb" if binary else "r", encoding="utf-8", **kwargs) as handle:
            return handle.read()

    template = read(TEMPLATE)
    lib = read(ELK)
    if "</script" in lib.lower():
        raise CaseError("the vendored ELK contains </script and can't be inlined")
    data_js = read(DATA_JS)
    if "</script" in data_js.lower():
        raise CaseError("data.js contains </script and can't be inlined")
    timerange = read(TIMERANGE)
    if "</script" in timerange.lower():
        raise CaseError("timerange.js contains </script and can't be inlined")
    story_js = read(STORY_JS)
    if "</script" in story_js.lower():
        raise CaseError("story.js contains </script and can't be inlined")
    views_js = read(VIEWS_JS)
    if "</script" in views_js.lower():
        raise CaseError("views.js contains </script and can't be inlined")
    path_js = read(PATH_JS)
    if "</script" in path_js.lower():
        raise CaseError("path.js contains </script and can't be inlined")
    toolbar_js = read(TOOLBAR_JS)
    if "</script" in toolbar_js.lower():
        raise CaseError("toolbar.js contains </script and can't be inlined")
    chrome_js = read(CHROME_JS)
    if "</script" in chrome_js.lower():
        raise CaseError("chrome.js contains </script and can't be inlined")
    parts = {
        "@@DATA_JS@@": data_js,
        "@@TIMERANGE_JS@@": timerange,
        "@@STORY_JS@@": story_js,
        "@@VIEWS_JS@@": views_js,
        "@@PATH_JS@@": path_js,
        "@@TOOLBAR_JS@@": toolbar_js,
        "@@CHROME_JS@@": chrome_js,
        "@@TITLE@@": html_escape(title),
        "@@ELK_NOTICE@@": licence_comment("ELK (elkjs 0.9.3, elk.bundled.js), inlined unchanged.", ELK_LICENSE, read),
        "@@ELK@@": lib,
        "@@FONTS@@": fonts_script(read),
    }
    if progress:
        progress.finish()
    return template, parts


def html_chunks(casemap, template, parts):
    # One pass over the template: case data and assets aren't scanned for placeholders.
    end = 0
    for match in re.finditer("|".join(map(re.escape, parts)) + "|@@CASEMAP_JSON@@", template):
        yield template[end:match.start()]
        if match.group() == "@@CASEMAP_JSON@@":
            for chunk in buffered_chunks(json_chunks(casemap, compact=True)):
                yield inert_json(chunk)
        else:
            yield parts[match.group()]
        end = match.end()
    yield template[end:]


def render_html(casemap, title, progress=None):
    """String convenience for callers that explicitly need a complete page. The map is embedded as it is given:
    casemap/1, or packed (packing.pack_for_writing)."""
    return "".join(html_chunks(casemap, *html_parts(title, progress)))


def encoding_room(value, budget=1024):
    """Bound the next encoder call by records and text, apart from one large scalar.

    Most records fit and can use dumps directly (including its C encoder for
    compact JSON). Large containers are walked in pieces, even on one busy edge.
    This lookahead stops after a fixed budget rather than scanning the whole map.
    """
    if isinstance(value, packing.Raw):
        return 0  # written as it is, never handed to json.dumps
    if isinstance(value, (dict, list)):
        budget -= len(value)
        if budget <= 0:
            return 0
        for item in value.values() if isinstance(value, dict) else value:
            if isinstance(item, packing.Raw):
                return 0
            if isinstance(item, (dict, list)):
                budget = encoding_room(item, budget)
            elif isinstance(item, str):
                budget -= len(item) // 64
            if budget <= 0:
                return 0
        if isinstance(value, dict):
            for key in value:
                budget -= len(key) // 64
    elif isinstance(value, str):
        budget -= len(value) // 64
    return budget


def json_chunks(value, depth=0, compact=False):
    """The stdlib's exact JSON spelling and order, encoded in bounded groups. A line's packed citations and
    occurrences (packing.Raw) are written as the one line of JSON they already are, indented or not."""
    if isinstance(value, packing.Raw):
        yield value.text
        return
    options = {"ensure_ascii": False, "indent": None if compact else 2,
               "separators": (",", ":") if compact else (",", ": ")}
    if encoding_room(value) > 0 or not isinstance(value, (dict, list)):
        text = json.dumps(value, **options)
        yield text if compact or not depth else text.replace("\n", "\n" + "  " * depth)
    elif isinstance(value, dict):
        yield "{"
        for i, (key, item) in enumerate(value.items()):
            yield ("," if i else "") + ("" if compact else "\n" + "  " * (depth + 1))
            yield json.dumps(key, ensure_ascii=False) + (":" if compact else ": ")
            yield from json_chunks(item, depth + 1, compact)
        yield ("" if compact else "\n" + "  " * depth) + "}"
    else:
        yield "["
        for i in range(0, len(value), 128):
            group = value[i:i + 128]
            if encoding_room(group) > 0:
                text = json.dumps(group, **options)
                if compact:
                    yield ("," if i else "") + text[1:-1]
                else:
                    yield (("," if i else "") + "\n" + "  " * depth +
                           text[2:-2].replace("\n", "\n" + "  " * depth))
            else:
                for j, item in enumerate(group):
                    yield ("," if i or j else "") + ("" if compact else "\n" + "  " * (depth + 1))
                    yield from json_chunks(item, depth + 1, compact)
        yield ("" if compact else "\n" + "  " * depth) + "]"


def buffered_chunks(chunks, limit=65536):
    """Batch whole encodings so the HTML safety transform never splits a token."""
    held, size = [], 0
    for chunk in chunks:
        held.append(chunk)
        size += len(chunk)
        if size >= limit:
            yield "".join(held)
            held, size = [], 0
    if held:
        yield "".join(held)


@contextlib.contextmanager
def output_staging(json_path, html_path):
    """Own a fresh, normally inherited directory; never remove another build's files."""
    while True:
        folder = json_path.parent / (".casemap-" + uuid.uuid4().hex)
        try:
            folder.mkdir()  # Default mode: inherit the output folder's ACL on Windows.
        except FileExistsError:
            continue
        break
    staged = folder / json_path.name, folder / html_path.name
    try:
        with contextlib.ExitStack() as cleanup:
            yield (*staged, cleanup)
    finally:
        try:
            folder.rmdir()
        except OSError as e:
            # Leave any files we didn't create untouched.
            if e.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                raise


def write_outputs(casemap, json_path, html_path, title, progress=None):
    """Stage both complete files beside the outputs, then replace each final name. Both hold the map packed
    (casemap/2, packing.py): the map given is casemap/1 and is not changed. Anything else is written as it is."""
    template, parts = html_parts(title, progress)
    if casemap.get("format") == packing.EXPANDED:
        try:
            casemap = packing.pack_for_writing(casemap)
        except packing.PackError as e:
            raise CaseError(f"could not pack the map: {e}") from None
    if progress:
        progress.start("Writing files", path=json_path, file="1/2")
    current, replaced = json_path, []
    try:
        modes = {}
        for current in (json_path, html_path):
            try:
                existing = current.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(existing.st_mode):
                raise CaseError("output is a symbolic link; choose a regular output file")
            if os.name == "posix" and stat.S_ISREG(existing.st_mode):
                modes[current] = stat.S_IMODE(existing.st_mode) & 0o777
        current = json_path
        with output_staging(json_path, html_path) as (staged_json, staged_html, cleanup):
            with staged_json.open("x", encoding="utf-8") as handle:
                cleanup.callback(staged_json.unlink, missing_ok=True)
                for chunk in buffered_chunks(json_chunks(casemap)):
                    handle.write(chunk)
                    if progress:
                        progress.tick()
                handle.write("\n")
            current = html_path
            if progress:
                progress.tick(path=html_path, file="2/2")
            with staged_html.open("x", encoding="utf-8") as handle:
                cleanup.callback(staged_html.unlink, missing_ok=True)
                for chunk in html_chunks(casemap, template, parts):
                    handle.write(chunk)
                    if progress:
                        progress.tick()
            # Close both handles before replacing: Windows refuses an open target.
            for staged, current in ((staged_json, json_path), (staged_html, html_path)):
                if current in modes:
                    staged.chmod(modes[current])
            for staged, current in ((staged_json, json_path), (staged_html, html_path)):
                if progress:
                    progress.tick(path=current)
                try:
                    os.replace(staged, current)
                    replaced.append(current.name)
                except BaseException:
                    # A signal can arrive after replace succeeds but before the
                    # Python call returns. The moved staging name tells us which.
                    if not staged.exists() and current.name not in replaced:
                        replaced.append(current.name)
                    raise
    except (Exception, KeyboardInterrupt) as e:
        if not replaced:
            state = "neither output replaced; previous files kept"
        elif len(replaced) == 2:
            state = "both outputs replaced with complete files"
        else:
            state = (f"{json_path.name} replaced; {html_path.name} not replaced; "
                     "outputs may be from different builds; rebuild before using them together")
        if isinstance(e, KeyboardInterrupt):
            raise OutputInterrupted(state) from None
        raise CaseError(f"could not finish {current.name}: {e}; {state}") from None
    if progress:
        progress.done()


def html_escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def find_inputs(case, out=None, flags=None, manifest=None, progress=None, exclude=None):
    """discover.find, its errors as CaseError."""
    try:
        return discover.find(case, out=out, flags=flags, manifest=manifest, progress=progress, exclude=exclude)
    except discover.InputError as e:
        raise CaseError(str(e)) from None


def build(case, inputs=None, progress=None, no_contents=False):
    """Build and write the map into the inputs' output folder; returns (casemap dict, json path, html path)."""
    case = Path(case)
    inputs = inputs if inputs is not None else find_inputs(case, progress=progress)
    casemap = build_map(case, inputs, progress=progress, no_contents=no_contents)
    out = inputs.out
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "casemap.json"
    html_path = out / "casemap.html"
    write_outputs(casemap, json_path, html_path, f"CaseMAP: {case.resolve().name}", progress)
    return casemap, json_path, html_path


def summary(casemap):
    timeline_rows = sum(s["rows"] for s in casemap["sources"] if s["adapter"] == "timeline")
    entra_sources = [s for s in casemap["sources"] if s["adapter"] == "entra"]
    read = f"{timeline_rows} timeline rows"
    if entra_sources:
        read += (f" and {sum(s['rows'] for s in entra_sources)} Entra sign-in records "
                 f"in {len(entra_sources)} files")
    lines = [f"drew {len(casemap['nodes'])} nodes and {len(casemap['edges'])} edges from {read}"]
    lines += skipped_report(casemap) + spans.report_lines(casemap)
    unmatched = casemap.get("account_lookups", {}).get("unmatched", [])
    if unmatched:
        lines.append(f"account lookups: {len(unmatched)} unmatched name{'s' if len(unmatched) != 1 else ''} in the User "
                     "column (no such account on the map); rows kept, and Case details lists them")
    return (lines + entra.report_lines(entra_sources) + breakdown(casemap) + rows_report(casemap) +
            logons.report_lines(casemap) + contacts.report_lines(casemap) + merge_report(casemap) +
            lists.report_lines(casemap) + azure.report_lines(casemap) + cards.report_lines(casemap) +
            network.report_lines(casemap["nodes"]) +
            hops.report_lines(casemap.get("hops")) + story.summary(casemap.get("story"))
            + views.summary(casemap.get("views")))


# Skips that have lines of their own, by the input that counts them (merge_report, lists.py).
SKIPS_REPORTED = ("aliases: ", "host scope: ", "ioc list: ")


def skipped_report(casemap):
    """The rows the map couldn't use: the timeline's by row number, the other inputs' by count."""
    lines, by_reason = [], {}
    for r in sorted(casemap.get("skipped_rows", []), key=lambda r: r["row"]):
        by_reason.setdefault(r["reason"], []).append(r["row"])
    if by_reason:
        n = len(casemap["skipped_rows"])
        lines.append(f"{report.PROBLEM}skipped {report.plural(n, 'timeline row')}, not drawn (row 1 is the first under the "
                     "header):")
        lines += [f"{report.PROBLEM}  {reason}: {report.rows_text(rows)}" for reason, rows in sorted(by_reason.items())]
    others = {reason: n for reason, n in casemap["skipped"]["by_reason"].items()
              if reason not in by_reason and not reason.startswith(SKIPS_REPORTED)}
    if others:
        lines.append(f"skipped in other inputs: {tally_counts(others)}")
    return lines if casemap["skipped"]["total"] else ["skipped 0 rows"]


def rows_report(casemap):
    """What became of every timeline row, the rows listed on nodes, and how many cited rows' contents the map carries
    and why any aren't."""
    lines = []
    t = casemap.get("timeline_rows")
    if t:
        lines.append(f"timeline rows: {t['read']} read, {t['connections'] + t['contact'] + t['activity']} became lines "
                     f"({t['connections']} connections, {t['contact']} contact only, {t['activity']} account activity on a "
                     f"host), "
                     f"{t['listed']} only listed, {t['skipped']} skipped")
    c = casemap.get("contents")
    if c:
        if c.get("disabled"):
            return lines + ["contents not carried (--no-contents); every citation kept"]
        carried = sum(len(f["rows"]) for f in c["files"])
        line = f"carried the contents of {carried} cited rows"
        if c["omitted"]["total"]:
            line += f", not {c['omitted']['total']} ({tally_counts(c['omitted']['by_reason'])})"
        lines.append(line)
        for name in sorted({f["encoding"] for f in c["files"] if "encoding" in f}):
            lines.append(f"cited rows read as {name}: "
                         + report.some((f["file"] for f in c["files"] if f.get("encoding") == name),
                                       where="casemap.json, contents.files"))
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
    merges = casemap.get("merges") or {}
    if merges.get("aliases"):
        a = merges["aliases"]
        lines.append(f"read {a['rows']} aliases rows from {a['file']}")
        for s in merges["skipped"]:
            lines.append(f"{report.PROBLEM}aliases row {s['row']} not used ({s['reason']}): {s['name']}")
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
    ap.add_argument("--quiet", action="store_true", help="turn off progress on stderr")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="exclude case-relative folders and files (repeatable, case-insensitive)")
    ap.add_argument("--no-contents", action="store_true",
                    help="keep every citation without embedding cited rows' contents")
    for role, flag in discover.FLAGS.items():
        ap.add_argument(flag, dest=role, metavar="PATH",
                        help=f"the {discover.ROLE_NAME[role]} file, over the manifest and discovery")
    ap.add_argument("--list-candidates", action="store_true",
                    help="name every other file that reads as each role, and every JSON file not read as sign-ins, "
                         "instead of counting them")
    args = ap.parse_args(argv)
    status = progress.Progress(quiet=args.quiet)
    if hasattr(sys.stdout, "reconfigure"):
        # the report prints before the build, so a path this console can't encode must not stop the build
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        inputs = find_inputs(args.case, out=args.out, manifest=args.inputs,
                             flags={role: getattr(args, role) for role in discover.FLAGS}, progress=status,
                             exclude=args.exclude)
        # Printed and flushed before anything is read: whatever happens to the build, what it was given is known.
        status.clear()
        for line in inputs.report_head(args.list_candidates):
            print(line)
        sys.stdout.flush()
        casemap, json_path, html_path = build(args.case, inputs, progress=status, no_contents=args.no_contents)
    except CaseError as e:
        status.done()
        print(f"casemap: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt as e:
        status.interrupt()
        if isinstance(e, OutputInterrupted):
            print(f"casemap: {e}", file=sys.stderr)
        return 130
    except Exception:
        status.done()  # the traceback starts on a clean line
        raise
    for line in report.arrange(inputs.report_tail(args.list_candidates), summary(casemap)):
        print(line)
    print(f"wrote {json_path}")
    print(f"wrote {html_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
