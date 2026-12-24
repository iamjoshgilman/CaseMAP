"""The Accounts the findings name (casemap/1 `views`): which card each name in the Findings Tracker's Accounts column
means, written into the map.

Standard library only. casemap.py loads this module by path and calls `read` once the edges and the story
are built.

These records were once ready-made **Saved views**, which the viewer offered in its panel: a "Story only" view and a
footprint for each Account. Each opened the whole map, a hairline on a big case, and every case now opens on its story,
so the viewer offers none (#184) and the builder writes no Story only view. The footprint records stay, in the
shape they had, because they are the map's record of which Account a finding means: the story's map gives each of
those Accounts a card of its own (viewer.html), and the project's checks hold them to the tracker and to
docs/merges.md. Their `name`, `description` and `state` say what the view showed; no view is made from them. Each is
built from the map alone, deterministically, with no inference:

- **Footprint**, one per Account named in the Findings Tracker's Accounts column (`;`-separated), in any
  finding, a story step or not (one with no Supporting Events still names its accounts). A withdrawn finding
  (Status `withdrawn`) names nothing: the Findings Tracker keeps its row only to record that it
  was wrong. Everywhere the Account signed in or logged on, what it touched, and the hosts it did something on (its
  activity edges, which are no logons; the description says so when it has nothing else): every edge into or out of
  its node, and nothing else (its `focus`). The time range is the span of those edges, and Failures is on
  when one of them is a failure, so a password spray's attempts show. A name matches an Account node when it
  is the node's label or one of its merged members' names under names.py's comparison rules. Local names
  need a trailing (host) or the finding's Hosts; each matching host gets its own footprint. CaseMAP doesn't decide that
  CORP\\jsmith is jsmith@example.com, an aliases.csv row does (docs/merges.md). Names that resolve to the
  same node make one footprint, named
  after the first. Footprints are ordered by the first finding that names them, in the story's order
  (First Seen, then Finding ID, then tracker row).

A name that matches no Account on the map is counted in views.skipped as "account not on the map" (an
account named in a finding whose rows drew no edge, say) and gets no record; a name that matches more than one
(two unmerged ordinary nodes holding it) is counted as "account name on several nodes" and gets none either, rather
than a guess at which. A local name with no host context says "account host missing", even when one card fits. A name
that means an on-host account, when only a cloud account has it, says "only a cloud account has the name". Whole evidence
names take precedence over host annotations. Each distinct name is counted once.

Ids are deterministic and refer to nodes by their ids: "footprint:" followed by the Account's node id. A link made
when these were views names one (`#view=footprint:...`, or `#view=story-only`); the viewer opens the story for it.
"""

import csv
import re
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("casemap_names", Path(__file__).with_name("names.py"))
names = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(names)

COL_ID = "Finding ID"
COL_ACCOUNTS = "Accounts"
COL_STATUS = "Status"
COL_FIRST = "First Seen (UTC)"
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
NAME_PREFIX = "Footprint: "  # a record's name, as it was when it was a view


def tracker_accounts(findings):
    """[(Finding ID, Accounts names as written, Hosts)] for every finding that names an
    account, whether or not it became a story step: a row with a Finding ID (the first row for an id wins)
    that isn't withdrawn. Ordered as the story orders findings: First Seen (a row without a readable one
    after those with), then Finding ID, then tracker row. No tracker, or no Accounts column: none. findings:
    discover.py's Pick for the Findings Tracker, or None."""
    if findings is None:
        return []
    header, reader = findings.dictionaries()
    if COL_ACCOUNTS not in header:
        return []
    seen, found = set(), []
    for n, row in enumerate(reader):
        get = lambda col: (row.get(col) or "").strip()  # noqa: E731
        fid = get(COL_ID)
        if not fid or fid in seen:
            continue
        seen.add(fid)
        if get(COL_STATUS).lower() == "withdrawn":
            continue
        named = (row.get(COL_ACCOUNTS) or "").strip()
        if named:
            first = get(COL_FIRST)
            found.append(((first if TIME_RE.match(first) else "~", fid, n), fid, named, names.split(get("Hosts"))))
    return [(fid, named, hosts) for _, fid, named, hosts in sorted(found, key=lambda x: x[0])]


def footprint(node, names, findings, edges):
    node_id = node["id"]
    mine = [e for e in edges if node_id in (e["from"], e["to"])]
    if not mine:
        return None
    first = min(e["first"] for e in mine)
    last = max(e["last"] for e in mine)
    state = {"focus": [node_id], "from": first, "to": last}
    fails = sum(1 for e in mine if e["result"] == "failure")
    if fails:
        state["failures"] = True
    name = names[0]
    host_text = (" (" + ", ".join(node["account_hosts"]) + ")"
                 if node.get("account_hosts") and not re.search(r"\s\([^()]+\)$", name) else "")
    n = len(mine)
    # what its edges say, and no more: an activity edge is neither a logon nor a sign-in
    active = any(e["kind"] == "activity" for e in mine)
    if active and all(e["kind"] == "activity" for e in mine):
        shows = "the hosts it did something on. The map has no logon or sign-in by it"
    else:
        shows = ("where it signed in or logged on from, " + ("what it reached, and the hosts it did something on"
                                                             if active else "and what it reached"))
    return {
        "id": f"footprint:{node_id}", "kind": "footprint", "name": NAME_PREFIX + name + host_text,
        "description": f"Edges into or out of {name}" + (f" (drawn as {node['label']})" if node["label"] != name else "") +
                       f": {shows}. "
                       f"{n} edge{'s' if n != 1 else ''}" + (f", {fails} failed" if fails else "") +
                       f". Named in {', '.join(findings)}.",
        "account": node_id, "names": names, "findings": findings,
        "state": state,
    }


def read(findings, casemap, users=()):
    """The `views` section: {"ready": [...], "skipped": {"total", "by_reason"}}. users: the timeline's User cells."""
    edges = casemap["edges"]
    ready, skipped = [], {}

    accounts = tracker_accounts(findings)
    index = names.AnalystAccounts(casemap["nodes"])
    in_timeline = names.written_keys(users)
    by_id = {n["id"]: n for n in casemap["nodes"]}
    order, held_names, findings = [], {}, {}
    seen_names = set()
    for fid, named, hosts in accounts:
        for name, hits, reason in index.tracker(named, hosts, in_timeline):
            ids = set(hits)
            if reason:
                if name not in seen_names:
                    skipped[reason] = skipped.get(reason, 0) + 1
                seen_names.add(name)
                continue
            seen_names.add(name)
            for nid in sorted(ids):
                if nid not in held_names:
                    order.append(nid)
                    held_names[nid], findings[nid] = [], []
                if name not in held_names[nid]:
                    held_names[nid].append(name)
                if fid not in findings[nid]:
                    findings[nid].append(fid)
    for nid in order:
        view = footprint(by_id[nid], held_names[nid], findings[nid], edges)
        if view:
            ready.append(view)
    return {"ready": ready, "skipped": {"total": sum(skipped.values()), "by_reason": dict(sorted(skipped.items()))}}


def summary(section):
    """The report's lines on the Accounts the findings name: those with a card, and how many names have none, by
    reason. They name no view: the viewer offers none to pick (#184)."""
    if not section:
        return []
    lines = []
    if section["ready"]:
        lines.append("accounts named in findings: " + ", ".join(v["name"][len(NAME_PREFIX):] for v in section["ready"]))
    sk = section["skipped"]
    if sk["total"]:
        reasons = ", ".join(f"{r}: {n}" for r, n in sk["by_reason"].items())
        lines.append(f"accounts named in findings, skipped {sk['total']} name{'s' if sk['total'] != 1 else ''} ({reasons})")
    return lines
