"""Ready-made saved views (casemap/1 `views`): the views the builder writes into the map for the viewer to offer.

Standard library only. casemap.py loads this module by path and calls `read` once the edges and the story
are built.

A **Saved view** is a named set of filters on the case map. The viewer keeps one in its URL
fragment (`casemap.html#view=...`), so a view is kept by copying the link; nothing is saved anywhere. The
builder writes these ready-made ones, each built from the map alone, deterministically, with no inference:

- **Story only**: the Story layer and nothing else. Its state turns the Story only toggle on, and the
  Failures toggle on when a Story edge is a failure, so the whole path shows (a failed logon the findings
  cite is part of it). Written when the map has a Story edge.
- **Footprint**, one per Account named in the Findings Tracker's Accounts column (`;`-separated), in any
  finding, a story step or not (one with no Supporting Events still names its accounts). A withdrawn finding
  (Status `withdrawn`) names nothing: the Findings Tracker keeps its row only to record that it
  was wrong. Everywhere the Account signed in or logged on, and what it touched: every edge into or out of
  its node, and nothing else (its `focus`). The time range is the span of those edges, and Failures is on
  when one of them is a failure, so a password spray's attempts show. A name matches an Account node when it
  is the node's label or one of its merged members' names, exactly as written: CaseMAP doesn't decide that
  CORP\\jsmith is jsmith@example.com, an aliases.csv row does (docs/merges.md). Names that resolve to the
  same node make one footprint, named
  after the first. Footprints are ordered by the first finding that names them, in the story's order
  (First Seen, then Finding ID, then tracker row).

A name that matches no Account on the map is counted in views.skipped as "account not on the map" (an
account named in a finding whose rows drew no edge, say) and gets no view; a name that matches more than one
(two unmerged nodes holding it) is counted as "account name on several nodes" and gets none either, rather
than a guess at which. Each distinct name is counted once.

View ids are deterministic and refer to nodes by their ids, so a link to a view survives a rebuild of the
same case: "story-only", and "footprint:" followed by the Account's node id.
"""

import csv
import re

COL_ID = "Finding ID"
COL_ACCOUNTS = "Accounts"
COL_STATUS = "Status"
COL_FIRST = "First Seen (UTC)"
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

STORY_ONLY = "story-only"
NOT_ON_MAP = "account not on the map"
SEVERAL = "account name on several nodes"


def tracker_accounts(findings):
    """[(Finding ID, the names in its Accounts column as written, in order)] for every finding that names an
    account, whether or not it became a story step: a row with a Finding ID (the first row for an id wins)
    that isn't withdrawn. Ordered as the story orders findings: First Seen (a row without a readable one
    after those with), then Finding ID, then tracker row. No tracker, or no Accounts column: none. findings:
    discover.py's Pick for the Findings Tracker, or None."""
    if findings is None:
        return []
    with open(findings.path, "r", encoding="utf-8-sig", newline="") as f:
        header = next(csv.reader(f), None) or []
        reader = csv.DictReader(f, fieldnames=findings.header(header))
        if COL_ACCOUNTS not in reader.fieldnames:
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
            names = [p.strip() for p in (row.get(COL_ACCOUNTS) or "").split(";") if p.strip()]
            if names:
                first = get(COL_FIRST)
                found.append(((first if TIME_RE.match(first) else "~", fid, n), fid, names))
    return [(fid, names) for _, fid, names in sorted(found, key=lambda x: x[0])]


def account_index(nodes):
    """Name -> the Account node ids it names: each node's label and its members' names, as written."""
    index = {}
    for n in nodes:
        if n["type"] != "Account":
            continue
        names = {n["label"]} | {m["name"] for m in n.get("members", [])}
        for name in names:
            index.setdefault(name, set()).add(n["id"])
    return index


def story_only(edges):
    story = [e for e in edges if e["layer"] != "environment"]
    if not story:
        return None
    state = {"story_only": True}
    fails = any(e["result"] == "failure" for e in story)
    if fails:
        state["failures"] = True
    return {
        "id": STORY_ONLY, "kind": "story-only", "name": "Story only",
        "description": "Story edges only: the actor's path from the Master Timeline" +
                       (", failed attempts included" if fails else "") +
                       ". Environment edges are hidden and their cards dimmed.",
        "state": state,
    }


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
    n = len(mine)
    return {
        "id": f"footprint:{node_id}", "kind": "footprint", "name": f"Footprint: {name}",
        "description": f"Edges into or out of {name}" + (f" (drawn as {node['label']})" if node["label"] != name else "") +
                       ": where it signed in or logged on from, and what it reached. "
                       f"{n} edge{'s' if n != 1 else ''}" + (f", {fails} failed" if fails else "") +
                       f". Named in {', '.join(findings)}.",
        "account": node_id, "names": names, "findings": findings,
        "state": state,
    }


def read(findings, casemap):
    """The `views` section: {"ready": [...], "skipped": {"total", "by_reason"}}."""
    edges = casemap["edges"]
    ready, skipped = [], {}
    view = story_only(edges)
    if view:
        ready.append(view)

    accounts = tracker_accounts(findings)
    index = account_index(casemap["nodes"])
    order, names, findings = [], {}, {}
    seen_names = set()
    for fid, named in accounts:
        for name in named:
            ids = index.get(name, set())
            if len(ids) != 1:
                if name not in seen_names:
                    reason = NOT_ON_MAP if not ids else SEVERAL
                    skipped[reason] = skipped.get(reason, 0) + 1
                seen_names.add(name)
                continue
            seen_names.add(name)
            nid = next(iter(ids))
            if nid not in names:
                order.append(nid)
                names[nid], findings[nid] = [], []
            if name not in names[nid]:
                names[nid].append(name)
            if fid not in findings[nid]:
                findings[nid].append(fid)
    by_id = {n["id"]: n for n in casemap["nodes"]}
    for nid in order:
        view = footprint(by_id[nid], names[nid], findings[nid], edges)
        if view:
            ready.append(view)
    return {"ready": ready, "skipped": {"total": sum(skipped.values()), "by_reason": dict(sorted(skipped.items()))}}


def summary(section):
    """The report's views lines."""
    if not section:
        return []
    lines = []
    if section["ready"]:
        lines.append("views: " + ", ".join(v["name"] for v in section["ready"]))
    sk = section["skipped"]
    if sk["total"]:
        reasons = ", ".join(f"{r}: {n}" for r, n in sk["by_reason"].items())
        lines.append(f"views skipped {sk['total']} account names ({reasons})")
    return lines
