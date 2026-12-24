"""Sourced compromise assessments; consumes scope rows attached by lists.py, never opens inputs."""

from datetime import datetime


def timestamp(value):
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
        return parsed if parsed.strftime("%Y-%m-%d %H:%M:%S") == value else None
    except ValueError:
        return None


def interval(source):
    first, last = timestamp(source["first"]), timestamp(source["last"])
    if first is not None and last is not None and last >= first:
        source["dwell_seconds"] = int((last - first).total_seconds())
    return source


SEEN = (("first", "First Seen (UTC)"), ("last", "Last Seen (UTC)"))


def attach(nodes, rows, accepted, row_accounts, scope_file, timeline_file, parse_citations, scope_columns=None,
           local_source=None, read_time=None):
    """Attach assessments after account merges and lists.add_scope. accepted: the timeline rows that
    can show activity: usable, naming someone, and not a failed logon (logons.failed).
    scope_columns: {field: header text} for the Host Scope as discovery read it (a node carries its scope row as
    written), so its Status and First and Last Seen are found under whatever names the file gives them.
    read_time: a Host Scope First or Last Seen as `YYYY-MM-DD HH:MM:SS` in UTC, or None when it isn't a time that is
    read. Returns the cells that hold one that isn't, [{row, column, value}] in row order: lists.host_scope.unread_times.
    A blank cell says nothing, and is in neither."""
    unread_times = {}
    activity = {}
    for number, row in enumerate(rows, 1):
        get = lambda col: (row.get(col) or "").strip()  # noqa: E731
        if number not in accepted or not timestamp(get("Date/Time (UTC)")):
            continue
        ids = {"host:" + get("Host")}
        if get("Source Host") and not (local_source and local_source(get("Source Host"))):
            ids.add("host:" + get("Source Host"))
        ids.update(row_accounts.get(number, ()))
        cites = [{"tool": get("Artifact"), "file": f, "row": r}
                 for f, r in parse_citations(get("Evidence (file : row)"))]
        for nid in sorted(ids):
            if nid in nodes:
                activity.setdefault(nid, []).append((get("Date/Time (UTC)"), number, cites,
                                                    get("Confidence").lower() == "confirmed"))

    for nid, node in nodes.items():
        if node["type"] not in ("Host", "Account"):
            continue
        sources = []
        if node.get("scope"):
            written = {f["column"]: f["value"] for f in node["scope"]["fields"]}
            fields = ({c: written.get(h, "") for c, h in scope_columns.items()} if scope_columns else written)
            status = fields.get("Status", "")
            state = {"touched": "touched", "suspected": "suspected", "clean": "clean", "not seen": "clean"}.get(
                status.strip().lower(), "unknown")
            source = {"kind": "host_scope", "status": status, "state": state}
            unread = []
            for at, (end, column) in enumerate(SEEN):
                written = fields.get(column, "").strip()
                read = (read_time(written) if read_time else None) if written else None
                source[end] = read or written
                if written and not read and not timestamp(written):
                    unread.append(end)
                    unread_times[node["scope"]["row"], at] = {
                        "row": node["scope"]["row"], "column": (scope_columns or {}).get(column, column), "value": written}
            if unread:
                source["unread"] = unread
            source["cite"] = {"tool": "Host Scope", "file": scope_file, "row": node["scope"]["row"]}
            sources.append(interval(source))
        events = activity.get(nid, [])
        if events:
            events.sort(key=lambda e: (e[0], e[1]))
            source = {"kind": "timeline", "state": "touched" if any(e[3] for e in events) else "suspected",
                      "first": events[0][0], "last": events[-1][0], "file": timeline_file}
            state_event = next((e for e in events if e[3]), events[0])
            source["state_rows"] = [state_event[1]]
            source["state_citations"] = state_event[2]
            for end in ("first", "last"):
                endpoints = [e for e in events if e[0] == source[end]]
                source[end + "_rows"] = [e[1] for e in endpoints]
                source[end + "_citations"] = []
                for event in endpoints:
                    for cite in event[2]:
                        if cite not in source[end + "_citations"]:
                            source[end + "_citations"].append(cite)
            sources.append(interval(source))
        differences = []
        if len(sources) == 2:
            a, b = sources
            if a["state"] != "unknown" and a["state"] != b["state"]:
                differences.append("state")
            for end in ("first", "last"):
                if timestamp(a[end]) and a[end] != b[end]:
                    differences.append(end)
        state = next((s for s in ("touched", "suspected", "clean") if any(v["state"] == s for v in sources)), "unknown")
        node["compromise"] = {"state": state, "sources": sources, "disagreements": differences,
                              "patient_zero_candidate": False}

    firsts = {nid: min(s["first"] for s in node["compromise"]["sources"]
                      if s["state"] in ("touched", "suspected") and timestamp(s["first"]))
              for nid, node in nodes.items() if node["type"] == "Host" and
              any(s["state"] in ("touched", "suspected") and timestamp(s["first"])
                  for s in node["compromise"]["sources"])}
    earliest = min(firsts.values(), default=None)
    for nid, first in firsts.items():
        nodes[nid]["compromise"]["patient_zero_candidate"] = first == earliest
    return [unread_times[key] for key in sorted(unread_times)]
