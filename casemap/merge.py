"""Merges: several names for one identity drawn as one Account. Standard library only.

Automatic rules and the analyst's assertions merge Accounts (docs/merges.md has the full rules and why):

- An automatic merge, when the evidence makes it certain:
  - `windows-account`: the same Windows name with ASCII case aside, on the same host for local names.
    names.py supplies the fixed built-in prefix equivalents and conservative local scope.
  - `upn`: the same UPN, compared with ASCII letters case-folded and nothing else changed. A name is
    a UPN only if it has the shape `local@domain.tld` (one `@`, no whitespace, `\\` or `/`, and a
    domain of two or more non-empty dot-separated labels, so no leading, trailing or doubled dot).
    A domain name (`CORP\\jsmith`) or a bare SAM name (`jsmith`) is never a UPN, so it never merges
    automatically with one.
  - `object-id`: the same Entra object ID (a sign-in's `userId`), a GUID compared case-insensitively.
- An Analyst merge, from the aliases file the analyst writes (`aliases.csv` beside the map by default; discover.py
  finds it anywhere in the case by its header).

Names are matched as written, and labels are never rewritten: the merged node keeps the label of one
of its names, and lists every name it holds (`members`), the adapter that saw each, and how each was
joined.

Adapters register Accounts through the builder's add_node with `upn=` (a name the source gives as a
user principal name) and `object_id=`; this module sees only those facts and the names.
"""

import csv
import re
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("casemap_names", Path(__file__).with_name("names.py"))
names = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(names)

COL_GROUP, COL_NAME, COL_NOTE = "Group", "Name", "Note"
COLUMNS = (COL_GROUP, COL_NAME, COL_NOTE)
REQUIRED = (COL_GROUP, COL_NAME)

GUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")


class AliasError(Exception):
    """The aliases file can't be used: bad columns, or rows that contradict each other."""


def upn_key(name):
    """The comparison key for a UPN-shaped name (ASCII letters lowered), or None if it isn't one."""
    return names.upn_key(name)


def object_id_key(value):
    """The comparison key for an Entra object ID (a GUID, lowered), or None."""
    return value.lower() if isinstance(value, str) and GUID_RE.match(value) else None


def read_aliases(pick):
    """[(row, group, name)] from the aliases file (discover.py's Pick), row counted from 1 after the header; None if
    the case has none.

    Every CSV record counts as a row (a blank one too), so row numbers match the citations and the
    gate's citation check.
    """
    if pick is None:
        return None
    path, rel = pick.path, pick.rel
    reader = pick.reader()
    header = next(reader, None)
    if header is None:
        raise AliasError(f"{rel} is empty: it needs the header {','.join(COLUMNS)}")
    header = pick.header([h.strip() for h in header])
    missing = [c for c in REQUIRED if c not in header]
    unknown = [h for h in header if h not in COLUMNS]
    doubled = sorted({h for h in header if header.count(h) > 1})
    if missing or unknown or doubled:
        problems = [f"missing {', '.join(missing)}" if missing else "",
                    f"unknown {', '.join(unknown)}" if unknown else "",
                    f"repeated {', '.join(doubled)}" if doubled else ""]
        raise AliasError(f"{rel} columns: {'; '.join(p for p in problems if p)} "
                         f"(the columns are {', '.join(COLUMNS)}; {COL_NOTE} is optional)")
    gi, ni = header.index(COL_GROUP), header.index(COL_NAME)
    rows = []
    for row, values in enumerate(reader, 1):
        cell = lambda i: values[i].strip() if i < len(values) else ""  # noqa: E731
        rows.append((row, cell(gi), cell(ni)))
    return rows


def plan(aliases, accounts, labels, first_seen):
    """Work out every merge.

    accounts: {node id: {"adapters": set, "upns": set, "object_ids": set}} for each Account drawn;
    labels: {node id: label as written}; first_seen: {node id: earliest time of an edge on it}.

    Returns (target, members, report, skips):
    - target: {node id: the id of the node it is drawn as} for every Account;
    - members: {merged node id: [member]} for each node made of two or more Accounts;
    - report: the casemap's `merges` object (the aliases file read, if any, and its rows not used);
    - skips: a skip reason for each aliases row not used.
    Raises AliasError when the aliases file is malformed or its rows conflict.
    """
    ids = sorted(accounts)
    parent = {i: i for i in ids}

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    joins = {i: [] for i in ids}

    # Automatic merges.
    by_upn, by_oid, by_windows = {}, {}, {}
    for i in ids:
        for key in accounts[i].get("windows", ()):
            by_windows.setdefault(key, []).append(i)
        for upn in sorted(accounts[i]["upns"]):
            key = upn_key(upn)
            if key:
                by_upn.setdefault(key, []).append(i)
        for oid in sorted(accounts[i]["object_ids"]):
            key = object_id_key(oid)
            if key:
                by_oid.setdefault(key, []).append((i, oid))
    for group in by_windows.values():
        if len(group) > 1:
            for i in group:
                union(group[0], i)
                joins[i].append({"by": "automatic", "rule": "windows-account"})
    for group in by_upn.values():
        group = sorted(set(group))
        if len(group) > 1:
            for i in group:
                union(group[0], i)
                if {"by": "automatic", "rule": "upn"} not in joins[i]:
                    joins[i].append({"by": "automatic", "rule": "upn"})
    for key in sorted(by_oid):
        seen = by_oid[key]
        if len({i for i, _ in seen}) > 1:
            for i, oid in seen:
                union(seen[0][0], i)
                join = {"by": "automatic", "rule": "object-id", "value": oid}
                if join not in joins[i]:
                    joins[i].append(join)

    # Analyst merges.
    rows = read_aliases(aliases)
    report = {"skipped": []}
    skips = []
    if rows is not None:
        report = {"aliases": {"file": aliases.rel, "rows": len(rows)}, "skipped": []}
        alias_index = names.AnalystAccounts([
            {"id": i, "type": "Account", "label": labels[i],
             **({"account_hosts": [accounts[i]["host"]]} if accounts[i].get("host") else {})} for i in ids])
        auto_root = {i: find(i) for i in ids}
        name_group = {}   # name -> (group, row): one name joins one Account
        root_group = {}   # automatic Account root -> (group, row, name)
        named = {}        # group -> [(row, node id)]

        def not_used(row, name, reason):
            report["skipped"].append({"row": row, "name": name, "reason": reason})
            skips.append(f"aliases: {reason}")

        for row, group, name in rows:
            if not group and not name:
                continue  # a blank row
            if not name:
                not_used(row, name, "no name")
                continue
            if not group:
                not_used(row, name, "no group")
                continue
            if name in name_group and name_group[name][0] != group:
                g0, r0 = name_group[name]
                raise AliasError(f"{aliases.rel} rows {r0} and {row} put {name!r} in two groups "
                                 f"({g0!r} and {group!r}); a name can join only one Account")
            name_group.setdefault(name, (group, row))
            matched = alias_index.aliases(name)
            if not matched:
                not_used(row, name, "not in the evidence")
                continue
            for i in matched:
                root = auto_root[i]
                if root in root_group and root_group[root][0] != group:
                    g0, r0, n0 = root_group[root]
                    raise AliasError(
                        f"{aliases.rel} rows {r0} and {row} put {n0!r} (group {g0!r}) and {name!r} "
                        f"(group {group!r}) in two groups, but the evidence already makes them one Account "
                        f"(an automatic merge); a name can join only one Account")
                root_group.setdefault(root, (group, row, name))
                named.setdefault(group, []).append((row, i))
        for group in sorted(named):
            hits = named[group]
            if len({auto_root[i] for _, i in hits}) < 2:
                continue  # its names are already one Account, or only one of them is in the evidence
            for row, i in hits:
                union(hits[0][1], i)
                joins[i].append({"by": "analyst", "group": group,
                                 "cite": {"file": aliases.rel, "row": row}})

    groups = {}
    for i in ids:
        groups.setdefault(find(i), []).append(i)
    target, members = {}, {}
    for group in groups.values():
        rep = min(group, key=lambda i: (first_seen[i], i))
        for i in group:
            target[i] = rep
        if len(group) > 1:
            out = []
            for i in group:
                assert joins[i], f"{i} merged without a join"
                for adapter in sorted(accounts[i]["adapters"]):
                    out.append({"id": i, "name": labels[i], "adapter": adapter, "joined": joins[i]})
                    if accounts[i].get("host"):
                        out[-1]["host"] = accounts[i]["host"]
            members[rep] = sorted(out, key=lambda m: (m["name"], m["adapter"], m["id"]))
    return target, members, report, skips


def kind_of(members):
    """'analyst' if any name joined through the aliases file, else 'automatic'."""
    return "analyst" if any(j["by"] == "analyst" for m in members for j in m["joined"]) else "automatic"
