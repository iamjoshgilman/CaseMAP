"""The Azure VM list: which Hosts the case's `az vm list` JSON says are Azure VMs (#135). Standard library only.

discover.py finds the files by their content (vm_shaped). The rules, and the Microsoft pages the field names come
from, are in docs/zones-and-iocs.md. In short:

- A VM has two names: its resource name (`name`) and its computer name (`osProfile.computerName`), which on Windows
  is at most 15 characters. A Host matches a VM when its label is either name, ASCII letter case aside.
- Records with one resource `id` (ASCII case aside) are one VM, however many exports list it. The first that
  matches, by file path then row, is the one cited.
- A Host that matches exactly one VM is in Azure, citing the row. One that matches several isn't placed: it is
  reported with every VM it could be. So is a near match, a name that is the same but for a domain or for being cut
  at 15 characters, when no name of the VM confirms it. Neither is ever joined.
- A VM's `id` starts with the subscription it is in. cards.py reads it, to put a Host in its subscription's box.
"""

import importlib.util
import re
from pathlib import Path


def _load_sibling(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}", Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


discover = _load_sibling("discover")
jsonstream = _load_sibling("jsonstream")
lists = _load_sibling("lists")

SUBSCRIPTION_RE = re.compile(r"/subscriptions/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})/")
SHORT = 15  # the longest computer name Windows takes; a longer VM name is cut to it


class Read:
    """What one pass over a VM list kept: each VM's row and names, never the rest of its record."""

    def __init__(self):
        self.rows = 0
        self.vms = []         # {"row", "id", "name", "computer_name"?, "resource_group"?}
        self.other = 0        # records that aren't VMs
        self.incomplete = None
        self.trailing = False  # something that isn't JSON follows the array: every VM was read
        self.pages = jsonstream.Pages()  # what the pages of a list response say of themselves


def load(path, progress=None):
    """The file's Read, or None when it holds no VM. Raises ValueError when its first record can't be read."""
    try:
        return _load(path, progress)
    except discover.OtherEncoding:
        pass  # what was read is let go of first
    return _load(path, progress)


def _load(path, progress):
    got = Read()
    with discover.access.open(path, "read", "rb", progress=progress) as handle:
        text = jsonstream.text_reader(handle)
        try:
            for got.rows, item in enumerate(jsonstream.array_items(text, pages=got.pages), 1):
                if progress and got.rows % 256 == 0:
                    progress.tick(rows=got.rows)
                fields = discover.vm_fields(item)
                if fields:
                    got.vms.append(_vm(got.rows, fields))
                else:
                    got.other += 1
        except (ValueError, RecursionError) as damage:
            if text.damaged:
                discover.stray_byte(path)
            if isinstance(damage, jsonstream.TrailingDamage):
                got.incomplete = {"byte": damage.byte}
            elif not got.rows:
                raise ValueError("unreadable JSON file") from None
            elif isinstance(damage, jsonstream.ArrayDamage):
                got.incomplete = {"record": damage.record, "byte": damage.byte}
            else:
                got.trailing = True
    if got.incomplete:
        got.incomplete.update(byte=discover.file_byte(path, got.incomplete["byte"]),
                              size=path.stat().st_size, read=got.rows)
    if progress:
        progress.tick(rows=got.rows)
    return got if got.vms else None


def _vm(row, fields):
    """A VM as it is kept. fields: discover.vm_fields' reading of its record, whichever tool wrote it."""
    vm = {"row": row, "id": lists.fold(fields["id"]), "name": fields["name"]}
    # A VM made from a specialized disk has no osProfile: it has no computer name to give.
    for key, value in (("computer_name", fields["computerName"]), ("resource_group", fields["resourceGroup"])):
        if value:
            vm[key] = value
    inside = SUBSCRIPTION_RE.match(vm["id"])
    if inside:
        vm["subscription"] = inside.group(1)
    return vm


def _ref(vm, **more):
    """A VM as the map cites it."""
    return {**{k: vm[k] for k in ("file", "row", "name", "computer_name", "resource_group") if k in vm}, **more}


def match(inputs, loaded, nodes, skip):
    """(the casemap's lists.azure_vms or None, {Host node id: its VM, for lists.assign_zones}, the subscriptions, for
    cards.read: `of` {Host node id: its VM's}, `first` {subscription: the first row of a VM in it} and `named` {Host
    node ids that are a VM's name, joined or not})."""
    subscriptions = {"of": {}, "first": {}, "named": set()}
    files, records = [], []
    for (path, rel), got in zip(inputs.azure_vms, loaded):
        if got is None or isinstance(got, Exception):
            why = "no Azure VM in it" if got is None else "unreadable JSON file"
            if isinstance(got, ValueError) and discover.file_decision(path).unmarked:
                why += f", {discover.UNMARKED}"
            if got is None:  # it may still say it holds VMs, in records or a shape that isn't read: then say which
                why = discover.file_decision(path).vm_doubt or why
            inputs.azure_errors[rel] = f"{rel}: {why}; not read"
            continue
        entry = {"file": rel, "rows": got.rows}
        encoding = discover.access.encoding_name(path)
        if encoding:
            entry["encoding"] = encoding
        said = []  # each thing that says the list is not whole
        if got.pages.errors:
            entry["error_pages"] = got.pages.errors
            said.append(f"{rel}: {discover.error_pages_text(got.pages.errors, 'VMs')}")
        if got.incomplete:
            entry["incomplete"] = got.incomplete
            said.append(discover.incomplete_text(rel, got.incomplete))
        elif got.pages.more and not got.trailing:
            entry["more_pages"] = True
            said.append(f"{rel}: its last page links to a next page, so the export stopped before the end of the list: "
                        "VMs are missing")
        if said:
            inputs.azure_errors[rel] = "\n".join(said)
        if got.other:
            skip("azure vm list: not a VM", got.other)
        if got.trailing:
            skip("azure vm list: data after the list")
        files.append(entry)
        records += [dict(vm, file=rel) for vm in got.vms]
    inputs.azure_read = [f["file"] for f in files]
    if not files:
        return None, {}, subscriptions

    exact, first_label, cut, full = {}, {}, {}, {}  # a name -> the records that have it, whole or shortened
    for vm in records:
        if "subscription" in vm:
            subscriptions["first"].setdefault(vm["subscription"], {"file": vm["file"], "row": vm["row"]})
        for name in dict.fromkeys(lists.fold(vm[k]) for k in ("name", "computer_name") if k in vm):
            exact.setdefault(name, []).append(vm)
            short = name.split(".")[0]
            first_label.setdefault(short, []).append(vm)
            if len(short) > SHORT:
                cut.setdefault(short[:SHORT], []).append(vm)
            elif len(short) == SHORT:
                full.setdefault(short, []).append(vm)

    placed, not_joined = {}, []
    for nid in sorted(nodes):
        if nodes[nid]["type"] != "Host":
            continue
        host = lists.fold(nodes[nid]["label"].strip())
        found = _distinct(exact.get(host, ()))
        if found:
            subscriptions["named"].add(nid)
        if len(found) == 1:
            vm = found[0]
            placed[nid] = _ref(vm, matched="name" if lists.fold(vm["name"]) == host else "computer-name")
            if "subscription" in vm:
                subscriptions["of"][nid] = vm["subscription"]
        elif found:
            not_joined.append({"host": nid, "reason": "several-vms", "vms": [_ref(vm) for vm in found]})
        elif lists.address(host) is None:
            short, near = host.split(".")[0], []
            if short:
                near += [dict(vm, why="domain") for vm in first_label.get(short, ())]
                near += [dict(vm, why="cut") for vm in (cut.get(short, ()) if len(short) == SHORT else
                                                        full.get(short[:SHORT], ()) if len(short) > SHORT else ())]
            if near:
                not_joined.append({"host": nid, "reason": "near-match",
                                   "vms": [_ref(vm, why=vm["why"]) for vm in _distinct(near)]})
    report = {"files": files, "vms": len({vm["id"] for vm in records}), "not_joined": not_joined}
    return report, placed, subscriptions


def _distinct(records):
    """One record per VM (its resource id): the first, in file path then row order."""
    out = {}
    for vm in records:
        out.setdefault(vm["id"], vm)
    return sorted(out.values(), key=lambda vm: (vm["file"], vm["row"]))


WHY = {"domain": "the same name but for a domain", "cut": "the same first 15 characters"}


def report_lines(casemap):
    """The builder's report for the VM list."""
    report = (casemap.get("lists") or {}).get("azure_vms")
    if not report:
        return []
    label = {n["id"]: n["label"] for n in casemap["nodes"]}
    matched = sum(1 for n in casemap["nodes"] if "vm" in n["zone"])
    lines = [f"read {report['vms']} Azure VMs from {', '.join(f['file'] for f in report['files'])}: "
             f"{matched} hosts matched"]
    for item in report["not_joined"]:
        vms = "; ".join(f"{vm['name']}" + (f" (computer name {vm['computer_name']})" if "computer_name" in vm else
                                           " (no computer name)")
                        + (f", {WHY[vm['why']]}" if "why" in vm else "") + f", {vm['file']} : {vm['row']}"
                        for vm in item["vms"])
        what = "matches several Azure VMs" if item["reason"] == "several-vms" else "nearly matches an Azure VM"
        lines.append(f"! host {label[item['host']]} {what}, not joined: {vms}")
    return lines
