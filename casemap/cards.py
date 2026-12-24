"""Hosts that aren't ordinary machines (#135, part 5): appliances, and the cloud accounts drawn as boxes. Standard
library only.

A Host Scope row or a timeline Host can be a firewall, or a whole Azure subscription. It stays a Host node, so its lines,
rows, findings and assessments are what they were; `drawn_as` says how the viewer draws it, and what said so. The rules
are in docs/zones-and-iocs.md ("What isn't a machine"). In short:

- An appliance's Role names one (`Firewall (SSL-VPN)`), and names no machine.
- A cloud account's Role is one (`Azure subscription`, `AWS account`), or the Host is the ID of a subscription that the
  Azure VM list has VMs in. It is a box, with its own card inside. A Host the VM list puts in that subscription sits in
  the box too. Nothing says which Hosts an AWS account or a GCP project holds, so theirs hold only themselves.
- Anything less plain stays a host. A Role that names one of these but wasn't read as one is reported (`kept_host`).
"""

import importlib.util
import re
from pathlib import Path

_spec = importlib.util.spec_from_file_location("cards_lists", Path(__file__).with_name("lists.py"))
lists = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lists)

# kind -> what the report calls it
KINDS = {"appliance": "appliance", "azure-subscription": "Azure subscription", "aws-account": "AWS account",
         "gcp-project": "GCP project", "cloud-account": "cloud account"}

# A Role with one of these words says it is, or has, an ordinary machine; one with a doubt word doesn't say what it is.
MACHINE_WORDS = frozenset("""server servers workstation workstations desktop desktops laptop laptops computer computers
    pc pcs endpoint endpoints client clients machine machines vm vms ec2 instance instances jump bastion controller dc
    database host hosts""".split())
DOUBT_WORDS = frozenset("""no not non never former possible possibly probable probably likely maybe perhaps suspected
    unknown unclear unconfirmed tbc tbd""".split())
# The Role's head is what comes before the first of these: "Firewall for the branch office" is a firewall.
HEAD_END = re.compile(r"[(\[{,;:/|+&\u2013\u2014]|\s-+\s")
JOINING_WORDS = frozenset("and or for in at of to from by via with behind on near through used using that which as".split())

APPLIANCE_WORDS = frozenset("""firewall firewalls router routers switch switches vpn vpns hypervisor hypervisors
    appliance appliances""".split())
BALANCER_WORDS = frozenset({"balancer", "balancers"})  # after "load"
SERVICE_WORDS = frozenset("service console portal interface".split())
# Words that may follow the appliance's name and leave it one: "VPN gateway", "Firewall management console", "Firewall 2"
TAIL_WORDS = SERVICE_WORDS | lists.PROVIDER_WORDS | frozenset("""gateway gateways concentrator device devices cluster pair
    ha node nodes host hosts management manager primary secondary""".split())

# The words an account may be called by beside its provider. Any other ("AWS service account") may be an identity's.
ACCOUNT_WORDS = frozenset("""production prod development dev test testing staging sandbox shared main corporate
    management member""".split())

GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
GUID_RE = re.compile(rf"(?<![0-9a-z-]){GUID}(?![0-9a-z-])")
SUBSCRIPTION_RE = re.compile(rf"(?:/subscriptions/)?({GUID})")


def drawn_type(node):
    """The type the viewer draws a node as: its own, or for a Host with `drawn_as`, Appliance or CloudAccount."""
    said = node.get("drawn_as")
    return node["type"] if not said else "Appliance" if said["kind"] == "appliance" else "CloudAccount"


def is_machine_or_doubt(role):
    """Whether a Role says it is, or has, an ordinary machine, or isn't sure of itself."""
    words = lists.role_words(role)
    machine = MACHINE_WORDS - ({"host", "hosts"} if words & {"hypervisor", "hypervisors"} else set())
    return bool(words & (machine | DOUBT_WORDS)) or "?" in (role or "")


def head_of(role):
    """The words of a Role up to its first bracket, comma, slash or joining word; "on-prem" is left out."""
    text = lists.ON_PREM_RE.sub(" ", lists.fold(role or "")).strip()
    head = []
    for word in re.findall(r"[a-z0-9]+", HEAD_END.split(text, maxsplit=1)[0]):
        if word in JOINING_WORDS:
            break
        head.append(word)
    return head


def names_appliance(words):
    return bool(APPLIANCE_WORDS & set(words)) or any(
        a == "load" and b in BALANCER_WORDS for a, b in zip(words, words[1:]))


def role_kind(role):
    """The kind of KINDS a Role says, or None: an ordinary host, or not plain enough to say."""
    if is_machine_or_doubt(role):
        return None
    head, words = head_of(role), re.findall(r"[a-z0-9]+", lists.fold(role or ""))
    if not head:
        return None
    if head[-1] in ("subscription", "account", "project"):
        return None if lists.ON_PREM_RE.search(lists.fold(role)) else _account_kind(head, set(words))
    name = list(head)
    while name and (name[-1] in TAIL_WORDS or name[-1].isdigit()):
        name.pop()
    if name and (name[-1] in APPLIANCE_WORDS or name[-1] in BALANCER_WORDS and name[-2:-1] == ["load"]):
        return "appliance"
    # "Management service (firewall)": the head says only that it manages, the rest says what
    manages = head[-1] in ("management", "manager") or head[-2:-1] == ["management"] and head[-1] in SERVICE_WORDS
    if not name and manages and names_appliance(words):
        return "appliance"
    return None


def _account_kind(head, words):
    noun, beside = head[-1], set(head[:-1]) - ACCOUNT_WORDS
    named = words & lists.PROVIDER_WORDS
    if len(named) > 1:
        return None
    if noun == "subscription" and named == {"azure"} and beside <= {"azure", "microsoft", "cloud"}:
        return "azure-subscription"
    if noun == "account" and named == {"aws"} and beside & {"aws", "cloud"} and beside <= {"aws", "amazon", "cloud"}:
        return "aws-account"
    if noun == "project" and named <= {"gcp"} and beside <= {"gcp", "google", "cloud"} and (
            "gcp" in beside or {"google", "cloud"} <= beside):
        return "gcp-project"
    if noun != "project" and not named and beside == {"cloud"}:
        return "cloud-account"
    return None


def mentions(role):
    """Whether a Role has a word for one of these things, so that leaving it a host is worth a line in the report."""
    words = re.findall(r"[a-z0-9]+", lists.fold(role or ""))
    return names_appliance(words) or "subscription" in words or (
        bool({"account", "project"} & set(words)) and bool(lists.CLOUD_WORDS & set(words)))


def read(nodes, roles, subscriptions, scope_report, vm_report):
    """Set `drawn_as` on each Host that isn't an ordinary machine.

    roles: {Host node id: (row, host, role, the row's cells as written)} from lists.add_scope. subscriptions: azure.match's
    `of` {Host node id: its VM's subscription}, `first` {subscription: the first VM row in it} and `named` {Host node ids
    that have a VM's name}. Adds `kept_host` to the Host Scope report and `box_unclear` to the VM list's.
    Returns {Host node id: the node id of the cloud account whose box it sits in}.
    """
    first, kept = subscriptions["first"], {}
    for nid in sorted(nodes):
        if nodes[nid]["type"] != "Host":
            continue
        row, host, role, cells = roles.get(nid, (None, nodes[nid]["label"], "", []))
        kind, why = role_kind(role), None
        its_name = SUBSCRIPTION_RE.fullmatch(lists.fold(host.strip()))
        listed = its_name is not None and its_name.group(1) in first
        said = {"kind": kind, "by": "role", "scope": {"row": row, "host": host, "role": role}} if kind else None
        if nid in subscriptions["named"] and (listed or kind not in (None, "appliance")) and kind != "appliance":
            said, why = None, "vm-name"  # the VM list has a machine by this name
        elif listed and kind in (None, "cloud-account"):
            if is_machine_or_doubt(role) or lists.role_against_azure(role) or lists.role_unclear(role):
                said, why = None, "subscription-id"  # the Role says something else, and the Role decides
            else:
                said = {"kind": "azure-subscription", "by": "vm-list"}
        elif kind is None and mentions(role):
            why = "role"
        if said and said["kind"] == "azure-subscription":
            sub = its_name.group(1) if its_name else _in_row(cells, first)
            if sub in first:
                said.update(subscription=sub, vm=first[sub])
        if said:
            nodes[nid]["drawn_as"] = said
        elif why and row is not None:
            kept.setdefault(row, {"row": row, "host": host, "role": role, "why": why})
    if kept:
        scope_report["kept_host"] = [kept[row] for row in sorted(kept)]
    return _boxes(nodes, subscriptions["of"], vm_report)


def _in_row(cells, first):
    """The one subscription of the VM list whose ID is in a Host Scope row's cells, or None."""
    found = {g for cell in cells for g in GUID_RE.findall(lists.fold(cell)) if g in first}
    return found.pop() if len(found) == 1 else None


def _boxes(nodes, subscription_of, vm_report):
    own, by_name, owners = {}, {}, {}
    for nid in sorted(nodes):
        said = nodes[nid].get("drawn_as")
        if said and said["kind"] != "appliance":
            own[nid] = by_name.setdefault(lists.fold(nodes[nid]["label"]), nid)  # spellings of one name share a box
            if "subscription" in said:
                owners.setdefault(said["subscription"], set()).add(own[nid])
    unclear = [{"subscription": sub, "hosts": sorted(ids)} for sub, ids in sorted(owners.items()) if len(ids) > 1]
    if unclear:
        vm_report["box_unclear"] = unclear
    out = {nid: next(iter(owners[sub])) for nid, sub in subscription_of.items() if len(owners.get(sub, ())) == 1}
    out.update(own)
    return out


WHY_KEPT = {"role": "the Role doesn't plainly say it is one",
            "vm-name": "a VM in the Azure VM list has its name",
            "subscription-id": "its name is a subscription's ID in the Azure VM list, but the Role says otherwise"}


def report_lines(casemap):
    """What was read as something other than a host, by what, and what wasn't."""
    lines, inside = [], {}
    drawn = [n for n in casemap["nodes"] if "drawn_as" in n]
    for n in casemap["nodes"]:
        if n["type"] == "Host" and "drawn_as" not in n or n.get("drawn_as", {}).get("kind") == "appliance":
            box = n["zone"].get("box")
            inside[box] = inside.get(box, 0) + 1

    def by(said):
        if said["by"] == "role":
            return f"Host Scope row {said['scope']['row']}, {said['scope']['role']}"
        return f"its name is the subscription of {said['vm']['file']} : {said['vm']['row']}"

    appliances = [n for n in drawn if n["drawn_as"]["kind"] == "appliance"]
    if appliances:
        count = len(appliances)
        lines.append(f"drew {count} host{'s' if count != 1 else ''} as {'appliances' if count != 1 else 'an appliance'}: " +
                     "; ".join(f"{n['label']} ({by(n['drawn_as'])})" for n in appliances))
    for n in drawn:
        said = n["drawn_as"]
        if said["kind"] != "appliance":
            count = inside.get(n["id"], 0)
            what = f"{count} host{'s' if count != 1 else ''} inside, from the Azure VM list" if count else \
                "nothing in the case says which hosts are in it"
            lines.append(f"drew a box for {n['label']}, {KINDS[said['kind']]} ({by(said)}): {what}")
    found = casemap.get("lists") or {}
    for item in (found.get("azure_vms") or {}).get("box_unclear", []):
        named = ", ".join(n["label"] for n in casemap["nodes"] if n["id"] in item["hosts"])
        lines.append(f"subscription {item['subscription']} is several hosts' ({named}): its VMs are in none of their boxes")
    for item in (found.get("host_scope") or {}).get("kept_host", []):
        lines.append(f"Host Scope row {item['row']} kept as a host: {item['host']}, {item['role'] or '(no Role)'}: "
                     f"{WHY_KEPT[item['why']]}")
    return lines
