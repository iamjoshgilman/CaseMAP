# Host Scope, zones and IOC badges

The case's own lists become part of the map. Hosts come from Host Scope, every node sits in a **Zone**, and
entries from the IOC List badge the nodes they match. The code is `casemap/lists.py`; a separate check, written
apart from the builder from this page, holds every map to it.

Both lists are case outputs in their standard format (CSV, UTF-8 with BOM; `docs/inputs.md` says which other encodings are read), by convention in
`{CASE}\Work\deliverables\`; the builder finds them anywhere in the case by their columns (`docs/inputs.md`).
Either may be absent; the map is built without it. Rows count from 1 after the header, and every CSV record is a
row (a blank one too), so row numbers match the citations'. Values are trimmed of surrounding whitespace before
they're matched, as every adapter trims them, and are kept as written in what the node carries.

## Host Scope

`Host_Scope.csv` needs the columns `Host`, `Role` and `IP Address`; without them the build stops with a `casemap:`
error. Each row:

- **is a Host node**, whether or not any edge touches it, so the in-scope estate is on the map. A row names an
  existing Host node when its `Host` is the node's label with ASCII letters `A`-`Z` case-folded, since Windows host
  names are case-insensitive. Nothing else is changed: `WS01.corp.example.com` is not `WS01`, and gets its own node.
- **carries its row** on the node (`scope`): the row number and every column, in the file's order, with the value
  as written. The node's panel shows the non-empty ones and cites the row.
- **is not drawn**, and is reported with its reason, when it has no `Host` (`no host`, also counted as skipped),
  repeats an earlier row's host (`repeated host`, also counted as skipped; the first row is used), or is a tenant
  (its `Role` has the word `tenant`, such as `M365 tenant`; Tenants come from the evidence, not Host Scope).

## Coverage

The same Host Scope row says how far that host's logs cover the case. The case window is the span of the Master
Timeline: the earliest and latest `Date/Time (UTC)` that is `yyyy-MM-dd HH:mm:ss`, skipped rows included, and no
other time (an Entra sign-in is not in it). A timeline with no such time has no window. When the inputs manifest sets
`case_window`, that is the window instead, and the report and the page say so ([inputs.md](inputs.md)). The window is
`lists.host_scope.window` (`first`, `last`), absent when there is none, and `case_window` says whose it is.

Each Host that carries a `scope` also carries `coverage`, read from that row. Text is trimmed before it is read.
The `scope` fields stay as written. A missing coverage column is a blank: nothing was stated. A value that does
not match is reported in `lists.host_scope.unparsed` (`row`, `column`, `value`) and left unread. Nothing here
invents a span, a clear or a "still in".

A cell is read like this:

- **Status.** Blank, or one of `touched`, `not seen`, `not collected`, `cannot tell`. Anything else is unparsed.
  Only the words `not collected` mean the host was not collected.
- **Collected (UTC).** Blank, or one time `yyyy-MM-dd HH:mm:ss`. Anything else is unparsed. It is reported and
  does not change the judgment.
- **Security Log Covers** and **TS Logs Cover.** Blank, the word `none`, or one span. A span is
  `yyyy-MM-dd HH:mm:ss to yyyy-MM-dd HH:mm:ss`, and the only suffix allowed is exactly ` (rolled)`. A name in
  front, a second span, or any other text is unparsed. `none` is lowercase only.
- **Other Coverage.** Blank, or several parts separated by `;` (empty parts dropped). A `;` inside a pair of brackets
  (`()`, `[]` or `{}`) separates nothing; a closing bracket pairs with the nearest open one of its kind, and a bracket
  with no partner is plain text. Each part is `none`, a
  span, or `Name yyyy-MM-dd HH:mm:ss to yyyy-MM-dd HH:mm:ss` with the same optional ` (rolled)`. Any other text is a
  **note** (`read: "note"`): kept as written, no error, and no effect on the judgment. The exception is text with a date,
  then ` to `, then a date (`yyyy-M-d`, whatever is around them): it was meant as a span, so it is unparsed. A cell that is
  not blank but has no part (`;;;`) is one unparsed value. `none` here means no extra source, not a gap.
- **Log Cleared.** Blank, `no`, or one or more of `Security 1102 at yyyy-MM-dd HH:mm:ss` and
  `System 104 at yyyy-MM-dd HH:mm:ss`, joined by `;`. Anything else is unparsed, and is not read as cleared.
- **Still In?.** Blank, `no`, `unknown`, or `yes: ` followed by what is still there. Anything else is unparsed.
  `no` and `unknown` are not "still in".

A span whose start is after its end is unparsed, and the two ends are not swapped. A span is compared to the
window only when there is a window: it covers when it starts at or before the window's first time and ends at
or after its last. Otherwise `why` is `starts-after`, `ends-before`, or both. With no window, a span is not a
gap and is not called a cover. `none` on Security or TS is a gap even with no window: the logs are stated to
be absent.

`completeness` is the first of these that applies: `not-collected` when Status is `not collected`; else `gap`
when a Security or TS cell is `none` or any span does not cover; else `cleared` when Log Cleared names a clear;
else `unknown` when Status, a log, Log Cleared or Still In? is unparsed; else `covers` when the window exists
and at least one Security or TS span covers it; else `unknown`. An unparsed cell blocks `covers` and does not
hide a known gap. Still In? does not change `completeness`. Only an extra source, or blank primary logs, is
`unknown` even when that extra span covers.

A map built by these rules says so in `lists.host_scope.coverage_rules` (2). One without it is from before notes: every
`;` separated, and that other text was unparsed.

`marks`, in this order, are what the card says: `not-collected`, `gap`, `cleared`, `still-in`. A host with none
of those has no coverage words. `covers` and `unknown` are not words on the card, so an honest "not seen" whose
logs cover the window stays a host with no edges, and a host whose row could not be read is not called clean
and is not called a gap.

## Zones

Every node has a `zone` and the rule that put it there. The zone is one of:

- `internal`, drawn as **Internal network**: the client's own network, when nothing says where the machine runs;
- `on-prem`, `azure` or `aws`: only when something in the case says so, which is either a Host Scope Role or, for
  Azure, the Azure VM list. The node carries the row that said it, and its card and panel show it. An Account that
  belongs to one Host sits with it, and names the Host instead (below);
- `cloud` (one box per Tenant) or `internet`.

A private address says nothing about where a machine runs: an Azure VM has one too. So these fixed rules never say
on-prem:

| Node | Rule | Zone |
|---|---|---|
| Host | `host` | internal |
| Account seen in Entra sign-ins (any of a merged Account's names) | `entra-account` | cloud |
| Account seen only in the Master Timeline (its logons, or what it did on a host) | `logon-account` | internal |
| App | `app` | cloud |
| Tenant | `tenant` | cloud |
| Device (Entra knows it by its device ID) | `device` | cloud |
| IP in RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) | `private-ip` | internal |
| IP that is loopback, link-local, carrier-grade NAT (`100.64/10`) or IPv6 unique local (`fc00::/7`) | `local-ip` | internal |
| Any other IP address | `public-ip` | internet |
| An IP node whose label isn't an address | `unreadable-ip` | internet |

An address written in a timeline row's Source Host is an IP too, placed by these IP rows and not the Host row, unless a
host of the case has exactly that name (`merges.md`, "An address in Source Host"). So an outside address named as a
source is on the internet, not in the internal network, and an IOC List `IPv4` or `IPv6` entry can badge it.

An IPv4-mapped IPv6 address (`::ffff:10.1.2.3`) is read as its IPv4 address. The documentation ranges the
synthetic case uses (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`) are public here, as real case addresses would be.
The ticket's rules are the Host, Entra Account, App, Tenant, private-IP and public-IP rows; the others are
decisions taken here so that every node has a zone: a logon account is internal, a Device is in the cloud
(Entra's record of it), a loopback address is not on the internet, and an address CaseMAP can't read is not shown
to be inside.

**One box per Tenant.** A cloud node's `tenant` is the Tenant whose box it sits in, when the evidence ties it to
exactly one (`tenant_via` says how):

- a Tenant is its own (`self`);
- an App's is where its resource-tenant edges go (`resource-tenant`);
- an Account's is where its home-tenant edges go (`home-tenant`); only when it has no home-tenant edge at all is
  it the one Tenant of all the Apps it signs in to (`apps`), as for a service principal, which has no home tenant
  in the sign-in record;
- a Device's is the one Tenant of all the Accounts it signs in as (`accounts`).

A cloud node tied to no Tenant, or to more than one, has none, and the viewer draws it in a "Cloud · tenant not
known" box. Each step decides from the strongest evidence the node has: a weaker one stands in only when that
evidence is absent, never when it disagrees. An Account whose sign-ins name two home tenants is not known, even
if all its Apps sit in a third; and an Account or Device that leans on an App or Account whose own Tenant is
not known is not known either, so the doubt carries down the chain.

**The Azure VM list.** When the case has the JSON that `az vm list` writes (or the same list from the REST API or `Get-AzVM`: `docs/inputs.md`), a Host that is one of its VMs is in
`azure` (rule `vm-list`). The code is `casemap/azure.py`; how the file is found is in `docs/inputs.md`.

- **A VM has two names**: its resource name (`name`) and its computer name (`osProfile.computerName`), the name the
  machine gives itself. They can differ: a Windows computer name has at most 15 characters, a resource name up to 64.
  A Host matches when its label is either name, trimmed, with ASCII letters case-folded and nothing else changed.
- **One VM is one resource `id`**, ASCII case aside, so a VM listed by two exports is one VM. The first of its
  records that has the name, by file path then row, is the one cited.
- **Exactly one VM** has the name: the Host's zone carries `vm`, the cited record: the file, its row (its place in the
  array, from 1), `name`, `computer_name` and `resource_group` as written, and which name matched. `instead_of` is the
  zone the fixed rules alone give.
- **Several VMs** have it (one name in two resource groups or subscriptions, or one VM's name that is another's
  computer name): the Host isn't placed, because nothing says which VM it is. It is listed in
  `lists.azure_vms.not_joined` as `several-vms`, with each of them.
- **A near match is reported, never joined** (`near-match`). It is a Host that is no VM's name, but whose first label
  (the part before the first `.`) is the first label of a VM's name (`domain`), or where one of the two first labels
  is exactly 15 characters and the other is longer and starts with it (`cut`). Such a VM often has no computer name in
  the list to confirm it: a VM made from a specialized disk has no `osProfile`. When both apply to one VM, `domain` is
  given, with the first record it holds for. A Host whose label is an IP address has no near match.
- **Its addresses don't move.** They keep their own rule, because the VM list isn't read for addresses. The Accounts
  that belong to the Host do move with it (below).

The fields are Microsoft's: [the virtual machine's `id`, `name`, `type`, `vmId` and `osProfile.computerName`, and its
15-character limit on Windows](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all),
[the shape `az vm list` writes](https://learn.microsoft.com/en-us/cli/azure/format-output-azure-cli),
[the two names, and that resource names compare with case aside](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules)
and [why a computer name can be missing](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/windows/computer-names-missing-blank).

**Host Scope Role overrides.** A row's `Role` is read as words (ASCII letters and digits, case-folded, so
`Firewall (SSL-VPN)` is `firewall`, `ssl`, `vpn`):

- a cloud word (`cloud`, `azure`, `aws`, `gcp`, `m365`, `o365`, `entra`, `saas`) puts its nodes in **azure** when
  `azure` is the only provider it names (of `azure`, `aws`, `gcp`), in **aws** when `aws` is, and otherwise in the
  **cloud**, with no tenant;
- `on-prem` puts them **on-prem**: the word `onprem`, `onpremise` or `onpremises`, or the word `on` followed by
  `prem`, `premise` or `premises`;
- a Role that says both on-prem and a cloud word (`Moved from on-prem to Azure`) names no one place, so neither is
  read. It is listed in `lists.host_scope.role_unclear` and in the report;
- a perimeter word (`firewall`, `vpn`, `router`, `proxy`, `gateway`), when none of the above set a zone, puts them in
  the **internal** network: an appliance's public address is the client's own, but the word doesn't say where the
  appliance runs (`Azure VPN gateway` is azure);
- any other Role (`Workstation`, `Domain controller`, `File server`) overrides nothing.

"Its nodes" are the row's Host node and every IP node whose address is one listed in its `IP Address` column
(`;`-separated, compared as addresses, below). When two rows name one node, the first row wins. An overridden
node's zone has rule `role`, the row, host and Role (`scope`), and the zone and rule the fixed rules alone give
(`instead_of`), so its panel can say why it is where it is. In the example, `FW01` (`Firewall (SSL-VPN)`) lists
`198.51.100.20`, the office's internet egress, which the rules alone put on the internet; the override moves it
into the internal network.

**A Role beside the VM list.** A Host may have both. A Role that says azure sets the zone, and the node carries the
VM's row too. A Role that says somewhere Azure isn't (on-prem, or a cloud whose named providers don't include Azure)
also sets the zone, and the node carries the VM's row and `differs`: the card, panel and report show both. Any other
Role (`Cloud server`, `Firewall`) says less than the VM list does, so the VM list places the Host; the addresses the
row lists still follow the Role.

**An Account sits with its Host.** An Account that belongs to one Host is in that Host's zone when a Role or the VM
list put the Host somewhere other than the internal network. Its rule is `with-host`: `host` is the Host's node id,
whose own zone carries the row that placed it, and `instead_of` is `internal` by `logon-account`. Which names belong
to a Host is `merges.md`'s "Accounts on one Host", and nothing else: a built-in or service account or `.\user` on the
row's Host, or `HOSTNAME\user`. In a map with no `name_rules` it is fewer names (`merges.md`, "Maps from before"). Where an account was used never moves it, whether it logged on there or
is on the map only for what it did there. So an Account stays where its own rule puts it when:

- **it is a domain account, a UPN or a bare name** (`CORP\svc_web`, `alice`), even if it was seen on one Host only;
- **it is a merged Account that isn't all one Host's**: its names belong to different Hosts, even two in one zone, or
  one of them belongs to none (a local name joined to `CORP\svc_web`). A merge whose names all belong to one Host
  moves with it;
- **Entra knows it** by any of its names: it stays in the cloud;
- **its Host isn't drawn, or nothing placed it**, or its Role only says the internal network (`Firewall`).

Hosts are found by name with ASCII letter case aside. When two Host cards differ only by case, they have the same
zone, and `host` is the first by id. A Host in the cloud with no tenant takes its Accounts to the same "tenant not
known" box, and one in a cloud account's box takes them there ("What isn't a machine").

**Maps from before.** A map records which rules it was built by, in `zone_rules`. The check holds each map to its own
rules, and it can't use a zone or rule they didn't have. Older maps still open; rebuild one to use these rules.

| `zone_rules` | What differs |
|---|---|
| `4` | This page. |
| `3` | Every Host is drawn as an ordinary one: no `drawn_as`, `box`, `vm-subscription`, `kept_host` or `box_unclear`. |
| `2` | As `3`, and no `with-host`: every Account seen only in the timeline is in the internal network, wherever its Host is. |
| absent | As `2`, and `host`, `logon-account`, `private-ip` and `local-ip` say on-prem. No VM list, Azure, AWS or internal network. |

## What isn't a machine

A Host Scope row, or a Host in the timeline, can be a firewall or a whole Azure subscription. Such a node is still a
**Host** in the map: every line that ends at it, its rows, findings, coverage, compromise state, paths and hops are what
they would be for a server. Its `drawn_as` says what it is and what said so, and the viewer draws it as that. The code is
`casemap/cards.py`. Only plain signals count. A number or an ID with nothing behind it (a GUID, 12 digits) proves
nothing, and anything unclear stays an ordinary host.

**The Role is read as words**, in order (ASCII letters and digits, case-folded; `on-prem` and its spellings left out).
Its **head** is the words before the first `(`, `[`, `{`, `,`, `;`, `:`, `/`, `|`, `+`, `&`, en or em dash, hyphen
with a space on both sides, or joining word (`and`, `or`, `for`, `in`, `at`, `of`, `to`, `from`, `by`, `via`, `with`, `behind`, `on`, `near`,
`through`, `used`, `using`, `that`, `which`, `as`). A Role says nothing here when it has, anywhere:

- a word for an ordinary machine: `server`, `workstation`, `desktop`, `laptop`, `computer`, `pc`, `endpoint`, `client`,
  `machine`, `vm`, `instance`, `host`, each also with an `s`, or `ec2`, `jump`, `bastion`, `controller`, `dc`,
  `database`. `host` and `hosts` are allowed beside `hypervisor`;
- a word of doubt or denial: `no`, `not`, `non`, `never`, `former`, `possible`, `possibly`, `probable`, `probably`,
  `likely`, `maybe`, `perhaps`, `suspected`, `unknown`, `unclear`, `unconfirmed`, `tbc`, `tbd`, or a `?`.

**An appliance** (`kind` `appliance`) is a Role whose head ends with `firewall`, `router`, `switch`, `vpn`,
`hypervisor`, `appliance` or `load balancer` (or its plural), leaving off any of these after it: a number, `azure`,
`aws`, `gcp`, `gateway`, `concentrator`, `device`, `cluster`, `pair`, `ha`, `node`, `host`, `management`, `manager`,
`service`, `console`, `portal`, `interface`, `primary`, `secondary` (and the plurals `gateways`, `devices`, `nodes`,
`hosts`). So `Firewall (SSL-VPN)`, `Azure VPN gateway`, `Hypervisor (ESXi host)` and `Firewall management service` are
appliances. So is a head made only of those following words that ends with `management`, `manager`, or `management` and
one of `service`, `console`, `portal`, `interface`, when the Role names an appliance after it: `Management console
(firewall)`. `VPN server` is a host, and so are a bare `Gateway` or `Proxy`, which may be software on a server. What an
appliance's Role says about its zone doesn't change (below).

**A cloud account** is a Role whose head ends with the noun, and has no other words beside it than its provider's and
`production`, `prod`, `development`, `dev`, `test`, `testing`, `staging`, `sandbox`, `shared`, `main`, `corporate`,
`management`, `member`. The provider words named anywhere in the Role (`azure`, `aws`, `gcp`) are at most one, and the
Role doesn't also say on-prem:

| `kind` | Noun | Provider named | Words beside the noun |
|---|---|---|---|
| `azure-subscription` | `subscription` | `azure` | may be `azure`, `microsoft`, `cloud`: `Subscription (Azure)` counts |
| `aws-account` | `account` | `aws` | `aws`, `amazon`, `cloud`, with `aws` or `cloud` among them |
| `gcp-project` | `project` | `gcp`, or none | `gcp`, `google`, `cloud`, with `gcp`, or both of the others, among them |
| `cloud-account` | `account` or `subscription` | none | `cloud`, which must be there |

The words are few because an account can also be a person's or a program's: `AWS service account` and `Azure account` stay
hosts.

**A subscription's ID.** The Azure VM list gives each VM's resource ID, which starts with the subscription it is in
([`/subscriptions/{subscriptionId}/resourceGroups/...`](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/list-all)).
A Host whose whole name is such an ID (alone or as `/subscriptions/<ID>`), of a subscription the list has a VM in, is an
`azure-subscription` whatever row or timeline cell it came from (`by` `vm-list`, citing the first VM row in it, by file
path then row). A Role that says something else decides instead: an appliance or an AWS account, say, is drawn as that
(a `cloud-account` isn't something else), and one that says a machine, a doubt, on-prem or another provider keeps it a
host. Its zone's rule is
`vm-subscription`, which gives azure, unless its Role gives azure itself.

A subscription known by its Role takes its ID from its name, or, when its name isn't an ID, from its Host Scope row: the
one ID, standing on its own in any of the row's cells, that the VM list has. With two, or none, its ID isn't known. The ID goes in `subscription`
and the VM row in `vm`.

**The box.** A cloud account is a box in its zone (`zone.box` is its node id), with its own card inside, so its lines
still have an end and its row is still a click away. It has its box even with nothing else in it. In the box with it:

- **a Host whose VM is in that subscription**, by the resource ID of the one VM it matched, when it is drawn in Azure.
  A Host its Role puts elsewhere isn't;
- **the Accounts that belong to that Host, or to the cloud account itself**, by the rule for Accounts below.

Nothing else is put in it. Nothing the builder reads says which hosts an AWS account or a GCP project holds, so those hold
only themselves, and an EC2 instance stays in the plain AWS box. Addresses a Host Scope row lists stay in the zone's plain
box too. Two Hosts with one name, ASCII case aside, share the first's box. When Hosts with different names are one
subscription, its VMs are in none of their boxes, and `lists.azure_vms.box_unclear` lists them. A subscription in the VM
list that no Host names isn't drawn.

**A cloud account, by Role or by ID, whose Host has a VM's name** (either name, joined or not) stays a host: the list has
a machine called that.

**What stayed a host is reported.** `lists.host_scope.kept_host` lists each row drawn as a host although its Role has an
appliance word, `load balancer`, `subscription`, or `account` or `project` beside a cloud word (`why` `role`), its name
is a VM's (`vm-name`), or its name is a subscription's ID but its Role says otherwise (`subscription-id`). The builder's
report names those, and each appliance and box with the row that said so.

**An Account of an appliance or a cloud account** follows the same rule as any Host's: `FW01\admin` belongs to FW01, and
sits with it when something placed FW01 outside the internal network.

## IOC badges

`IOC_List.csv` needs the columns `Type`, `Indicator`, `Context` and `Confidence` (`Action` is read when present).
An entry whose `Type` (ASCII case aside) is:

- `IPv4` or `IPv6` badges the IP node with the same address;
- `Account` badges every fitting Account. It tries the whole name first, then a trailing `(host)`,
  then `;`-separated names. Built-in prefixes are optional only for the fixed list in `merges.md`.
  A host annotation selects a local account. An unqualified local name badges every matching host's
  account, and so does `.\user`. Badges never join cards or credit timeline activity;
- `Device` badges the Device whose name or device ID is the indicator, and the Host with that name (a Device may
  also be a Host). The IOC List's usual types don't include `Device`, but it is read when a row uses it.

Every other type (Domain, URL, hashes, file names, ...) has no card of its own (`type not drawn`). An
entry of a drawn type that matches no node is `no matching node`, and one with no indicator is
`no indicator` (also counted as skipped). `casemap.json`'s `lists.ioc_list.not_drawn` lists them all. Whatever its type,
every entry is also looked for in the timeline's text.

### In the timeline's text

`lists.ioc_list.entries` has every IOC List row that isn't blank, in order, with its values (trimmed) and `timeline`: where
the Master Timeline's own text names its indicator.

- `count`: how many timeline rows name it. **0 says only that the timeline's text doesn't contain the value. It doesn't
  say the value is absent from the evidence.** An entry with no indicator has no `timeline`.
- `hosts`: those rows by their Host, in the order the timeline first names it there, each with its `count` and its `rows`
  (1 is the first row under the timeline's header). `off_map` marks a Host that has no card, and a `name` of `""` the rows
  that give no Host.
- `columns`: which column each of those rows names it in.
- `written`: how the timeline writes it, with the first such row, wherever that isn't how the IOC List does, ASCII letter
  case aside. The page shows both.

Every column is searched except `Evidence (file : row)`, which names files, not what happened. **Skipped rows are
searched too**, and count as found: the timeline names the value, though the map couldn't draw the row. The page says a
row was skipped, and why. Text in two cells never makes one value.

**What gets a mark.** A Host's card is marked when a timeline row on it names an indicator, and so is each such row in the
Activity list. That says where the timeline names the value. **It doesn't say the host is compromised**, and it changes
nobody's compromise state. Three things keep the marks useful, and the page says each where it applies:

- **An indicator in more than 100 rows** is counted in full and marks each of its Hosts, but only its first 3 rows on each
  Host are kept in `rows` and marked.
- **A short indicator**, with fewer than 4 letters and digits (`short`), marks nothing: `10` or `nc` is a whole word in
  rows that have nothing to do with it. Its rows are still counted and listed. An address is never short.
- **The Host column** says where a row happened, so a value that rows on a Host name only there marks neither the rows nor
  the card (`host_column_only`). It is still counted.

**The matching rules** (`casemap/mentions.py`; `text_rules` is 2):

- **ASCII letter case is ignored**, in URLs' paths too. Other letters are compared as written, and nothing is decoded: no
  percent-encoding, no Punycode.
- **Defanged writing is read as what it stands for**, in the IOC List and in the timeline. `[.]`, `(.)`, `{.}`, `[dot]`,
  `(dot)` and `{dot}` between two letters, digits or `_` are `.`, and `[at]` there is `@`. `[:]`, `[://]`, `[//]`, `[/]` and
  `[@]` are what is inside the brackets. `hxxp` and `hxxps` that start a word, before a `:` or `[:`, are `http` and `https`.
  Any other style is compared as written.
- **Whole values only.** Next to the value there can be no letter, digit or `_`. A `-` beside it with one of those on its
  other side joins it to a longer value, and so does a `.` after it with one on its other side. A single `.` right before
  it, or a `$` right after it, always does. So `10.1.1.1` isn't found in `10.1.1.10`, `run.exe` in `rerun.exe`, `run.exe.bak`
  or `pre-run.exe`, `bashrc` in `.bashrc`, nor `WS01` in `WS01$`. A value at the end of a sentence, in quotes, or beside a
  `\`, `/`, `:`, `=` or `@` is found. An end of the value that is punctuation isn't tested, except that a value ending in `.` or
  `-` can't have a letter, digit or `_` after it.
- **A domain** is found as itself, in a URL, and in an e-mail address or user name (`a@example.com`). A subdomain is
  another domain: `example.com` isn't found in `mail.example.com`, nor `mail.example.com` in `example.com`. `*.example.com`
  is looked for as written, not as a pattern.
- **A URL** (it starts with a scheme and `://`, or with a domain and a `/`) must end where the text's URL ends:
  `https://example.com/a` isn't found in `https://example.com/a/b`, `/ab` or `/a?x=1`. The URL goes on when any run of
  `/ ? # & = % + ~ @ $ . : -` after it, or none, leads to a letter, digit or `_`. A `/` at the very end of either makes no
  difference. A URL isn't found by its domain alone. An entry for the domain is.
- **A file name** is found at the end of a path, and **a folder** in the path of a file inside it. A path is found only
  where the text has all of it. A space ends a value, so `run.exe` is found in `my run.exe`: the text can't say whether that
  is one name or a command and its argument.
- **A hash** is found whole, in either case. A shortened one isn't found in the full one, nor an MD5 in part of a SHA-256.
- **An IPv4 address** may have a `-` beside it (`10.1.1.1-10.1.1.9`). It isn't found inside an IPv6 address, unless that one
  maps it.
- **An IPv6 address** is found however it is spelled. One that maps an IPv4 address (`::ffff:192.0.2.1`, or in hex
  `::ffff:c000:201`) is that IPv4 address, so either is found as the other. The text is read in pieces of letters,
  digits, `_`, `:` and `.`, less any `.` at the ends and a single `:` at the end. A piece's address is what follows its last
  `:`-separated part that can't be part of one, so `src:2001:db8::1` holds `2001:db8::1`. An address with a zone
  (`fe80::1%eth0`) is looked for as written.
- **An account** is looked for as its whole entry, so `bob (WS01)` may badge a card while no row has that text.
- **A port, or `/24`, after an address** isn't part of it, so `203.0.113.45` is found in `203.0.113.45:3389`. An indicator
  written with a port is found only with that port. A range is looked for as written.

**Maps from before.** A map with no `text_rules` in `lists.ioc_list` has no `entries`. An entry that badges no card may have
`timeline_text` instead, a count and the first 20 rows, found by fewer rules: nothing defanged was read, `.bashrc` held
`bashrc`, a URL was found in a longer one, and an IPv4-mapped address in hex was missed. The check holds each map to the
rules it was built by.

### On the cards

A card's own value is compared by these rules:

- **IP addresses compare as addresses**, so IPv6 letter case and zero compression don't matter (`2001:DB8::0:1` is
  `2001:db8::1`). An Indicator written defanged (`203.0.113[.]45`) is the address it stands for; the badge shows both. No
  ranges or ports: `203.0.113.0/24` and `203.0.113.45:3389` match no card.
  A value that isn't an address (`203.0.113.045`, with a leading zero) must be equal as written.
- **Every Account name ignores ASCII case.** `ALICE` badges bare `alice`, and `BACKUP` badges a
  service principal called `Backup`. Non-ASCII letters stay as written. The whole name wins over
  `(host)` or `;` syntax, so `Backup App (prod)` and `Sync; Prod` keep their badges.
  A name shared by timeline and Entra accounts badges both. There is no refusal for several matches.
  This is an indicator match, not evidence that those accounts are one identity.
- **Device and Host names and device IDs ignore ASCII case**, with nothing else changed.

A badge (`iocs` on the node) is the row's Type, Indicator, Context, Confidence and Action, its row number, and the
node value it matched (`matches`). One row can badge several nodes; one node can carry several rows, as the
merged jsmith does in the example (his Entra and domain names are both listed).

## In the viewer

- **Zones** are rooms, drawn behind the type groups as neutral outlined boxes with a heading: Internet, one Cloud
  box per tenant, Azure, AWS, Internal network, On-prem, left to right (where an intrusion comes from, the cloud it
  reaches, the estate behind it), each only when the map has a node in it. Each type group sits inside its zone, so a
  type can appear in more than one zone (private and public IPs). A cloud account is a room of its own beside its zone's
  plain one, named for it: "Azure · subscription EXAMPLE-PROD".
  Zones carry no hue: on the map, hue means a node's type or an edge's result.
- **An IOC badge** is a small neutral `IOC` tag with a target glyph on the card's bottom row, before the Analyst
  merge marker; zoomed out, it is the glyph alone. Its tooltip lists each row's Context and Confidence. Clicking
  the card opens its panel with the IOC List rows first: Context, Confidence, Action and the indicator, each cited
  to its `IOC_List.csv` row with copy.
- **An `IOC rows` tag**, its outline dashed, is on a Host that timeline rows name an indicator on, unless the entry badges
  that Host's own card. Its tooltip and the Host's panel say which entries, and that this isn't a finding that the host is
  compromised. Each row number in the panel opens that row in the Activity list, and clears the phase filter or the time
  range if either hides it. A collapsed group counts the Hosts in it that have the tag.
- **A row that names an indicator** has an `IOC` tag in the Activity list, its glyph alone under All. Opened, it lists the entries it names, the column,
  what the timeline wrote when that differs, and the IOC List row.
- **Case details** lists every IOC List entry: the ones named in the timeline with their Hosts and rows, then the ones not in
  the timeline, then how many have no indicator. It says which rows were skipped, which Hosts have no card, and which
  entries are too short or too common to mark in full. An older map, with no `entries`, has none of this.
- **An appliance and a cloud account** have their own icon and colour, in frames of their own ("Appliances", "Cloud
  accounts"), and one quiet line that gives the Role, or the VM list's row, that said so. The panel is headed with what it
  is, cites what said so, and says what is in a cloud account's box. A host kept as one despite its Role says why.
- **A card on-prem, in Azure or in AWS** says what put it there in one quiet line: the Role, or the Azure VM list's
  row, or both places when the two disagree. A card in any other zone has no such line. An account that sits with its
  host says `With its host FINRPT01` in place of `On FINRPT01`; its panel names the host and cites what placed it. A
  host with a near or ambiguous VM match says so in its panel, with each VM and its row, and in the case details.
- **Every node's panel** says its zone and why: the rule in words, the Tenant box and how it was found, or for an
  override, the Host Scope row and Role that set it and the zone the rules alone give, cited to the row, and
  the VM list's row when there is one.
- **A Host Scope host's panel** shows its row's non-empty fields as written, cited to the row.
- **Coverage** is on that host's card in a few words (not collected, doesn't cover, cleared, still in), so a
  host with no lines is not read as clean. The panel's Coverage section lists those columns as written,
  blanks included, says the judgment in words, and cites the same row. The Coverage toggle, off until it is
  turned on, tints each host by `completeness` and the legend names the tints. A collapsed group counts the
  members that have a mark (for example "1 not collected") and is not tinted itself. The toggle is kept in the
  link as `cov`.
