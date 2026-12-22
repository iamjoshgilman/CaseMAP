# Host Scope, zones and IOC badges

The case's own lists become part of the map. Hosts come from Host Scope, every node sits in a **Zone**, and
entries from the IOC List badge the nodes they match. The code is `casemap/lists.py`; a separate check, written
apart from the builder from this page, holds every map to it.

Both lists are case outputs in their standard format (CSV, UTF-8 with BOM), by convention in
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
other time (an Entra sign-in is not in it). A timeline with no such time has no window. The window is
`lists.host_scope.window` (`first`, `last`), absent when there is none.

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
- **Other Coverage.** Blank, or several parts separated by `;` (empty parts dropped). Each part is `none`, a
  span, or `Name yyyy-MM-dd HH:mm:ss to yyyy-MM-dd HH:mm:ss` with the same optional ` (rolled)`. A cell that is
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

`marks`, in this order, are what the card says: `not-collected`, `gap`, `cleared`, `still-in`. A host with none
of those has no coverage words. `covers` and `unknown` are not words on the card, so an honest "not seen" whose
logs cover the window stays a host with no edges, and a host whose row could not be read is not called clean
and is not called a gap.

## Zones

Every node has a `zone`: `on-prem`, `cloud` or `internet`, and the rule that put it there.

| Node | Rule | Zone |
|---|---|---|
| Host | `host` | on-prem |
| Account seen in Entra sign-ins (any of a merged Account's names) | `entra-account` | cloud |
| Account seen only in on-prem logons (the Master Timeline) | `logon-account` | on-prem |
| App | `app` | cloud |
| Tenant | `tenant` | cloud |
| Device (Entra knows it by its device ID) | `device` | cloud |
| IP in RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) | `private-ip` | on-prem |
| IP that is loopback, link-local, carrier-grade NAT (`100.64/10`) or IPv6 unique local (`fc00::/7`) | `local-ip` | on-prem |
| Any other IP address | `public-ip` | internet |
| An IP node whose label isn't an address | `unreadable-ip` | internet |

An IPv4-mapped IPv6 address (`::ffff:10.1.2.3`) is read as its IPv4 address. The documentation ranges the
synthetic case uses (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`) are public here, as real case addresses would be.
The ticket's rules are the Host, Entra Account, App, Tenant, private-IP and public-IP rows; the others are
decisions taken here so that every node has a zone: an on-prem logon account is on-prem, a Device is in the cloud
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

**Host Scope Role overrides.** A row's `Role` is read as words (ASCII letters and digits, case-folded, so
`Firewall (SSL-VPN)` is `firewall`, `ssl`, `vpn`):

- a perimeter word (`firewall`, `vpn`, `router`, `proxy`, `gateway`) puts its nodes **on-prem**: an appliance's
  public address is the client's own;
- a cloud word (`cloud`, `azure`, `aws`, `gcp`, `m365`, `o365`, `entra`, `saas`) puts them in the **cloud**, with
  no tenant; a cloud word wins over a perimeter word (`Azure VPN gateway` is cloud);
- any other Role (`Workstation`, `Domain controller`, `File server`) overrides nothing.

"Its nodes" are the row's Host node and every IP node whose address is one listed in its `IP Address` column
(`;`-separated, compared as addresses, below). When two rows name one node, the first row wins. An overridden
node's zone has rule `role`, the row, host and Role (`scope`), and the zone and rule the fixed rules alone give
(`instead_of`), so its panel can say why it is where it is. In the example, `FW01` (`Firewall (SSL-VPN)`) lists
`198.51.100.20`, the office's internet egress, which the rules alone put on the internet; the override moves it
on-prem.

## IOC badges

`IOC_List.csv` needs the columns `Type`, `Indicator`, `Context` and `Confidence` (`Action` is read when present).
An entry whose `Type` (ASCII case aside) is:

- `IPv4` or `IPv6` badges the IP node with the same address;
- `Account` badges the Account whose label or any merged name is the indicator;
- `Device` badges the Device whose name or device ID is the indicator, and the Host with that name (a Device may
  also be a Host). The IOC List's usual types don't include `Device`, but it is read when a row uses it.

Every other type (Domain, URL, hashes, file names, ...) is **not drawn**, and counted in the report by type. An
entry of a drawn type that matches no node is reported as `no matching node`, and one with no indicator as
`no indicator` (also counted as skipped). The report, `casemap.json`'s `lists.ioc_list.not_drawn` and the viewer's
case details all list them.

**Matching is exact**, with two stated exceptions:

- **IP addresses compare as addresses**, so IPv6 letter case and zero compression don't matter (`2001:DB8::0:1` is
  `2001:db8::1`). No ranges, ports or defanged forms: `203.0.113.0/24`, `203.0.113.45:3389` and `203.0.113[.]45`
  match nothing (the IOC List's Indicator is the value as seen; only the copy that leaves the team is defanged).
  A value that isn't an address (`203.0.113.045`, with a leading zero) must be equal as written.
- **Names compare with ASCII letters case-folded**, nothing else changed: `JSMITH@EXAMPLE.COM` matches
  `jsmith@example.com` and `corp\JSMITH` matches `CORP\jsmith`, as Windows and Entra treat those names, and as the
  UPN merge rule does. Non-ASCII letters are compared as written (`CORP\JÖRG` doesn't match `CORP\jörg`), and a bare
  `jsmith` doesn't match `CORP\jsmith`.

A badge (`iocs` on the node) is the row's Type, Indicator, Context, Confidence and Action, its row number, and the
node value it matched (`matches`). One row can badge several nodes; one node can carry several rows, as the
merged jsmith does in the example (his Entra and domain names are both listed).

## In the viewer

- **Zones** are rooms, drawn behind the type groups as neutral outlined boxes with a heading: Internet, one Cloud
  box per tenant, On-prem, left to right (where an intrusion comes from, the cloud it reaches, the estate behind
  it). Each type group sits inside its zone, so a type can appear in more than one zone (on-prem and public IPs).
  Zones carry no hue: on the map, hue means a node's type or an edge's result.
- **An IOC badge** is a small neutral `IOC` tag with a target glyph on the card's bottom row, before the Analyst
  merge marker; zoomed out, it is the glyph alone. Its tooltip lists each row's Context and Confidence. Clicking
  the card opens its panel with the IOC List rows first: Context, Confidence, Action and the indicator, each cited
  to its `IOC_List.csv` row with copy.
- **Every node's panel** says its zone and why: the rule in words, the Tenant box and how it was found, or for an
  override, the Host Scope row and Role that set it and the zone the rules alone give, cited to the row.
- **A Host Scope host's panel** shows its row's non-empty fields as written, cited to the row.
- **Coverage** is on that host's card in a few words (not collected, doesn't cover, cleared, still in), so a
  host with no lines is not read as clean. The panel's Coverage section lists those columns as written,
  blanks included, says the judgment in words, and cites the same row. The Coverage toggle, off until it is
  turned on, tints each host by `completeness` and the legend names the tints. A collapsed group counts the
  members that have a mark (for example "1 not collected") and is not tinted itself. The toggle is kept in the
  link as `cov`.
