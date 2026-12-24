# Merges: when several names are one Account

A **Merge** draws several names for one identity as a single Account. CaseMAP merges only when the evidence makes it
certain (an automatic merge) or the analyst says so in the case's aliases file (an **Analyst merge**). It never
guesses that `CORP\jsmith` and `jsmith@example.com` are the same person. Account naming is shared by the
timeline, Findings Tracker and IOC List in `casemap/names.py`; `casemap/merge.py` records the joins.

## Automatic merges

Two Accounts merge automatically on these rules:

- **`upn`: the same UPN.** Two names are the same UPN when both are UPN-shaped and they're equal once ASCII letters
  `A`-`Z` are lowered. Nothing else is changed before comparing: no dots, spaces or other characters are removed or
  added, and non-ASCII letters are compared as written (`JÖRG@example.com` and `jörg@example.com` don't merge).
  A name is UPN-shaped when:
  - it has exactly one `@`, with something on both sides;
  - it has no whitespace, `\` or `/` anywhere;
  - its domain is two or more dot-separated labels, none empty. So `jsmith@example.com.` (a trailing dot),
    `jsmith@.example.com`, `jsmith@example..com` and `jsmith@example` are not UPNs, and merge with nothing
    automatically.
- **`object-id`: the same Entra object ID.** A sign-in's `userId`, when it's a GUID, compared case-insensitively.
  This joins an account renamed during the case (`jsmith@` became `john.smith@`, same `userId`).
- **`windows-account`: the same timeline Windows account.** `DOMAIN\name` compares with ASCII `A`–`Z` lowered,
  keeping the domain and account components intact. `CORP\SA` and `corp\sa` are one domain account across hosts;
  neither joins bare `sa`, another domain's `sa`, nor a UPN. Unicode is unchanged: `straße` and `strasse`, and
  `JÖRG` and `jörg`, remain different accounts. Full Unicode case folding can join distinct names, so it is not used.

## Accounts on one Host

These names are local to a Host. Identical names on two hosts make two cards; a shared spelling does not
establish a connection between those hosts.

| Evidence name | Scope and reason |
| --- | --- |
| `NT AUTHORITY\*`, `NT SERVICE\*`, `IIS APPPOOL\*` | The row's Host: Windows built-ins, virtual services and application pools run locally. |
| `IUSR`, `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE` | The row's Host. These unmistakable bare built-ins also match their `NT AUTHORITY\` forms on that Host. |
| `LocalSystem`, `LocalService`, `NetworkService` | The row's Host. Windows' own second spellings of `SYSTEM`, `LOCAL SERVICE` and `NETWORK SERVICE`: they match them there, `NT AUTHORITY\LocalService` and `NT AUTHORITY\NetworkService` included. |
| `ANONYMOUS LOGON` | The row's Host; matches `NT AUTHORITY\ANONYMOUS LOGON` there. See "An anonymous logon" below. |
| `Window Manager\*`, `Font Driver Host\*`, and bare `DWM-n` and `UMFD-n` (`n` all digits) | The row's Host: accounts Windows makes for its own desktop and font processes, one per session. `DWM-1` matches `Window Manager\DWM-1` there and `UMFD-0` matches `Font Driver Host\UMFD-0`. `DWM-1` and `DWM-2` stay two accounts. |
| `BUILTIN\*` | The row's Host: each computer has its own `BUILTIN` domain. |
| `.\user` | The row's own Host: `.` is how Windows writes "this computer". It joins that Host's `HOSTNAME\user`, and nothing on another Host. |
| `DefaultAppPool` | The row's Host; matches `IIS APPPOOL\DefaultAppPool` there. |
| `sa`, `dbo` | The row's Host. SQL's administrator and database owner are local to an instance or database. Host is the available boundary; separate instances/databases on one host remain indistinguishable without more evidence. |
| `HOSTNAME\user` | That named Host, when its full name is known from timeline Host/Source Host or Host Scope. It is an explicit local account, even when the row's destination is another host. No short-name/FQDN inference is made. |
| `localhost\user` | The row's own Host. Its Windows comparison key is that Host's `HOSTNAME\user`, so equivalent evidence spellings join there. Loopback addresses in the prefix follow the same rule. Loopback values never become known Host names. |

When something says where that Host runs, its Accounts are drawn in the same box
(`zones-and-iocs.md`, "An Account sits with its Host").

This is a fixed list, not a service-name heuristic. Bare `MSSQLSERVER`, `administrator`, `svc_web` and other
unknown names compare exactly, including case, and never acquire a prefix or merge with a domain name automatically. `CORP\sa` is a domain
account, because `CORP` is not a built-in namespace or a known Host.

**Bare `Administrator` and `Guest` are not on the list.** Every computer has a local one and every domain has its own,
and the bare name doesn't say which. So each is still one card for the whole case, under the exact-name rule, and that card can
join Hosts whose accounts are not the same. A timeline whose User keeps the domain part (a 4624's Account Domain is the
computer's name for a local account) doesn't have this gap: `SQL01\Administrator` is SQL01's.

**An anonymous logon** still shows where it came from. The row is the Host's own record of a session made there with no
name or password, so the Account is that Host's, and its source is the IP or Host the row names: `WS01` → `ANONYMOUS LOGON`
on `SQL01` → `SQL01`. A path can follow that logon from `WS01` to `SQL01`. The account can't carry it on to a third
Host that also recorded an anonymous logon, because that is another card.

**On a domain controller** `.\Administrator` means the domain's account, which stands in for a local one. The map keeps it on
that Host and doesn't join it to `CORP\Administrator`; an aliases row can.

Where Microsoft documents these: [well-known SIDs](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
(Anonymous Logon, System, LocalService, NetworkService, IUSR, the `Builtin` domain, and an Administrator and a Guest on
every computer and every domain),
[event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
(recorded on the computer that was accessed; `NT AUTHORITY` is `ANONYMOUS LOGON`'s domain),
[LocalSystem](https://learn.microsoft.com/en-us/windows/win32/services/localsystem-account),
[LocalService](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) and
[`.\UserName`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicea). It says the font
driver host runs [per session under an account the system makes](https://techcommunity.microsoft.com/blog/microsoft-security-baselines/dropping-the-untrusted-font-blocking-setting/701068),
and lists [`Window Manager\Window Manager Group`](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-special-identities-groups).
No Microsoft reference page was found for the names `DWM-n` and `UMFD-n` themselves; that each computer has its own is
inferred from those two.

## One card per IP address

Sources write one IPv6 address many ways: `2001:DB8::1`, `2001:db8::1`, `2001:db8:0:0:0:0:0:1`. Each address is one IP
card, whichever source named it: a timeline logon, remote execution or contact row, or a sign-in record. An IOC List entry
or a Host Scope address reaches that card however it's spelled (`zones-and-iocs.md`). The rules are in
`casemap/addresses.py`:

- **Equal addresses are one card.** Letter case, leading zeros in an IPv6 part and `::` make no difference.
- **An IPv4-mapped IPv6 address is its IPv4 one.** `::ffff:192.0.2.1` and `::ffff:c000:201` are `192.0.2.1`: a server
  listening on both writes an IPv4 client that way.
- **A zone id keeps an IPv6 address apart.** `fe80::1%12` joins only the same address with the same zone id, exactly as
  written, never `fe80::1` or `fe80::1%13`. The id is a network interface's number or name on the machine that wrote the
  row, so two of them can be two machines. IPv4 has no zone ids, so one on a mapped address is dropped.
- **Text that isn't an address is never guessed at.** `192.0.2.01` (the leading zero can mean octal), an address with a
  port, a range or defanged writing joins only the same text.

As before, one address without a zone id is one card for the whole case. A private or link-local address (`10.0.0.5`,
`fe80::1`) that two networks both use is one card, and the evidence doesn't say whether it's one machine.

The node's `id` is `ip:` and the address in its standard form (RFC 5952: lower case, the longest run of zeros as `::`),
so it's the same in every build. Its `label` is a spelling the evidence uses: the standard form when some row has it, else
the shortest, then the first in text order. File and row order never matter. When the drawn rows write the address
more than one way, `spellings` lists every way with its rows: `timeline` for the Master Timeline's row numbers, `signins`
for the sign-in records by file. Evidence text is never changed: rows, contents and IOC entries keep what was written.

What follows from one card:

- Its lines, counts, first and last times, attack paths and hops are those of all its rows. Each row still counts once.
- Copies of a sign-in that spell the address differently are one sign-in (`entra-signins.md`, "Overlapping exports").
- Its network is worked out from all its sign-ins. If they give two ASNs, it's in neither's group.
- A saved link to a spelling the evidence uses still finds the card. A link that names a line may not, as line ids can
  shift in a rebuild.

### An address in Source Host

Logs often put a client's address where its name would go. **An address in Source Host is that IP**, on every kind of
row: a logon, a remote execution and contact. So a row with `203.0.113.7` in Source Host and another with it in Source
IP start at one card, not at a Host and an IP for one address.

The one exception: **when the case itself has a host with exactly that name, the Source Host is that Host.** A Host is a
name, and an address in the Host column is still that Host. The case has such a host when:

- some timeline row's Host column is that name, whether or not the row can be drawn; or
- some Host Scope row's Host column is, unless the row describes a Tenant.

The names compare as host names do everywhere: as written, ASCII letter case aside. They don't compare as addresses, so
with a host called `2001:db8::5`, a Source Host of `2001:DB8::5` is that Host and one of `2001:db8:0::5` is the IP. Every
row's Host and the whole Host Scope are read before any row is drawn, so row order never matters.

The rest is unchanged:

- Source Host still wins over Source IP. A row with an address in both starts at the Source Host's.
- `localhost` and a loopback address (`127.0.0.0/8`, `::1`) still mean the row's own Host ("A real Source Host
  wins", below).
- Text that isn't an address (`203.0.113.7:3389`, `192.0.2.01`, `203.0.113[.]7`, a range) is still a host's name.
- The row stays cited as written, and the card is labelled with the address as the evidence wrote it.

What the card is, being an IP and not a Host:

| | An address in Source Host, drawn as its IP |
|---|---|
| Zone | From the address rules (`zones-and-iocs.md`): `private-ip`, `local-ip` or `public-ip`, or a Host Scope row's when that row lists the address. It isn't in the internal network just for being a source. |
| IOC badge | An IOC List `IPv4` or `IPv6` entry with that address badges it. |
| Coverage | None. Coverage is read from a Host Scope row, and only a Host has one. |
| Compromise state and dwell | None. Only a Host or an Account has them, so the row gives its state to its own Host and its Account, and to no source. |
| Hops | A logon's hop starts at the IP, as one from a Source IP does. |
| Attack path and blast radius | A step starts at the IP and follows the logon or the remote execution, as from a Source IP. Contact is still no movement. |

**Maps from before.** The check holds each map to its own rules.

| `address_rules` | What differs |
|---|---|
| `2` | This page. |
| `1` | An address in the Source Host of a logon or a remote execution was a Host, beside the IP card of the same address. Contact read one as an IP even when a host of the case had that name, and read an address in either column as an IP even when it was the name of the row's own Host. A saved link to such a Host's card finds nothing in a rebuilt map: the card is now the IP's. |
| absent | Also, an IP card was drawn for each spelling a logon or a sign-in used, its id was `ip:` and that spelling, and a mapped address was joined to its IPv4 one only by contact. |

## Evidence lookup

Timeline User splits on `;`. Spaces around each name, empty parts and repeated names are ignored.
Each logon account gets its own pair of edges and Hop, citing the same row. Labels keep the evidence spelling.
A row counts once per Account, however its cell spells it: `CORP\a; corp\A` is one logon, and so is
`CORP\jsmith; jsmith@example.com` when an alias joins the two. The Hop's label still lists each spelling.
A row without a source is no connection. When it names its account it is that account's activity on the Host
(`docs/reference.md`), which can put the account on the map by the same rules as a logon, and counts once per Account in
the same way.

Listed activity and compromise state use the same identity as a logon with that User and Host.
The builder looks up that identity directly, then follows its actual merges to the current card.
Bare names compare exactly, including case. Windows names, valid UPNs and the fixed built-ins ignore
ASCII case under the rules above. A name is never shortened to its part after `\` or before `@`.
Other names on the map cannot change the answer.

An Entra user is reached through a valid UPN or an explicit alias merge with a drawn timeline account.
An Entra service principal is reached only through an explicit alias merge with a drawn timeline account.
Equal display text alone does neither. For example, an Entra user called `administrator` does not receive
a failed logon with no source for `administrator` on WS01. Nothing drew that timeline identity, so it stays unmatched.
A valid UPN can reach an Entra user even when no timeline logon drew it.

A User of only `-` names nobody, so it is never looked up and makes no card (`docs/reference.md`, "Contact").

One matched account is stored as `rows[].account`; several use `rows[].accounts`.
Unmatched names appear in `account_lookups.unmatched`, with the timeline row, User, Host and reason
`account not drawn`. Their rows remain drawn or listed. They do not increase **rows skipped**.
The report and case details show them separately. No account receives their compromise activity.

## Analyst lookup

Aliases, Account IOCs and tracker Accounts ask which drawn names fit an analyst's text.
They have different rules:

| Input | Comparison | Several fitting cards |
| --- | --- | --- |
| Aliases `Name` | Exact evidence spelling, including case. | Every fitting timeline and Entra account joins the group. This is the analyst's assertion. |
| Account IOC | Ignore ASCII case for every name, including bare and service principal names. Fixed local equivalents also fit. | Badge every fitting card. A badge does not merge accounts or credit activity. |
| Tracker `Accounts` | Exact bare and service principal names. Ignore ASCII case for valid UPNs, Windows names and fixed local equivalents. | Skip as **account name on several nodes** if any matched name is nonlocal. Several local accounts can get separate footprints with host context. |

Non-ASCII letters always stay as written. A card's unrelated local aliases do not make a nonlocal
name into a local pattern.

Try the **whole written name first**. Only if it names no account is a trailing ` (host)` read as
host context. Only if that also finds no name do tracker and IOC cells split on `;`.
Thus `Backup App (prod)` keeps its name and `Sync; Prod` keeps its badge and footprint.
Aliases have one name per row and do not split on `;`. Timeline User never reads host annotations.

Host annotations work for any account. `CORP\svc_web (SQL01)` and `alice (WS01)` match their names.
The host selects a local account; it does not restrict a domain, bare or UPN account the evidence drew. Host text
ignores ASCII case. The tracker has one more rule for cloud accounts, below.
An explicit `HOSTNAME\user` selects its named host. Otherwise a local tracker name uses the finding's
semicolon-separated Hosts column. With no host context, it says **account host missing**.
An unqualified IOC or alias can name local accounts on every host. Only the alias joins them.

A **footprint** is the map's record that a finding's Accounts column names an account's card (`views.ready` in
`casemap.json`). The story's map gives that account a card of its own. It was also a ready-made view to pick in the
panel; the viewer offers none now.

**A footprint says which account the finding means, so the tracker claims the least:**
- **A cloud account that only shares a local name is never picked.** With `sa` drawn on SQL02 and a service principal
  called `sa`, a finding with Accounts `sa` and Hosts `SQL01` means SQL01's `sa`, which the map doesn't show. It gets no
  footprint and says **only a cloud account has the name**. This covers every service principal, and an Entra user
  whose name isn't a valid UPN. A valid UPN is the account's own name, so it is found whatever host is given.

  | What gives the host | A cloud account is refused when |
  | --- | --- |
  | The name itself: ` (host)` or `HOSTNAME\` | Always. |
  | Only the Hosts column | The name could be a local account: it is always local (`sa`, `SYSTEM`, `.\user`), or the timeline's User column has the same name on any row, drawn or not. |
  | Nothing | The name is always local. |

- **Otherwise the exact name picks it.** A finding often lists a host beside the application used from it. `Backup App`
  with Hosts `SQL01` gets the service principal's footprint, unless a timeline row's User is `Backup App` too.
  Names compare as in the table above, so `SQL02\Backup App` in the timeline is a different name.
- **A local name with no host gets no footprint, even when only one card fits.** The map shows only the accounts
  that cited rows drew. One `sa` card, on SQL01, doesn't mean the finding is about SQL01: it can be about SQL02's `sa`,
  which no cited row drew. Two hosts' cards joined by an alias don't settle it either. Fill in Hosts, or write `sa (SQL01)`.

**`.\user` written by the analyst** has no row, so nothing says which computer `.` is. It is never guessed:
- **Tracker:** it needs a host, from `.\user (SQL01)` or the Hosts column, and then finds that Host's account however the
  evidence spelt it (`SQL01\user` too). Without one it says **account host missing**.
- **IOC List:** it badges the local account of that name on every Host, or with `(SQL01)` on that one. It never badges
  bare `user` or `CORP\user`.
- **Aliases:** it is the exact spelling, as every alias is, so it names each Host's card whose evidence says `.\user`,
  and joins them. Write `.\user (SQL01)` for one Host's.

A real Source Host wins over Source IP. If Source Host is blank or loopback (`localhost`, ASCII case
aside, `127.0.0.0/8`, `::1`, or equivalent address notation), a real Source IP wins. Only when neither
field names a remote source does a loopback mean the row's own Host; it never makes a shared loopback
card. With both fields blank the row is no connection. Logons and remote execution use the same
precedence. IPv4-mapped loopback addresses are treated as their IPv4 forms. A Source Host that holds any other
address is that IP ("An address in Source Host", above).

Where the names come from:

- **Entra adapter:** a user sign-in supplies `userPrincipalName` and `userId`. Only a valid UPN gets a
  UPN comparison key. Other user names stay as written. A service principal's name is never a UPN key.
- **Timeline adapter:** a logon's `User` is a UPN when it is UPN-shaped (Windows writes a UPN logon as
  `name@domain`). `CORP\jsmith` (a domain account) and `jsmith` (a SAM account name) never are, so they never merge
  automatically with `jsmith@example.com`.

Adapters trim surrounding whitespace from every value before drawing it (as they always have), so
` jsmith@example.com ` in the timeline is the name `jsmith@example.com`. Whitespace inside a name makes it not a UPN.

Known limit: the same UPN with two different object IDs (a user deleted and re-created with the same name) is one
Account, because the rule is the UPN; the Entra adapter already drew one node per UPN as written before merges
existed.

## Analyst merges: the aliases file

The analyst writes **`{CASE}\Work\casemap\aliases.csv`**. It sits in `Work\casemap\`, beside the map it shapes,
and not in:

- **`Parsed\`**, because it isn't evidence. It's the analyst's assertion, and the map draws it as the analyst's.
  Everything in `Parsed` is tool output that edges cite.
- **`Work\deliverables\`**, because that folder holds the case outputs in their fixed formats, the ones that are
  shared with the team.

The builder rewrites only `casemap.json` and `casemap.html` in that folder, so the file survives every rebuild.
That is where the builder suggests it, beside its output (`--out`, when given). It finds one kept anywhere else in
the case by its header, like any other input (`docs/inputs.md`), and an inputs manifest can name it.

The format is the case outputs' own: CSV, UTF-8 with BOM, comma-separated, quoted where a field holds a comma, quote
or line break. One row per name:

| Column | Required | What it holds |
|---|---|---|
| `Group` | yes | Any text that names one identity, for example `John Smith`. Rows with the same `Group` (as written, case-sensitive) are joined into one Account. |
| `Name` | yes | A name exactly as the evidence writes it, for example `CORP\jsmith` or `jsmith@example.com`. |
| `Note` | no | Why the analyst says so (an HR roster, the client's word). Not drawn; it stays in the file beside the row that's cited. |

```
Group,Name,Note
John Smith,CORP\jsmith,"Domain account; the client's HR roster gives John Smith both accounts"
John Smith,jsmith@example.com,Entra account (synced from CORP)
```

Columns may come in any order. A missing `Group` or `Name` column, any other column, or a repeated one stops the
build with a `casemap:` error naming the file, so a typo (`Notes`) can't be silently ignored.

How the rows are used:

- A `Name` is matched exactly, as written, against the names of the Accounts drawn. `CORP\JSmith` in the file does
  not match `CORP\jsmith` in the evidence. A name held by an automatically merged Account brings that whole Account
  into the group. If timeline and Entra accounts share the spelling, all join the group.
- An unqualified built-in name in an alias row names **every Host with that exact evidence spelling**.
  Joining those cards is an explicit Analyst merge, marked and cited as such; the analyst can assert a
  cross-host identity that the builder cannot infer. Use `IUSR (SQL01)` to select just SQL01's account.
  Host annotations compare ASCII case-insensitively; the account spelling still matches exactly.
  They also work on domain, UPN and other nonlocal names, where the name alone identifies the account.
  A whole written name always wins over annotation syntax, and evidence labels are never rewritten.
- A row whose `Name` is in no evidence is **not drawn**. It's reported: listed in `casemap.json` under
  `merges.skipped` with its row and the reason `not in the evidence`, counted under
  `skipped.by_reason["aliases: not in the evidence"]`, and printed in the builder's report. A row with no `Name` or
  no `Group` is reported the same way (`no name`, `no group`). A blank row is ignored but still counted, so row
  numbers match the file's records, as every citation counts them.
- A group that joins only one Account (its other names aren't in the evidence, or the evidence already merged them)
  adds no Analyst merge.
- **Conflicting rows stop the build.** One name in two groups, or two names in different groups that the evidence
  already makes one Account, is a `casemap:` error naming both rows. The analyst fixes the file and re-runs.

## In casemap.json

A merged node is an ordinary Account node with a `members` list. Its `id` and `label` are those of the name the
evidence shows first (its earliest edge time; ties go to the smaller id), so the id is deterministic and the label
is a value a tool wrote. Each member is one name as one adapter saw it:

```json
{"id": "account:entra-user:jsmith@example.com", "type": "Account", "label": "jsmith@example.com",
 "members": [
   {"id": "account:CORP\\jsmith", "name": "CORP\\jsmith", "adapter": "timeline",
    "joined": [{"by": "analyst", "group": "John Smith", "cite": {"file": "Work/casemap/aliases.csv", "row": 1}}]},
   {"id": "account:entra-user:jsmith@example.com", "name": "jsmith@example.com", "adapter": "entra",
    "joined": [{"by": "analyst", "group": "John Smith", "cite": {"file": "Work/casemap/aliases.csv", "row": 2}}]}]}
```

- `id` is the node id the name would have had unmerged; only the merged node's own id is still a node.
- Ordinary timeline accounts keep their `account:<written name>` ids from 0.2, including explicit
  `HOSTNAME\user` accounts whose ids already contain their Host. Local built-ins use
  `account-local:<ASCII-lowered, percent-encoded host>:<percent-encoded written name>`; this separate prefix
  cannot collide with an ordinary name. `account_hosts` lists the local Hosts on the card, and each local
  merge member has `host`. Only an explicit Analyst merge can combine local names from different Hosts.
- Saved links selecting, focusing or querying an ordinary account follow its former
  member id after a merge. A link to an account's footprint view, from when the viewer had those, opens the story.
  Old links to a built-in's formerly global id are stale: choosing one of its new
  Hosts would be a guess. Recreate those links for the intended Host.
- `name_rules` says which rules the map was built by ("Maps from before", below).
- `joined` lists every way that name was joined: `{"by": "automatic", "rule": "upn"}`,
  `{"by": "automatic", "rule": "windows-account"}`,
  `{"by": "automatic", "rule": "object-id", "value": "<userId as written>"}`, or
  `{"by": "analyst", "group": ..., "cite": {"file": "Work/casemap/aliases.csv", "row": N}}`. The cite's file is
  the aliases file the builder read, relative to the case root (not `Parsed`, since the file isn't evidence), and
  its row counts from 1 after the header.
- A node is an Analyst merge when any of its names joined by an aliases row; otherwise it's automatic.

Edges re-point to the merged node with their citations and occurrences unchanged. Edges that come to share
`(from, to, kind, result, layer)` become one edge, as any rows do.

The top-level `merges` object records the aliases file read (`aliases`: its path and row count, absent when the
case has none) and `skipped`, each row that joined nothing.

An IP's `spellings` are in "One card per IP address", above.

A separate check, run on every change, holds this to the evidence: every member's name is in a
source its adapter read, every automatic join has another member the rule really matches (and the `userId` is in a
record with that name), every Analyst merge cites a real aliases row with that group and name, one group makes one
node, and no node or edge still uses an id that was merged away. Each timeline name's id and Host are worked out again
from the rules above, so one card for two Hosts' `sa`, or a card that names the wrong Host, fails. So is each IP card's
address, label and spellings, so a map that splits one address or joins two fails.

**Maps from before.** The check holds each map to the rules it was built by. Older maps still open; rebuild one to use
these rules.

| `name_rules` | What differs |
|---|---|
| `3` | This page. |
| `2` | A footprint could be a cloud account that only shared the name, when the finding meant an on-host account. |
| absent | `ANONYMOUS LOGON` without its prefix, `DWM-n`, `UMFD-n`, `Window Manager\*`, `Font Driver Host\*`, `BUILTIN\*`, `LocalSystem`, `LocalService`, `NetworkService` and `.\user` were each one Account for every Host, and `NT AUTHORITY\LocalService` didn't match `LOCAL SERVICE`. What the first five and `.\user` did on a Host with no source was only listed. |

## In the viewer

Click a merged Account's card: its panel says "Analyst merge of N names" or "Automatic merge of N names" and
lists every name it holds, where each was seen (Master Timeline, Entra sign-in logs) and how it was joined
(same Windows account, same UPN, same object ID with the ID, or Analyst merge). Local cards, tooltips and
panels say which Host they are on, even when several cards have the same label. Each local merged name
also lists its Host. An Analyst merge's aliases.csv rows show as citations,
with expand and copy like an edge's. An Analyst-merged card carries a small link marker ("Analyst merge: asserted
in aliases.csv, not by the evidence"); an automatic merge carries none. Search finds an Account by any of its
names.

An IP whose rows write its address more than one way lists each way under **Written**, with its rows. A timeline row number
opens that row. Search finds the card by any of them.
