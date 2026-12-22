# Merges: when several names are one Account

A **Merge** draws several names for one identity as a single Account. CaseMAP merges only when the evidence makes it
certain (an automatic merge) or the analyst says so in the case's aliases file (an **Analyst merge**). It never
guesses that `CORP\jsmith` and `jsmith@example.com` are the same person. The code is `casemap/merge.py`.

## Automatic merges

Two Accounts merge automatically on either rule:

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

Where the names come from:

- **Entra adapter:** a user sign-in's `userPrincipalName` is a UPN, and its `userId` is the object ID. A service
  principal's name is never treated as a UPN. Graph documents `userPrincipalName` as always lower case; the rule
  doesn't rely on that, since exports and other tools don't always keep it.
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
  into the group.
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
- `joined` lists every way that name was joined: `{"by": "automatic", "rule": "upn"}`,
  `{"by": "automatic", "rule": "object-id", "value": "<userId as written>"}`, or
  `{"by": "analyst", "group": ..., "cite": {"file": "Work/casemap/aliases.csv", "row": N}}`. The cite's file is
  the aliases file the builder read, relative to the case root (not `Parsed`, since the file isn't evidence), and
  its row counts from 1 after the header.
- A node is an Analyst merge when any of its names joined by an aliases row; otherwise it's automatic.

Edges re-point to the merged node with their citations and occurrences unchanged. Edges that come to share
`(from, to, kind, result, layer)` become one edge, as any rows do.

The top-level `merges` object records the aliases file read (`aliases`: its path and row count, absent when the
case has none) and `skipped`, each row that joined nothing.

A separate check, run on every change, holds this to the evidence: every member's name is in a
source its adapter read, every automatic join has another member the rule really matches (and the `userId` is in a
record with that name), every Analyst merge cites a real aliases row with that group and name, one group makes one
node, and no node or edge still uses an id that was merged away.

## In the viewer

Click a merged Account's card: its panel says "Analyst merge of N names" or "Automatic merge of N names" and
lists every name it holds, where each was seen (Master Timeline, Entra sign-in logs) and how it was joined
(same UPN, same object ID with the ID, or Analyst merge). An Analyst merge's aliases.csv rows show as citations,
with expand and copy like an edge's. An Analyst-merged card carries a small link marker ("Analyst merge: asserted
in aliases.csv, not by the evidence"); an automatic merge carries none. Search finds an Account by any of its
names.
