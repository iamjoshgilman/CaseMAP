# CaseMAP reference: the builder and the viewer

This is how CaseMAP reads a case folder, what it draws, and what each of the viewer's controls does. The README
is the short version; each section here points at the page or module that holds the full rule.

## Running the builder

Point the builder at the case root (Python 3.9 or later, standard library only):

```
python -I casemap/casemap.py --case "<CASE>"
```

It finds what it needs by what each file is, not where it is (`docs/inputs.md`): the Master Timeline (the Story
layer) and the case's other lists by their columns, and Entra sign-in logs (JSON or JSON Lines) by their shape (the
Environment layer; see `docs/entra-signins.md`), wherever the case keeps them. It prints which file it took for
each and why; `--timeline` and the other flags, or a `casemap.inputs.json` manifest, settle anything it can't. It
writes `casemap.json` (the map as data, format `casemap/1`) and `casemap.html`, one offline file, to
`<CASE>\Work\casemap\` (or `<CASE>\casemap\` when the case has no `Work` folder, or `--out`). It prints what it drew and what it skipped, and why. Try it on `examples/hybrid-intrusion`,
a synthetic case.

## Merges

Accounts merge only when the evidence makes it certain (the same UPN, ASCII case aside, or the same Entra object
ID) or the analyst joins names in an aliases file, by default `<CASE>\Work\casemap\aliases.csv` (an Analyst merge,
drawn as the analyst's).
The rules and the file's format are in `docs/merges.md`.

## Host Scope, zones and IOC badges

The case's own lists join the map: every host in the Host Scope (`Host_Scope.csv` by convention) is a node, edges or
not, with its row; every node sits in a zone (on-prem, cloud with one box per Tenant, or internet) by fixed rules
that a Host Scope `Role` such as a firewall or VPN can override; and IPv4, IPv6, Account and Device entries in
`IOC_List.csv` badge the nodes they match, cited to their rows. The same Host Scope row says how far that host's
logs cover the timeline: the card says when the host was not collected, its logs don't cover the case window, a
log was cleared, or something is still in, and the Coverage toggle tints the hosts. The rules, including exactly
how a span is read and how values match, are in `docs/zones-and-iocs.md`.

## Timeline rows: connections and listed rows

From the timeline, a row with a Source Host or Source IP is a connection: a logon is two edges (Source → Account →
Host), and a remote execution is one (Source → Host). A row is a remote execution when its Artifact names the
channel and its Event ID is the event: `System 7045` and `Security 4697` (a service installed, as PsExec does),
`Security 4698` and `TaskScheduler 106` (a scheduled task), `WinRM 91`, and `WMI-Activity 5857`, `5860` and `5861`
(`REMOTE_EXEC` in `casemap/casemap.py`). A row with no source isn't a connection (a process run, a file drop, a
remote execution that doesn't say from where): it is no edge, and is listed in time order, with its citations, on
its Host's panel and its Account's.

## Compromise state and dwell

Each Host and Account carries a case-wide `compromise` assessment: touched, suspected, clean or unknown. Its card
shows a quiet state mark and dwell; its panel shows each source's First Seen, Last Seen and dwell in UTC with
citations. Filters never change this assessment. Dwell is the interval between observed attacker activities,
not proof of continuous access. A single instant has dwell 0s; missing, invalid or reversed dates have no dwell.

Host Scope's optional `Status`, `First Seen (UTC)` and `Last Seen (UTC)` columns supply one assessment. Status
`touched`, `suspected` and `clean` are recognized, as is `not seen` (shown as clean with that original Status).
`not collected`, missing and unrecognized statuses remain unknown. Status matching ignores surrounding whitespace
and case. Clean is an analyst assessment, never inferred from the absence of activity.

The other source is the analyst's Master Timeline (the Story), only its cited, usable rows drawn or listed on
the map, excluding failed logons (Event ID 4625). Bulk Environment sign-ins never establish compromise. A row
contributes to its target Host, its named Source Host, and its User's Account when that Account exists on the map,
after merges. `Confidence` confirmed (case aside) makes a node touched; other confidence values make it suspected.
Each timeline endpoint keeps all tied timeline rows and their evidence citations; its state cites the earliest
confirmed row, or the earliest activity when none is confirmed.

In `casemap.json`, each assessment's `sources` keeps Host Scope and timeline intervals separately, each with its
own `dwell_seconds` when valid. `disagreements` flags unequal usable first or last times and unequal known states.
The panel explicitly says **Sources differ** and shows both. The card says **Dwell differs** when times disagree.
The combined state is touched before suspected before clean before unknown, with any source disagreement still
flagged. Dates are never silently combined or replaced. Original Host Scope values remain in `scope.fields`.

The earliest usable First Seen among touched or suspected Host sources marks the **Patient-zero candidate**.
All Hosts tied at that time remain candidates; Accounts never receive this mark. It is a candidate based on
available evidence, not a claim that the original entry point is known. Without a usable Host First Seen there
is no candidate.

## Cited rows, carried in the map

The map also carries the values of the rows it cites, read from the cited files as they hold them, so clicking a
citation's row button shows the evidence row itself, offline. It keeps it bounded: Story citations first, at most
20 per edge, 16 KiB a row and 8 MiB in all (`casemap/contents.py`); the builder reports how many it left out and
why, and the viewer says so beside those citations. A JSON record's values are carried as the file's text, so a
number such as 9007199254740993 or 1.0 shows as written. A file whose real path, links followed, leads out of
the case root is never read, by the map or by the checks, and a citation that names two files is reported, not
guessed.

## Time range

In the viewer, the Time (UTC) controls narrow the map to a time range: edges with no row in it are hidden, and
the rest show their count and first and last times within it. Play (or Space) steps through the case's times
(its edges' and its listed rows') in order, so each edge appears at its first row.

## Story walk-through

When the case has a Findings Tracker (`Findings_Tracker.csv` by convention), the panel's Story section lists its findings in
First Seen order, and Walk through (or S) steps through them. Each step shows the finding as written and
highlights the edges its Supporting Events' timeline rows made: an event `yyyy-MM-dd HH:mm:ss <Host>` matches
the Master Timeline rows with exactly that Date/Time and Host (a host spelt in other capitals is reported, not
matched). A finding that reaches no edge is still a step, marked "not on the map"; if the time range or the
failures toggle hides a step's edges, the step says so and offers to reveal them. The card sits above the
colour key, and clear of the side panel, so Next and Back stay clickable. When the key would squeeze the
card, it folds to a one-line Key control, which the analyst can open again when Next and Back still fit.
The action row comes first, then the zoom bar, then the Key: a side panel narrows before any of them
overlap, and the Key hides before the zoom bar does. The rule in full is in
`casemap/story.py`.

## The Activity list and its filter

The panel's Activity list has a filter, **All · Story · Findings**, that changes the list and never the map. All
lists every row the map draws, following its filters and the time range. Story lists the whole Master Timeline in
the time range, a row at a time, with each row's Event as written, the rows that aren't connections included (a
process run, a scheduled task), and the rows the map skipped (an empty Evidence cell, no Host), marked
skipped with the reason and never drawn. Findings lists only the timeline rows a finding cites, each tagged with its
Finding IDs, as the case's findings timeline; a finding none of whose events is a timeline row is listed on its own,
at its First Seen. A finding the walk-through leaves out (no Supporting Events, a First Seen that isn't a time)
tags the rows its events name just the same (with its ID, or its tracker row, "row 9", when it has none), and is
listed on its own, with why, only when it names none (with no usable time, last, under No usable time); only a
withdrawn finding is never listed. The full span reaches every row and finding; a narrowed range says how many it
leaves out. A row whose edge is drawn opens that edge; any other opens its Host. Switching the filter never changes
the map: a card or line picked stays picked. The map carries the rows drawn as edges, with their Event and Detail, in
`connections`, the rows it skipped, as written with why, in `skipped_rows`, and the findings the walk-through leaves
out, with the timeline rows they name, in `story.excluded`.

## Saved views

A **saved view** is kept in the page's link: the time range, Failures, Story only, the IP filter, the search, the
focused cards, the selection, the collapsed groups, Hops, Coverage, zoom and pan, the walk-through's step and the Activity
list's filter are written into the URL fragment (`casemap.html#view=...`) as you change them, so copying the link
keeps the view and opening it restores it. The viewer saves nothing. The panel's Saved view section offers the
ready-made views the builder writes: Story only, and a footprint for each Account named in the Findings (only its
edges, over their span). A link is read as untrusted: anything in it this map doesn't have is left out, and the
panel says so. The rules are in `casemap/views.py` and `casemap/views.js`.

## Blast radius

From a card's panel, **Blast radius** lists the other cards it can reach at or after a **Start moment (UTC)**.
The moment defaults to that card's first usable attacker row in the Story, including a listed row; it does not
use Host Scope's assessment or bulk sign-ins as the first attacker row. Without one, it starts at the time range's
beginning and says so. You can enter any UTC moment, including one between the map's times or outside its span.

The search follows lines forward in time, allowing equal times; failures and interrupted sign-ins make no moves.
It uses only rows the current filters and time range show. Each card is listed at its earliest arrival, with ties going to fewer moves. One input row
or sign-in record is one move, including all its lines through an Account; the search never switches to a different
input while passing through an Account. Starting from an Account allows any of its outgoing inputs. Hops on and
off therefore reach the same cards at the same times.

The map lights the start, the reachable cards and their earliest paths, dimming the rest. A collapsed group is lit
when it contains a reachable card; the panel lists individual cards, and **Show more** continues a long list.
Choose a result to show its Path panel: the same earliest-arrival search, with the same start moment, step badges
and citations. **Back to blast radius** returns to the list. Esc clears it. Changing the moment or the map's filters
recalculates the radius; an empty result says nothing is reachable through what the map shows. Reachability is
based on the observed connections, not proof that every reachable card was compromised.

The card and exact start moment are kept in the saved view's link (`blast=`). A selected path keeps the moment
too (`path=`), along with the time range, Hops, folds and other view settings. Nothing is written to the case data.

## Big cases

A big case stays readable: IPs whose sign-in records name the same ASN (or, with none, the same country) are
drawn as one network, collapsed until clicked, and nothing is looked up online; the **Hops** toggle draws each
logon's Source → Account → Host as one Source → Host line labelled with the account, so a lateral move reads
WS01 → DC01. Zoomed out, the Environment lines between the same two rooms or groups are drawn as one summary
line that says how many lines it stands for; zoom in and each is drawn on its own. Every change is built against
a large synthetic case (about 2,000 nodes and 5,000 edges), and its build and its page are held to a budget.

## The trust rules
- No citation means no edge; click an edge to see its `file : row` citations.
- Values are shown as the tool wrote them.
- The map is built by a deterministic script, not by AI.
- Nothing is fetched: the viewer works offline, and this repo holds only synthetic data.

## The viewer's look

The viewer's look and motion are ported from floorplan (MIT); ELK (EPL-2.0) lays it out, and Inter and
JetBrains Mono (OFL) set its type, all inlined and dark only. Click a card to see its edges; double-click a group
to open or collapse it. As the window narrows, the search field shrinks first, then the filters move into one
menu beside the panel button, and the case name shortens with an ellipsis. The CaseMAP name stays whole, and
every filter stays reachable from the keyboard and in a saved view.

A line's time and outcome pill sits on a clear part of its route. When the route is too short, the pill moves
beside it, keeping its full label and staying clear of every card, including cards dimmed by a filter. The same
rule applies to account labels with Hops on and to pills revealed by a hover or selection on a large map.

## Installing on the case machine

`casemap/` is also a skill (`casemap/SKILL.md`): a case session runs the builder and relays its report. Copy the
`casemap` folder into the case machine's skills folder, beside the other DFIR skills. It needs only Python 3.9 or
later.
