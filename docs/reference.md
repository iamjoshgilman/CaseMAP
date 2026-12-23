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
each and why, then one line counting the other files that also read as that role. When no file was at the usual
place and a weaker rule decided, it also names up to three runners-up. `--list-candidates` prints every other file
instead of the count. `--timeline` and the other flags, or a `casemap.inputs.json` manifest, settle anything it can't. It
writes `casemap.json` (the map as data, format `casemap/1`) and `casemap.html`, one offline file, to
`<CASE>\Work\casemap\` (or `<CASE>\casemap\` when the case has no `Work` folder, or `--out`). It prints what it drew and what it skipped, and why. Try it on `examples/hybrid-intrusion`,
a synthetic case.

Both files are written in pieces, keeping the same JSON format, indentation and page escaping. Writing holds
bounded groups of records and the fixed viewer assets, plus the largest individual text value being encoded;
it does not hold a second copy of the whole map as JSON or HTML. The map's own nodes, edges and cited rows
still take memory.

The builder first writes and closes both complete files in a temporary folder inside the output folder, then
replaces `casemap.json` followed by `casemap.html`. This needs space for both new files alongside any previous
ones. A write or close error, a full disk, or Ctrl-C before replacement leaves both previous files intact
(or no final files on a first build), and removes the temporary folder. Each replacement is atomic, so a final
name never holds half a file. The pair cannot be replaced atomically: if JSON is replaced and the page cannot
be replaced, the new JSON and the previous page remain (or no page on a first build). Each is complete, but
they may describe different builds. The error names which files were replaced and says to rebuild before
using them together. This also applies when Windows refuses to replace a file open in another program;
close it and rebuild. Ctrl-C during replacement reports the files left in place too. These guarantees cover
normal errors and interruption, rather than durability through power loss.

Staging uses a unique `.casemap-…` folder made with ordinary directory permissions, and exclusive file
creation. New files inherit permissions from the output folder (including Windows ACLs), just as a plain
write there would. On POSIX a rebuild preserves an existing regular file's read, write and execute bits.
Replacement creates a new file identity: ownership, custom ACLs, extended attributes and special mode bits
are not copied from the previous file. Windows rebuilds inherit the output folder's ACL rather than retaining
a previous file's custom ACL. Hard links to the previous file continue to hold its previous contents.
An output name that is a symbolic link, including a dangling link, stops the build before either output is
replaced; choose regular output names instead. Do not rebuild the same output folder concurrently.

Normal failures and Ctrl-C remove this build's staged files and its empty staging folder. A killed process
or power loss can leave staging behind; a later build uses a fresh name and never deletes another build's
leftovers. Folder names beginning `.casemap-` are reserved for staging: discovery never walks them and their
files cannot be inputs or cited evidence, even when a later build uses a different output folder. If another
process puts an unrelated file in this build's staging folder, cleanup leaves that file and folder untouched.

While it runs, progress goes to stderr; the report on stdout stays the same. A terminal shows one calm line,
updated at most four times a second and cleared before the report: walking (folders and files seen and the current
folder), then, once the report's first part has printed, reading inputs (file i of N and rows read), building the
map (nodes and edges so far), carrying cited rows (file i of N and rows found/wanted), reading viewer assets, then
writing the files.
When present, the inputs manifest has its own reading phase before the recursive walk, so its exclusions apply
before files are recognised.
Reads show byte position and total, in MB for files of at least 3 MB, including within a single large record.
Every byte is counted for the file and for why it was read: recognising a file, reading an input, carrying a
cited row, or reading a viewer asset. Recognising a file reads at most its first 64 KiB, once, under any
purpose, and that answer is reused for the rest of the build, including the one carry pass. A JSON array whose
first record does not fit is decided from the complete top-level keys already in that prefix. When those keys
are a sign-in, the normal input read takes the file. When they are not, the report names the file and nothing
further is read. A discovered file is read only when its decision is sign-ins. Every other decision, including
a broken array and JSON Lines that are not sign-ins, stops at the prefix and the report says why. A value the
decoder cannot return — invalid JSON, a number it will not convert, or nesting deeper than it can walk — is
an unreadable file when recognition sees it. The same failure on a later record of a sign-in array names
that file as incomplete: the records before it are kept, and the report and the source say the record, the
byte and how many were read, and that the rest of the file was not. When a byte that isn't UTF-8 comes after the
array has ended, the report says every record was read and where the damage is: no record was lost. A JSON Lines
file skips only that line.
A cited row that fails is reported. None of this stops the build. A file named in the manifest is the only other read. The position on the progress line is that read's position in the file.
Elapsed time is for the current phase. Paths use forward slashes relative to the case root; only an
output folder outside the root may show in full. Viewer assets use names under `casemap/`. Long paths shorten to fit;
byte counts include reader buffering, so they can reach the file size before all its rows have been parsed.
Input and carried JSON arrays, JSON Lines and CSV all report rows during the read.
Each input is read once, in one pass. A sign-in file is decoded one record at a time and only what the map keeps
of a record is held, so memory follows the sign-ins drawn, not the size of the file. A file's sign-ins are drawn
after its last one is read, so a file that can't be read as a whole draws nothing.
The report's first part (the walk and the file picked for each role) prints before the first input is read, so it
is there even when the build stops on an error. The rest prints when the files are written.
With stderr piped or redirected, each phase starts with a plain line and long phases add a heartbeat every five
seconds as work advances, then a final line with the completed counts. `--quiet` disables progress. Ctrl-C exits
without a traceback and names the phase and relative path it was working on, including with `--quiet`.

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

`--no-contents` leaves out all embedded evidence row values, with zero carrying reads. Every citation, node,
edge and listed timeline row stays in the map. The report says `contents not carried (--no-contents); every
citation kept`, and `contents.disabled` records the choice in `casemap.json`. The viewer's Row panel explains
that contents weren't carried in this build, keeps the file and row visible, and says to rebuild without
`--no-contents` to include them. You can also read the row in the cited file. The viewer still fetches nothing.

The map also carries the values of the rows it cites, read from the cited files as they hold them, so clicking a
citation's row button shows the evidence row itself, offline. It keeps it bounded: Story citations first, at most
20 per edge, 16 KiB a row and 8 MiB in all (`casemap/contents.py`); the builder reports how many it left out and
why, and the viewer says so beside those citations. A JSON record's values are carried as the file's text, so a
number such as 9007199254740993 or 1.0 shows as written. A file whose real path, links followed, leads out of
the case root is never read, by the map or by the checks, and a citation that names two files is reported, not
guessed.

Carrying makes one forward scan of each cited evidence file, stopping at its last needed record (plus reader
buffering, normally 64 KiB). Alternate citation spellings that resolve to the same file share that scan. Only
cited CSV records are parsed into values. Chunks without quotes or carriage returns skip columns using byte
operations; other chunks use the full CSV quote-state splitter, including quoted newlines and doubled quotes.
JSON arrays are decoded one item at a time; JSON Lines keep their physical line numbers, blank lines included.
CSV UTF-8 validation covers exactly the prefix through the last requested record: invalid bytes before its
end make the file's requested rows unreadable; invalid bytes after it are ignored, even if already buffered.
Cached offsets refer only to validated prefixes, so fresh scans, indexed rebuilds and different citation
histories give the same result. The row-content checker also stops at the last carried CSV record or JSON
array item; the citation checker reads arrays only through their last cited item. Damaged array tails beyond
those items do not invalidate their contents; a wrong carried value still fails the check.

The size decision still follows the citation priority order, even when rows are cited backwards or across files.
Candidate values are temporarily spooled in a `.carry-*` folder under the output folder, then only the chosen
values are loaded. The spool is removed when carrying ends, including on an error. Memory holds sizes and row
addresses, the chosen contents and one record being decoded; temporary disk space follows the cited candidates,
rather than the whole evidence file. No cache or temporary file is written beside the evidence.

For CSVs larger than 1 MiB, `.row-index/` in the output folder stores a byte offset every 1,024 records, only
through the last record scanned. A later build reads the header and seeks near its cited rows, scanning forward
from a preceding offset. This is a disposable cache, not evidence and not part of `casemap.json`: deleting it
merely makes the next build scan again. Missing, stale, truncated, malformed or checksum-damaged indexes are
ignored and rebuilt. If the cache cannot be written, carrying still works.

The index key includes the **resolved absolute path, size, nanosecond modification time, nanosecond metadata
change time (ctime), device and inode**, plus the index format and record stride. Its checksum detects damaged
index contents; it is not a content hash of the evidence. Ctime and file identity detect a normal edit or
replacement even when size and mtime are preserved. Reuse requires the filesystem to report ctime as metadata
change time: Windows (where ctime is creation time) and whole-second ctime values use fresh scans. On a filesystem
that can restore all these identity values or reports unreliable change times, remove `.row-index/` before
rebuilding after an edit. An evidence identity change during the read makes that file's rows unreadable for that
build, rather than combining different versions.

## Time range

In the viewer, the Time (UTC) controls narrow the map to a time range: edges with no row in it are hidden, and
the rest show their count and first and last times within it. Play (or Space) steps through the case's times
(its edges' and its listed rows') in order, so each edge appears at its first row.

## Story walk-through

When the case has a Findings Tracker (`Findings_Tracker.csv` by convention), the panel's Story section lists its findings in
First Seen order, and Walk through (or S) starts with the findings that are on the map. When some are not,
the card says how many, for example "24 of 160 findings are on the map", beside an **All findings** control.
**On the map only** switches back, keeping the current finding if it is on the map, otherwise opening the
next mapped finding (or the last if none follows). With none on the map, the card says so and offers all findings;
with every finding on the map, no extra control is needed. The list keeps every finding, marked as before.
Each step shows the finding as written and
highlights the edges its Supporting Events' timeline rows made: an event `yyyy-MM-dd HH:mm:ss <Host>` matches
the Master Timeline rows with exactly that Date/Time and Host (a host spelt in other capitals is reported, not
matched). A finding that reaches no edge appears in the all-findings walk-through, marked "not on the map".
Choosing it from the list, or opening a saved view or an old link to it, switches to all findings so the count
and the arrows include it. Links keep the finding, rather than the choice of set; a link to a mapped finding
opens in the mapped set. The arrow keys follow the active set. A new walk-through starts in the mapped set.
A mapped finding stays a step even if filters or the time range hide its edges: the step says so and offers
to reveal them. The card sits above the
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

Use repeatable `--exclude` rules to leave known irrelevant evidence out of the walk and every read:

```
python -I casemap/casemap.py --case "<CASE>" --exclude "Raw" --exclude "Exports/*/Archive" --no-contents
```

Rules are case-insensitive globs against the whole case-relative path, with forward slashes on Windows and Linux.
Manifest `exclude` rules add to the flags. A matching folder is pruned without listing its descendants; a matching
file is never opened. Exclusions win over citations and explicitly named inputs: an excluded citation stays on the
map and is reported with its rule when the lookup stayed unresolved because of that rule. An excluded flag or
manifest input stops the build and names the conflict.
The report names every rule with folder and file counts, including rules that matched nothing at the walk boundary.
Counts describe the entries encountered, not the unseen descendants, and overlapping rules each count their match.
The built-in prune list still applies. [The full matching and manifest rules](inputs.md#excluding-paths).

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

A long citation list is drawn a page at a time, the same way as the Activity list, wherever it is: on a line, a
path step, a timeline row, a compromise assessment or an IP's network. The heading stays the true total, and a
line above the rows says which are on screen and out of how many, so the first page is never taken for the whole
list. Show more and Show earlier move through it, each list of a panel on its own. Copy all copies every citation in the list, not only the page. A list that
fits on one page has neither the line nor those buttons. Opening an event whose citation sits further down,
from the Activity list or with J and K, opens on the page that holds that citation.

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
