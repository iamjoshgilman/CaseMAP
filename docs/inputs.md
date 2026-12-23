# Inputs: point it at the case root

```
python -I casemap/casemap.py --case "<CASE>"
```

`--case` is the case root. The builder finds what it needs under it by what each file **is**, not where it sits or
what it's called, because cases are laid out every way and their documents vary. The code is
`casemap/discover.py`; this page is its rules.

## Roles

| Role | What it is | Known by | By convention |
| --- | --- | --- | --- |
| Master Timeline | the Story layer | a CSV header with its required fields | `Work\deliverables\Master_Timeline.csv` |
| Host Scope | hosts and roles | a CSV header with its required fields | `Work\deliverables\Host_Scope.csv` |
| IOC List | indicators that badge nodes | a CSV header with its required fields | `Work\deliverables\IOC_List.csv` |
| Findings Tracker | the walk-through | a CSV header with its required fields | `Work\deliverables\Findings_Tracker.csv` |
| aliases | the analyst's merges | a CSV header of exactly `Group`, `Name`, optional `Note` | `aliases.csv` in the output folder |
| Entra sign-ins | the Environment layer (many files) | a `.json` or `.jsonl` file holding an array of sign-in records, or JSON Lines whose first lines are sign-in records; format decided by content | anywhere |

Only the Master Timeline is required. Any other role may be absent; the map is built without it.

## Columns are read by meaning

Each role names the fields its module reads, and the other names each field is known by. A field is found when the
header has any of its names, compared with letters case-folded and spaces, `_` and `-` ignored, so `EventID`,
`event_id` and `Event ID` are one name. A file is a candidate for a role when every **required** field is found;
other columns are ignored. A field takes the first of its names the header has (the standard name first), and
a column serves one field only.

| Role | Field (required **bold**) | Also known as |
| --- | --- | --- |
| Master Timeline | **Date/Time (UTC)** | Date/Time, DateTime (UTC), DateTime, Timestamp (UTC), Timestamp, Time (UTC), UTC Time, Event Time (UTC), Event Time, Time |
| | **Host** | Hostname, Host Name, Computer, Computer Name, System, Target Host, Device Name, Endpoint |
| | **User** | Username, User Name, Account, Account Name, Target User, User Account |
| | **Source IP** | Source IP Address, Src IP, Source Address, Remote IP, Client IP |
| | **Source Host** | Source Hostname, Src Host, Source Computer, Source Workstation, Workstation Name, Remote Host, Client Name |
| | **Artifact** | Artifact Type, Source Artifact, Log Source, Data Source, Source |
| | **Evidence (file : row)** | Evidence, Evidence File, Citation, Citations, Source File, Reference |
| | **Event ID** | EID, Event Code |
| | Event | Event Description, Activity, Summary |
| | Detail | Details, Description |
| | Confidence | Confidence Level, Certainty |
| | Phase | Attack Phase, Kill Chain Phase, Stage |
| Host Scope | **Host** | Hostname, Host Name, Computer, Computer Name, System, Asset, Device Name |
| | **Role** | Host Role, System Role, Function, Purpose |
| | **IP Address** | IP Addresses, IP Address(es), IP, IPs, Address, IPv4 |
| | Status | State, Host Status, Compromise Status |
| | First Seen (UTC) | First Seen, First Observed, First Activity (UTC), First Activity |
| | Last Seen (UTC) | Last Seen, Last Observed, Last Activity (UTC), Last Activity |
| | Collected (UTC) | Collected, Collection Time (UTC), Collection Time, Collected At |
| | Security Log Covers | Security Log Coverage, Security Logs Cover, Security Log Cover, Security Log |
| | TS Logs Cover | TS Log Covers, TS Logs Coverage, TS Log Coverage, Terminal Services Logs Cover, RDP Logs Cover |
| | Other Coverage | Other Logs Cover, Other Log Coverage, Other Logs |
| | Log Cleared | Logs Cleared, Log Clear, Cleared |
| | Still In? | Still In, Attacker Still In, Still Present |
| IOC List | **Type** | IOC Type, Indicator Type |
| | **Indicator** | IOC, Indicator Value, Value, Observable |
| | **Context** | Description, Notes, Comment |
| | **Confidence** | Confidence Level |
| | Action | Recommended Action |
| Findings Tracker | **Finding ID** | Finding #, Finding No, ID |
| | **Finding** | Title, Summary |
| | **First Seen (UTC)** | First Seen, First Observed, Start (UTC), Start |
| | **Supporting Events** | Events, Timeline Events, Supporting Evidence |
| | Last Seen (UTC) | Last Seen, Last Observed, End (UTC), End |
| | Status | State |
| | Accounts | Account, Users |
| aliases | **Group**, **Name**, Note | (none: the analyst's own format, and no other columns) |

The values are always read as written; only the column a value comes from is decided here. The map records each
role's columns as read (`inputs.roles.<role>.columns`), and the report prints any that weren't the standard name.

## Excluding paths

`--exclude GLOB` is repeatable. The inputs manifest also accepts an `exclude` list, added to the command-line
rules rather than replacing them:

```json
{"format": "casemap-inputs/1", "exclude": ["Raw", "Exports/*/Archive", "Parsed/old-*.csv"]}
```

Each pattern matches the **whole path relative to the case root**, with case folded on every OS and `\` changed
to `/`. `*` matches any text, including `/`; `?` matches one character; `[abc]` and `[!abc]` match a character set
or its complement. `**` has the same meaning as `*`, with no special recursive syntax. There is no negation or
re-inclusion rule. A trailing slash is ignored. A folder match applies to all its descendants, so `Raw` prunes
that folder, while `Raw/*` lists `Raw` and excludes its children. `*.csv` excludes CSVs at every depth. Patterns
must be non-empty and relative, with no leading slash, drive letter or `..` component. Quote globs in the shell
so the builder receives the pattern itself.

A matching folder is never recursively walked; a matching input or evidence file is never opened, even through
a link with another name. The normal built-in prune rules still apply. Exclusions win over discovery, a flag,
a manifest entry and a citation. Naming an excluded input with a flag or manifest entry stops the build with the
role, path and rule, before reading its header. An excluded citation is retained on the map, without carrying
its contents; the report names the citation and rule. The standalone citation check also refuses to read that
path and reports that it cannot verify it.

Every rule gets a report line with its origin and the folders and files it excluded, including `matched nothing
at the walk boundary` for a zero count. These counts cover entries encountered in listed folders: descendants
of a pruned folder are unknown and never counted. Overlapping rules each count their match, so their counts
must not be added together. A rule aimed below an already pruned folder has no observed match. `inputs.exclude`
keeps the rules and counts in the map, and `inputs.excluded_citations` keeps lookups that stayed unresolved
because of a rule. The report names that citation only then, when none of the file's bytes were read. A citation
that gives only a filename under an unwalked folder cannot be located there; the builder cannot infer its path.

The manifest is a control document, located and read before the recursive walk. Locating it and the default
output uses directory lookups before its rules are known. A command-line rule excluding a selected manifest
stops the build without reading it. A manifest excluding itself stops with an explicit message that it was
already read to learn those rules; keep the control document outside excluded paths. Exclusions govern reads
of case inputs and evidence, not writing the map or reading the builder's bundled viewer assets.

## Picking one

When several files qualify for one role (a `Master_Timeline (old).csv`, a draft copy), the first rule that tells
them apart picks:

1. the conventional location (the table above);
2. the conventional name (that file name, letters case-folded);
3. the shallowest path;
4. the newest (modified time);
5. the path's text, so a tie never depends on the disk.

When none qualifies, a file at the conventional location, or else with the conventional name, is taken anyway, so
the builder says which columns it lacks rather than drawing without it. For a role left with no file, the report
names the near misses: files that hold at least two thirds of what it needs, and what each lacks.

Nothing is picked silently. The report prints each role and the file taken and why, then one line counting the
other files that also read as that role:

```
  Master Timeline: Work/deliverables/Master_Timeline.csv (discovery: 26 files read as a Master Timeline; picked by the conventional location)
    25 other files also read as a Master Timeline and were not used: --list-candidates shows them
```

When no file is at the conventional location, so a weaker rule decided, the report also names up to three of the
closest runners-up, and counts any beyond those:

```
inputs: walked 15 files in 11 folders (0 folders pruned, 0 links out of the case skipped)
  Master Timeline: Notes/Analysis/timeline final.csv (discovery: 2 files read as a Master Timeline; picked by the shallowest path)
    also saw Notes/Old/drafts/Master_Timeline (old).csv: also reads as a Master Timeline; lost the tie-break (deeper)
  Host Scope: Lists/hosts in scope.csv (discovery: the only file whose header reads as a Host Scope)
  ...
```

`--list-candidates` prints every other file, one line each, instead of the count. The map records every candidate
either way, in `inputs`, which the viewer shows under Case details › Inputs.

## Telling it instead

Discovery is the last word only when nothing else speaks. In order:

1. **A flag**: `--timeline`, `--host-scope`, `--ioc-list`, `--findings`, `--aliases`, each a path to a file inside
   the case root.
2. **The inputs manifest**: `casemap.inputs.json` at the case root or in the output folder (never both), or the
   file `--inputs` names; whichever it is, its real path must be in the case root (the output folder may hold it).
3. **Discovery**, for every role neither names. It runs for every role all the same: each file it saw for a role a
   flag or the manifest settled is still recorded, as "also reads as ...; the flag took precedence", and the report
   counts those files (or lists them with `--list-candidates`).

The manifest names each role's file relative to the case root, and optionally the header column for each field. A
role set to `null` is absent (the case has none, whatever discovery would find). `entra.files` replaces discovery
for the Entra logs.

```json
{
  "format": "casemap-inputs/1",
  "note": "Notes/tl.csv is this case's timeline; its columns are the team's own names",
  "timeline": {"file": "Notes/tl.csv",
               "columns": {"Date/Time (UTC)": "When", "Host": "Box", "Evidence (file : row)": "Proof"}},
  "host_scope": null,
  "entra": {"files": ["Cloud/signins-interactive.json"]}
}
```

The builder checks the manifest strictly and stops on any problem, naming every one at once: an unknown key or
field, a path that isn't relative to the root or leaves it, a file that doesn't exist, a column that isn't in the
file's header, one column given for two fields. It never guesses past one. The CaseMAP skill (`casemap/SKILL.md`)
writes a manifest when discovery leaves a role missing or a required column unmatched: the agent decides what's
what, and the deterministic builder follows.

## The walk

The root is walked once, with `os.scandir`, never following a link out of the root.

- **Opened:** only `.csv` files (their first line, at most 64 KiB) and `.json` or `.jsonl` files (their first
  64 KiB). That prefix is read once. The format it decides is kept with the file and reused for the rest of the
  build, including the carry pass, until the file's size or modified time changes. Both JSON suffixes use the
  same content test: after a leading UTF-8 BOM and whitespace, `[` selects a top-level array and `{` selects
  JSON Lines. A top-level object is JSON Lines, not a wrapper around an array, so a download shaped
  `{"value": [...]}` is not read as sign-ins. Arrays go to the Entra adapter. Within the prefix, an array is
  sign-ins when one of its first 100 complete values has the sign-in shape, `createdDateTime` and `ipAddress`
  or `status`. A hundred complete values that are not, or an array that ends, is other JSON and is not read
  further. Recognition never reads past that 64 KiB. When the prefix cuts the first record off, the complete
  top-level keys already in the prefix decide it, by that same test. A key inside a nested object or array, or
  text inside a string value, does not count. If those keys are a sign-in, the normal input read takes the file.
  If they are not, the file is not read: the report names it, says the first record is larger than 64 KiB, and
  says the manifest can name it as sign-ins. A later record cut off the same way is named and not read. A
  discovered file is read as an input only when its decision is sign-ins. Every other decision, including a
  broken array of any size and any decision added later, stops at the prefix and the report says why. A broken
  array is named as an unreadable JSON file, and the build continues. A value the decoder cannot return
  (invalid JSON, a number it will not convert, or nesting deeper than it can walk) is that same unreadable
  file when recognition sees it. On a later record of a sign-in array the file is named as incomplete:
the records before it are kept, and the report says the rest was not read. A byte that isn't UTF-8 after the
array has ended is reported too, and loses no record. A JSON Lines file skips only
that line. It does not stop the build.
  A file the manifest names is the only other read, whatever the prefix says. For JSON Lines the first 3 non-blank lines must each be a JSON object
  with the sign-in shape; a line cut off at 64 KiB isn't judged. A discovered JSON Lines file is read only when
  that decision is sign-ins. Files that hold neither format or are unreadable are named in the build report
  with their reason. Other JSON arrays and JSON Lines are counted together as "N other JSON files, not sign-ins",
  without listing their names. When the manifest sets `entra`, the report covers only its named files (none for
  `entra: null`), leaving out discovery's rejections and counts.
  Nothing else is ever opened:
  disk images, memory and archives (E01, vmdk, raw, mem,
  zip and the like) are listed by name and left alone.
- **Pruned, never walked:** version-control and tool folders (`.git`, `.svn`, `.hg`, `node_modules`, `__pycache__`,
  `.venv`); any folder whose name starts with `$` (`$Recycle.Bin`, `$Extend`); `System Volume Information`; volume
  shadow copies (`HarddiskVolumeShadowCopy*`); a folder named as an upper-case drive letter alone (`C`, `D`: a
  triage tool's copy of a raw volume); and a folder whose name holds `%3A` (a URL-encoded drive, as Velociraptor
  names one). Folders beginning `.casemap-` are reserved for the builder's output staging and are also pruned,
  including leftovers from a killed build when the current output folder is elsewhere. Their files cannot be
  inputs or evidence through explicit paths or links either.
- **Links and junctions:** every folder's real path is resolved before it is walked (`os.path.realpath` follows
  symlinks, and on Windows directory junctions and other reparse points, which aren't symlinks to Python). One that
  leaves the root is skipped and reported (`inputs.links_skipped`); one that leads elsewhere inside it isn't walked
  twice, since its files are walked where they really are; one that leads into the output folder isn't walked.
- **One rule** (`usable` in `casemap/discover.py`) decides whether a path may be read as an input or as evidence,
  before anything selects or opens it: its real path, every link followed, is a file inside the real case root and
  not inside the real output folder in use. Every candidate, fallback, manifest and manifest entry, citation and
  check goes through it.
- **The output folder** is never walked, and nothing in it is evidence or input, except its `aliases.csv` and its
  inputs manifest. It is the real folder in use (`--out` or the default), judged by real path: a file elsewhere in the
  case that links into it is no input and no evidence either. The map records it as `inputs.output`.

On a synthetic root of 205,000 files in 2,000 folders it takes about a second.

## Citations

A citation's file (`Collection-DC01\Parsed\csv\EventLogs\DC01_EventLogs.csv : 4`) is looked up relative to each
base: the case root, `<root>\Parsed` (as before), and every folder under which the walk saw a file at that
relative path. Every citation is looked up, whether or not its row fits the carrying budget, and every folder one
resolved in is recorded (`inputs.evidence`). The bases where a real file exists are kept:

- one real file: the citation resolves, and its row can be carried;
- several distinct real files: the citation is **ambiguous**. It is reported (the report, `inputs.ambiguous`, the
  viewer) and its row isn't carried. CaseMAP doesn't guess which copy was meant;
- none: "no such file".

A citation's row is the row in its file: in a CSV, the data row after the header (1 the first); in a JSON array, the
record's place (1 the first); in JSON Lines, the record's **line number** (1 the first line, blank lines counted,
lines split at `\n`). This follows the content, whatever the suffix: `Logs\signins.json : 12` is line 12 when that
file holds JSON Lines, and `Logs\signins.jsonl : 12` is array item 12 when that file holds an array. Discovery,
the sign-in adapter, carried rows and citation checks share the same format rule.

**Case is folded, on every OS.** Citations come from Windows tools and analysts, so every name in a citation, file
and folders alike, compares with letter case folded, whatever the file system does: `parsed\events.csv` finds
`Parsed/EVENTS.CSV`. Two files that match that way (`Parsed/events.csv` and `Backup/EVENTS.CSV` for
`events.csv`) make the citation ambiguous, as any two matches do; an exact-case match doesn't win, since nothing
says which one the analyst meant. The same holds for a path in the inputs manifest (two matches are refused), for
the conventional locations and names in the tie-breaks, and for the output folder, which is excluded whatever case
names it. Every name the builder looks for itself goes the same way: the default output folder (an existing
`WORK\CASEMAP` is the one used), the `aliases.csv` in it, `casemap.inputs.json`, and `Parsed` in a citation's text.
Two folders or files that differ only in case, where the builder needs one, stop the build with both named.

An absolute path, a `..` or a drive letter is never looked up. A file whose real path leaves the real case root is
never read. Nothing in the output folder is evidence, and neither is a file the builder took as one of the case's
own lists. The citation check behind the map's gate resolves the same way, with the builder's own rule, from the
folders the map records and the output folder it records (`inputs.output`), never a default.

## Output

`--out` sets the output folder. By default it is `<root>\Work\casemap\` when the root has a `Work` folder, else
`<root>\casemap\`. With no aliases file found, the report suggests one there.
