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
| IOC List | indicators, marked on the nodes they match and where the timeline names them | a CSV header with its required fields | `Work\deliverables\IOC_List.csv` |
| Findings Tracker | the walk-through | a CSV header with its required fields | `Work\deliverables\Findings_Tracker.csv` |
| aliases | the analyst's merges | a CSV header of exactly `Group`, `Name`, optional `Note` | `aliases.csv` in the output folder |
| Entra sign-ins | the Environment layer (many files) | a `.json` or `.jsonl` file holding an array of sign-in records, JSON Lines whose first lines are sign-in records, a Log Analytics query response with sign-in columns, or a `.csv` whose header is the Entra portal's ([its columns](entra-signins.md#the-portals-csv)) or a Log Analytics sign-in table's ([its columns](entra-signins.md#a-table-saved-as-csv)); the JSON format is decided by content | anywhere |
| Azure VM list | which hosts are Azure VMs (one file or more) | a `.json` file holding an array of virtual machines, as `az vm list` writes it | anywhere |

Only the Master Timeline is required. Any other role may be absent; the map is built without it.

## Columns are read by meaning

Each role names the fields its module reads, and the other names each field is known by. A field is found when the
header has any of its names, compared with letters case-folded and spaces, `_` and `-` ignored, so `EventID`,
`event_id` and `Event ID` are one name. A file is a candidate for a role when every **required** field is found;
other columns are ignored. A field takes the first of its names the header has (the standard name first), and
a column serves one field only.

The timeline's Artifact and Event ID together say whether a logon worked, so the Artifact should start with the log's
name where it can, as in `Security 4624 type 3` or `Application 18456` (`docs/reference.md`, "Whether a logon worked").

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
| | Hosts | Host, Hostnames, Host Names |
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

Nothing is picked silently. The report prints each role and the file taken and why, then how many other files also
read as that role, the folders they are in, and how they compare with the one taken
([the build report](reference.md#the-build-report)):

```
  Master Timeline: Work/deliverables/Master_Timeline.csv (discovery: 26 files read as a Master Timeline; picked by the conventional location)
    25 other files also read as a Master Timeline and were not used: --list-candidates shows them
      in Work/runs/run-01, Work/runs/run-02, Work/runs/run-03 and 22 more folders
      compared with the one used: 3 same contents; 22 older, fewer rows
```

When no file is at the conventional location, so a weaker rule decided, the report also names up to three of the
closest runners-up, and counts any beyond those:

```
inputs: walked 15 files in 11 folders (0 folders pruned, 0 links out of the case skipped)
  Master Timeline: Notes/Analysis/timeline final.csv (discovery: 2 files read as a Master Timeline; picked by the shallowest path)
    also saw Notes/Old/drafts/Master_Timeline (old).csv: also reads as a Master Timeline; lost the tie-break (deeper); older, 5 rows fewer
  Host Scope: Lists/hosts in scope.csv (discovery: the only file whose header reads as a Host Scope)
  ...
```

`--list-candidates` prints every other file, one line each, instead of the count. The map records every candidate
either way, in `inputs`, which the viewer shows under Case details › Inputs.

## The Azure VM list

`az vm list > vms.json` lists a subscription's virtual machines. Any name and folder will do. An array is one when
one of its first 100 complete values within the first 64 KiB is a VM: its `type` is
`Microsoft.Compute/virtualMachines` (ASCII case aside), and its `name`, `id` and `vmId` are text and not blank
(`az resource list` has no `vmId`, so it isn't one).

The same VMs are read in the three shapes Microsoft's tools write them in:

| Written by | Shape |
| --- | --- |
| `az vm list` | an array; `vmId` and `osProfile` beside `name`, and a `resourceGroup` |
| the REST API, `az rest` | `{"value": [...]}`, pages one after another too; `vmId` and `osProfile` under `properties`; no `resourceGroup`, which is then read from the `id` |
| `Get-AzVM \| ConvertTo-Json` | names with a capital (`VmId`, `OSProfile.ComputerName`), and `ResourceGroupName` |

A REST list whose last page still has a `nextLink` stopped before the end of the list: its VMs are read, the file is
marked `more_pages`, and the report says VMs are missing. An error response where a page would be (an object with
`error` and no `value`, which a request that failed leaves) is passed over, first, last or between pages: the pages
around it are read, the file says how many there were (`error_pages`), and the report says the VMs they would hold are
missing. Any other object with no `value` array among the pages stops the read there, and the list is reported as
damaged at that record.

**A file that holds VMs and isn't read.** A JSON file with a record whose `type` is `Microsoft.Compute/virtualMachines`
that is none of the shapes above is named under "check first", with what is wrong, and nothing of it is read:

| The file | The report says |
| --- | --- |
| records with no `vmId`, `name` or `id` (`az resource list` has no `vmId`) | `its records have no vmId`, naming each of the three that the first such record lacks |
| a list under another name than `value` (`{"virtualMachines": [...]}`) | ``its list is under `virtualMachines`, where a list response holds it under `value` `` |
| an array of list responses (`[{"value": [...]}]`) | `it is an array of list responses, which are read one after another` |
| one VM's record at the top (`az vm show`), or records one to a line | ``its record is not in an array, or in a list response's `value` `` |
| anything else | `not in a shape that is read` |

Only the file's first 64 KiB is looked at for this, so a record cut off there gets the last line. When the manifest
sets `azure_vms`, no other file is guessed at.

Names compare with letter case aside. `Get-AzVM`'s output is not documented field by field: what is read of it is the
names above, and a record without them is not a VM. An array with a sign-in before its first VM is sign-ins. Every
list found is read, so one per subscription is fine. A record that isn't a VM keeps its place in the row count and is
counted as skipped. A list damaged part way keeps the VMs before the damage, and the report says so.

CaseMAP reads each VM's `id`, `name`, `osProfile.computerName` and `resourceGroup`, and carries nothing else of the
record. What they do is in `docs/zones-and-iocs.md`. Keep the default output. A `--query` that drops `type`, `name`, `id`
or `vmId`, a table, or one VM on its own (`az vm show`) isn't recognised. The report's
inputs section lists what was read, so a list that isn't there wasn't. What Windows tools write is read as it is
([Text encodings](#text-encodings)).

## Text encodings

Windows PowerShell 5.1 writes `>` and `Out-File` output in UTF-16 with a byte order mark
([about_Character_Encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1)),
and its `Set-Content` writes the system's ANSI code page, Windows-1252 on a Western system. Which encoding the Azure CLI
itself writes on Windows no Microsoft page found says; a file is read by its bytes whatever wrote it. Every CSV and JSON
file the builder reads, an input or a cited one, is read in one encoding from its first byte to its last:

1. **UTF-16**, little or big endian, when it starts with that byte order mark. Without one, when its first 64 bytes
   can be nothing else: at least two characters, every one an ASCII character with a zero byte on the same side of
   it. That side gives the byte order.
2. **UTF-8**, with or without a mark, when all that is read of it is UTF-8.
3. **Windows-1252**, when it isn't UTF-8 and all of it reads cleanly as Windows-1252.
4. **UTF-8, damaged**, otherwise. The records before the damage are kept and the file is marked incomplete, as below.

Nearly any bytes can be read as Windows-1252, so a file is only taken for it when:

- it holds none of the five bytes Windows-1252 leaves undefined (81, 8D, 8F, 90 and 9D), and no control character but tab,
  line feed and carriage return;
- it holds no UTF-8 character. One beside a byte that isn't UTF-8 means a damaged UTF-8 file, whose good names would
  turn to nonsense;
- its JSON parses: an array or query response to its end with nothing after it, and in JSON Lines each line that isn't
  plain ASCII. A CSV has no such test.

The report says `read as Windows-1252` or `read as UTF-16` under the file, and the map says so in `encoding`: on the
source, on an Azure VM list, on the case's own lists under `inputs`, and on each file whose cited rows it carries. The
viewer shows it under Case details and above an opened row. Rows, lines and record numbers don't depend on the encoding,
and the byte an incomplete file gives is the file's own.

A UTF-8 file is still read once. The first byte that isn't UTF-8 can be anywhere, so it is met during that read: the
whole file is then checked, what was read so far is dropped, and a Windows-1252 file is read again from its start.

What this can't tell:

- A stray byte in a file that is otherwise plain ASCII, such as one `FF` in a name, looks like a Windows-1252 letter (`ÿ`).
  The file is read that way and says so.
- Two Windows-1252 characters side by side can form a UTF-8 character (`É` before a closing curly quote). Such a file is
  treated as damaged, and so is a Windows-1252 JSON file that is cut off. Save it again as UTF-8.
- UTF-16 without its mark is read only when it plainly is UTF-16 (rule 1). One whose first characters aren't all ASCII
  isn't read, since its byte order would be a guess: a JSON file that looks like it is named in the report with that
  reason; a CSV isn't recognised. Save it again with the mark, or as UTF-8.
- Other code pages aren't detected: a file in one (Windows-1250, say) that passes the tests above is read as
  Windows-1252, and its accented letters can be wrong.
- The inputs manifest is read as UTF-8 or as UTF-16 with its mark, never as Windows-1252.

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
for the Entra logs, and `azure_vms.files` for the Azure VM lists; either set to `null` reads none.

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

### Setting the case window

The case window is the timeline's span, and coverage is judged against it. When a few early or late rows stretch it, or the
case has an agreed period, set it:

```json
{"format": "casemap-inputs/1", "case_window": {"first": "2026-11-01 00:00:00", "last": "2026-11-09 00:00:00"}}
```

Both ends are UTC, written `yyyy-MM-dd HH:mm:ss`, and `first` is no later than `last`. Coverage is then judged against that
window, and the report says so, gives the timeline's own span and counts the rows outside. No row is dropped.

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
  same content test: after a leading byte order mark and whitespace, `[` selects a top-level array and `{` selects
  JSON Lines. Two objects are read as what they wrap. One is a Microsoft Graph or REST list response,
  `{"value": [...]}`, when the items of its `value` are sign-ins or VMs: it is read as that array, and so are pages of
  it saved one after another. The other is a Log Analytics query response, an object whose
  `tables` each have `columns` and `rows`: it is sign-ins when a table whose columns the prefix holds has the
  sign-in shape, and other JSON when none does. Arrays go to the Entra adapter, Azure VM lists aside. Within the
  prefix, an array is
  sign-ins when one of its first 100 complete values has the sign-in shape: `createdDateTime` and `ipAddress`
  or `status` (Graph's names), or `CreatedDateTime` and `IPAddress` or `ResultType` (Log Analytics' columns; see
  [what is read of them](entra-signins.md#log-analytics-exports)). A hundred complete values that are not, or an
  array that ends, is other JSON and is not read
  further. An array one of those values shows to be Azure VMs is an Azure VM list (below).
  Recognition never reads past that 64 KiB. When the prefix cuts the first record off, the complete
  top-level keys already in the prefix decide it, by that same test. A key inside a nested object or array, or
  text inside a string value, does not count. If those keys are a sign-in, the normal input read takes the file.
  If they are not, the file is not read. When something in the part read, or its name, looks like a sign-in, the
  report names it and says the manifest can name it as sign-ins. Otherwise it is counted. A later record cut off
  the same way is treated alike. A
  discovered file is read as an input only when its decision is sign-ins or Azure VMs. Every other decision, including a
  broken array of any size and any decision added later, stops at the prefix. A broken
  array is an unreadable JSON file, and the build continues. A value the decoder cannot return
  (invalid JSON, a number it will not convert, or nesting deeper than it can walk) is that same unreadable
  file when recognition sees it. On a later record of a sign-in array the file is named as incomplete:
the records before it are kept, and the report says the rest was not read. A byte that isn't text after the
array has ended is reported too, and loses no record. A JSON Lines file skips only
that line. It does not stop the build.
  A file the manifest names is the only other read, whatever the prefix says. For JSON Lines the first 3 non-blank lines must each be a JSON object
  with the sign-in shape; a line cut off at 64 KiB isn't judged. A discovered JSON Lines file is read only when
  that decision is sign-ins. Every JSON file not read as sign-ins is counted in one line of the build report
  ("N other JSON files not read as sign-ins"), and `--list-candidates` names each with its reason. One that is
  unreadable or cut off but looks like sign-ins is named without it, and so is one that holds the fields of a sign-in in a
  shape that isn't read (an array of response pages, a wrapper with another name than `value`). One that holds
  virtual machines and isn't a VM list that is read is named too ([above](#the-azure-vm-list)). When the manifest sets
  `entra`, the report covers only its named files (none for `entra: null`), leaving out discovery's rejections and counts.
  A `.csv` whose header has the columns of the Entra portal's sign-in download, or of a Log Analytics sign-in table,
  is read as sign-ins, and is never a case list or a near miss for one, whatever it is called. One whose header reads
  as a case list is that list, and so is one a flag or the manifest gives to a role. A CSV with most of the portal's
  columns, or with `signin` in its name, or one that looks like the table and lacks a column it needs, is named in the
  report with the columns it lacks ([the portal's columns, and when a file is reported](entra-signins.md#finding-it);
  [the table's](entra-signins.md#a-table-saved-as-csv)).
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
base: the case root and `<root>\Parsed` (as before). A path with no `..` also searches every folder under which
the walk saw a file at that relative path. Every citation is looked up, whether or not its row fits the carrying
budget, and every folder one was found under is recorded (`inputs.evidence`). For a citation with `..` that is the
folder its file is in, not the one the lookup started from. The bases where a real file exists are kept:

- one real file: the citation resolves, and its row can be carried;
- several distinct real files: the citation is **ambiguous**. It is reported (the report, `inputs.ambiguous`, the
  viewer) and its row isn't carried. CaseMAP doesn't guess which copy was meant;
- none: "no such file".

A citation's row is the row in its file: in a CSV, the data row after the header (1 the first); in a JSON array, the
record's place (1 the first); in JSON Lines, the record's **line number** (1 the first line, blank lines counted,
lines split at `\n`); in a Log Analytics query response, the row's place (1 the first, counted on through all its
tables). This follows the content, whatever the suffix: `Logs\signins.json : 12` is line 12 when that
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

A `..` cancels the preceding folder **as text**, separately from each base, before any disk lookup. For example,
`../Work/azure/raw/signins.json` from `Parsed` names `Work/azure/raw/signins.json` inside the case. A base is
refused if any step climbs above the root, even if later steps would return inside. If another base stays inside,
it is still tried: a missing file there is "no such file", not "outside the case". Paths with `..` never fall
back to a search by file name or folder tail.

Text cancellation also applies to a folder that is a link: `Linked/../events.csv` names `events.csv` at that
base, without following `Linked` or using its target's parent. A cancelled folder need not exist. Any links left
in the worked-out path still pass the real-path check. Exclusions apply to the worked-out path and its real
target, and nothing in the output folder or taken as one of the case's own lists is evidence. Two different
files from the two bases are still ambiguous. The citation's text on the map stays as the analyst wrote it.

An absolute path or a drive letter is never looked up. A file whose real path leaves the real case root is
never read. The citation check behind the map's gate works out parent components independently and applies the
same access rule, using the folders the map records and its output folder (`inputs.output`), never a default.

## Output

`--out` sets the output folder. By default it is `<root>\Work\casemap\` when the root has a `Work` folder, else
`<root>\casemap\`. With no aliases file found, the report suggests one there.
