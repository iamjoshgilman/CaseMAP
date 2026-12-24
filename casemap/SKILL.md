---
name: casemap
description: >-
  Draws the case map: runs CaseMAP's builder on {CASE} to write casemap.html, an offline graph of
  the case's accounts, hosts and IPs and how they connect, every edge cited to its evidence rows.
  Use when the user asks for a case map, casemap, or a map or graph of the case, its logons or its
  lateral movement.
---

# CaseMAP

Draws `{CASE}` as a case map from the case's standing outputs. The builder, a deterministic script,
does all the reading: Claude reads none of the evidence for this. The analyst can run the same
command by hand, without this skill, and get the same map.

## Run the builder

```
python -I "<this skill's folder>\casemap.py" --case "{CASE}"
```

This skill's folder is the base directory shown when the skill loads. Python 3 is all it needs.

Progress is on stderr. Through a pipe it gives a short line when walking, reading inputs, building the map,
carrying cited rows, reading viewer assets and writing files start, plus a heartbeat every five seconds while work
advances and a final line with real counts. Relay these lines during a long
run: the walk names the current folder and counts folders and files seen; reads name file i of N and give rows
and bytes read in that file (MB for files of at least 3 MB, even within a large record); building counts nodes and
edges. Carrying cited rows shows file i of N, rows found/wanted and byte progress. Each line includes
time in the current phase. Paths use forward slashes relative to the case root; only an output folder
outside the root may show in full. Viewer assets use names under `casemap/`.
An inputs manifest, when present, has its own reading phase before the recursive walk, so its exclusions apply
before recognition.
Every input counts its rows during the read. A terminal redraws one
line in place and clears it before the report. `--quiet` turns progress off. Ctrl-C names the phase and relative
path it was on, without a traceback. The `inputs:` report below prints before the first input is read, so it is on
stdout even when the build stops on an error. What reading found, and what was drawn, print once the files are
written.

`{CASE}` is the case root. The builder finds the Master Timeline and the case's other lists by their columns, and
Entra sign-in logs (JSON from Entra, Graph or Log Analytics, or the portal's CSV) by their shape or columns, wherever the case
keeps them, and prints an `inputs:`
report first: each role, the file it took and why, and how many other files also read as that role and how they compare.
A close call (no file at the usual place, so a weaker rule decided) also names up to three runners-up.
`--list-candidates` names every other file, and every JSON file not read as sign-ins. It writes `casemap.json` and
`casemap.html` to `{CASE}\Work\casemap\` (or `{CASE}\casemap\` when the case has no `Work` folder). The map is a
working view, so it lives beside the deliverables rather than in them (`deliverables\` is what gets copied to the
team share). Run it again whenever the timeline changes; it rebuilds the map whole.

### Controls for a large case

Use the analyst's `--exclude "Raw"` or repeatable `--exclude "Exports/*/Archive"` rules to prune known irrelevant
folders and files. An `exclude` list in the inputs manifest adds more rules. Globs match the whole case-relative
path, case-insensitively on every OS, with forward slashes (`*` also matches slashes). A folder match excludes
its descendants without walking them. The report names every rule with folder and file counts, including rules
with no match at the walk boundary; descendants of pruned folders aren't counted, and overlapping rules each
count their match. Exclusions beat flags and manifest inputs (a conflict stops the build) and citations (kept,
but excluded evidence is reported and never read). The manifest is read before the walk to learn its rules;
keep it outside excluded paths. Don't invent exclusions: they are the analyst's choice.

`--no-contents` skips carrying evidence row values, with zero carrying reads. Every citation and the rest of
the map stays. The report says so, and the viewer's Row panel says contents weren't carried in this build:
read the cited file and row, or rebuild without `--no-contents` to include them. Relay that choice and every
exclusion line along with the rest of the builder's report.

### When it can't tell what's what

Act only on these, from the `inputs:` report or a `casemap:` error line:

- **No Master Timeline**, or a role you know the case has shows `none`, or a `near miss` line names a required
  column it couldn't find.
- **A file that may hold sign-ins was not read** (under `check first`). If the analyst says it holds sign-ins, name it
  under `entra`, with the sign-in files the report lists as read: the manifest's list replaces them.
- **The wrong file was picked**, or a copy is newer and longer than the one used. The count line says other files also read as that role. Run the builder again
  with `--list-candidates`, or read `others` under that role in `casemap.json`, to see which. A close call already
  names up to three.

Then:

1. Open only the header row of each candidate the report names (`near miss`, `also saw`), or that
   `--list-candidates` names. Don't read evidence.
2. Write `{CASE}\casemap.inputs.json` naming each such role's file, relative to `{CASE}`, and the header column for
   each field the builder missed. The roles are `timeline`, `host_scope`, `ioc_list`, `findings`, `aliases` and
   `entra` and `azure_vms` (each `{"files": [...]}`). The fields are the standard column names; the near miss line names the ones
   it lacks (the timeline's are `Date/Time (UTC)`, `Host`, `User`, `Source IP`, `Source Host`, `Artifact`,
   `Evidence (file : row)` and `Event ID`). Leave out every role the builder got right. Set a role to `null` if the
   case has none:

   ```json
   {"format": "casemap-inputs/1", "note": "why, in one line",
    "timeline": {"file": "Notes/timeline.csv", "columns": {"Date/Time (UTC)": "When", "Host": "Box"}}}
   ```

3. Run the builder again. If it stops with `the inputs manifest ...`, fix each problem it names and run it again.
   Don't guess a column whose header you can't see. Ask the analyst instead.

Tell the analyst the manifest exists and what it says. It is the case's record of which file is which.

If the case has an aliases file (`aliases.csv` beside the map, or a CSV of exactly `Group`, `Name`, `Note`
anywhere), it joins names the analyst says are one person (columns `Group`,
`Name`, optional `Note`; CSV, UTF-8 with BOM). The builder writes only `casemap.json` and `casemap.html`, so the
file survives rebuilds. Don't write or edit it yourself: it's the analyst's assertion. Names the evidence makes
certain (the same UPN or Entra object ID) merge without it.

If the case has a Host Scope and an IOC List, it reads them too: every Host Scope host is
drawn (edges or not), every node is put in a zone (internal network, cloud, internet), and IOC List entries badge the
nodes they match. Every entry is also looked for in the timeline's text, and the page marks the hosts and rows that name it.
Both are the analyst's case outputs: don't write or edit them for the map.

A host is drawn on-prem, in Azure or in AWS only when the case says so: its Host Scope Role (`Server (on-prem)`,
`Server (Azure VM)`), or the JSON `az vm list` writes, saved anywhere in the case. An account that belongs to that host
alone (a local or built-in one) is drawn with it. Relay any report line about a host that nearly matches a VM,
matches several, or whose Role and VM list disagree: only the analyst can settle those, by the host's Role.

Some hosts aren't machines. A Role that plainly says so (`Firewall`, `Load balancer`, `Azure subscription`, `AWS
account`) draws the host as an appliance, or as a box for the cloud account. Relay the report's `as an appliance`, `drew a
box for` and `kept as a host` lines: a host kept as one by mistake is fixed by a plainer Role, which is the analyst's to
write. A subscription's box holds the hosts the VM list puts in it when the subscription's ID is in its Host Scope row.

## Report back

Relay the `check first` lines first: each makes the map show less, or other, than the case's files hold, or can mislead
about time. The line about a file with exactly 100,000 records is a hint: say the export may have been cut off, never that
it was. If one line says timeline rows are far from the rest, ask the analyst whether those times are right. Only if they
want coverage judged over another period, set `case_window` in `casemap.inputs.json` (`first` and `last`, UTC,
`yyyy-MM-dd HH:mm:ss`). Then relay the
rest of the builder's printed report as it wrote it: the file it took for each input and why, and the count of
other files that also read as it (any `also saw`, `ambiguous citation` or `skipped link` line too), what it
drew, by node type and by edge kind and result, and every skip reason with its count. Then give the full path
to `casemap.html`. Done when
the analyst has the counts, each skip reason and the path.

When the case has a Findings Tracker, the report also has a `story:` line (findings read, how many
are on the map and which are not) and, under `check first`, the findings left out of the walk-through, by
Finding ID and reason. Relay those too. A finding "not on the map" is one whose Supporting Events made no edge (their rows
name neither an account nor a source, say); it is
still listed in the viewer's Story walk-through.

The report's `accounts named in findings:` line lists the accounts the Findings' Accounts column names that have a
card on the map; relay it, and any `accounts named in findings, skipped` line with its reasons (a name that isn't on
the map, or that fits several cards, is matched to none). The map offers no ready-made views: it opens on the story,
and a view the analyst sets up is kept by copying the viewer's link.

A skipped row is a timeline row the builder could only have drawn by guessing a value (no host,
no time, no citation, a source it can't read). The report names them by row number, 1 the first row under the header. A row with no source isn't skipped: it is listed on its host's panel and, when it names its account, is on a line that says the account did
something on that host. That line is not a logon and not movement: never report it as either. A row with a source and
no account (a web request, a scan, a deny) is a contact line: something from that source was recorded at the host.
Never report it as a logon, access or a successful attack; relay the report's `contact, no account named:` line as
written, and read the row's own Event for what happened. Relay the
`timeline rows:` line, which counts how many rows became lines, were only listed or were skipped. Relay the `carried the contents of ... cited rows` line
too, with any count it left out and why. A skipped row is still in the timeline; fixing it is an edit to the case output, then a
re-run. Relay the zone counts, any `Host Scope Role set the zone of` line, and each `Host Scope row N not drawn`
line with its reason. Relay the `in the timeline's text` and `not in the timeline's text` lines under the IOC List, and the ones
that say an entry is too short or too common to mark in full. A host marked `IOC rows` is one whose timeline rows name an
entry: never report it as compromised for that. `not in the timeline's text` means only that the timeline doesn't contain
the value: never report it as absent from the evidence. When the report says none of the files the
timeline cites was found, say so plainly: no row's evidence can be opened from that map. Relay each source's rows and times under `what was read`, the
`case window` line (or `no case window`), what falls outside it, the `coverage of N hosts` line, and each
`Host Scope row N: couldn't parse` line: that cell was not guessed. If the builder exits with a `casemap:` error line, relay that line: it names the missing
file or columns, or the aliases rows that conflict. Relay each `aliases row N not used` line too:
that row names an account the evidence doesn't hold, so it was not drawn.

## Trust rules

- No citation, no edge. Each edge cites the tool, file and row behind it; clicking it shows them,
  and the cited rows' values as the files hold them; any of them can be checked in the cited file at that row.
- Labels are the values the tool wrote.
- Same inputs, same map, built by the script, not by a model. Anything you say about the map is
  your reading: mark it as yours and unverified.
- Nothing is fetched. `casemap.html` opens offline and the case stays on this machine.
