# CaseMAP reference: the builder and the viewer

This is how CaseMAP reads a case folder, what it draws, and what each of the viewer's controls does. The README
is the short version; each section here points at the page or module that holds the full rule.

## Running the builder

Point the builder at the case root (Python 3.9 or later, standard library only):

```
python -I casemap/casemap.py --case "<CASE>"
```

It finds what it needs by what each file is, not where it is (`docs/inputs.md`): the Master Timeline (the Story
layer) and the case's other lists by their columns, and Entra sign-in logs (JSON or JSON Lines, from Entra, Graph
or Log Analytics, or a CSV from the portal or of a Log Analytics table) by their shape or columns (the
Environment layer; see `docs/entra-signins.md`) and Azure VM lists by theirs, wherever the case keeps them. It
prints which file it took for
each and why, then how many other files also read as that role, their folders, and how they compare with the one it
took. When no file was at the usual place and a weaker rule decided, it also names up to three runners-up.
`--list-candidates` names every other file instead of counting them. `--timeline` and the other flags, or a `casemap.inputs.json` manifest, settle anything it can't. It
writes `casemap.json` (the map as data, format `casemap/2`: [how it is written](#the-map-files-format)) and `casemap.html`, one offline file, to
`<CASE>\Work\casemap\` (or `<CASE>\casemap\` when the case has no `Work` folder, or `--out`). It prints what it drew and what it skipped, and why ([The build report](#the-build-report)). Try it on `examples/hybrid-intrusion`,
a synthetic case.

Both files are written in pieces, keeping the same JSON format, indentation and page escaping. Writing holds
bounded groups of records and the fixed viewer assets, plus the largest individual text value being encoded;
it does not hold a second copy of the whole map as JSON or HTML. The map's own nodes, edges and cited rows
still take memory.

Overlapping Entra exports count each sign-in ID and agreeing time/Account/IP/App/result once, with citations
to every copy. Time compares to the whole second, only UPN-shaped user names ignore ASCII letter case, and
IPs compare as addresses. One IP address is one card however the sources spell it, and its panel lists each
spelling with its rows ([the rules](merges.md#one-card-per-ip-address)). ASN and country cite their first supporting row in file-path then row order.
Conflicting variants stay on the map and are reported per file; missing IDs never join rows. A sign-in in a
Graph export, a [Log Analytics](entra-signins.md#log-analytics-exports) export and a [portal CSV](entra-signins.md#the-portals-csv) counts once. For a Log Analytics export
the report also names columns whose values can't be read, and a query response that failed part way.
Every copy's optional Device, Tenant, user-ID and network facts survive. Each optional line cites only the
rows stating its value; all of one sign-in's lines share an input identity. The report and Case details › Inputs
separately show duplicates, core-field conflicts and disagreements between non-blank optional facts. See
[the comparison and evidence rules](entra-signins.md#overlapping-exports).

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
cited row, comparing a copy of a list with the one used, or reading a viewer asset. Recognising a file reads at most its first 64 KiB, once, under any
purpose, and that answer is reused for the rest of the build, including the one carry pass. A JSON array whose
first record does not fit is decided from the complete top-level keys already in that prefix. When those keys
are a sign-in, the normal input read takes the file. When they are not, nothing further is read. A discovered file is read only when its decision is sign-ins. Every other decision, including
a broken array and JSON Lines that are not sign-ins, stops at the prefix; the report counts the file, or names it
when something in it looks like a sign-in, and `--list-candidates` says why. A value the
decoder cannot return — invalid JSON, a number it will not convert, or nesting deeper than it can walk — is
an unreadable file when recognition sees it. The same failure on a later record of a sign-in array names
that file as incomplete: the records before it are kept, and the report and the source say the record, the
byte and how many were read, and that the rest of the file was not. When a byte that isn't text in the file's encoding comes after the
array has ended, the report says every record was read and where the damage is: no record was lost. A JSON Lines
file skips only that line.
A cited row that fails is reported. None of this stops the build. A file named in the manifest is the only other read. The position on the progress line is that read's position in the file.
Elapsed time is for the current phase. Paths use forward slashes relative to the case root; only an
output folder outside the root may show in full. Viewer assets use names under `casemap/`. Long paths shorten to fit;
byte counts include reader buffering, so they can reach the file size before all its rows have been parsed.
Input and carried JSON arrays, JSON Lines and CSV all report rows during the read.
Each input is read once, in one pass, except one that turns out to be Windows-1252: it is checked as a whole and read
again from its start (`docs/inputs.md`, Text encodings). A sign-in file is decoded one record at a time and only what the map keeps
of a record is held, so memory follows the sign-ins drawn, not the size of the file. A file's sign-ins are drawn
after its last one is read, so a file that can't be read as a whole draws nothing.
The report's first part (the walk and the file picked for each role) prints before the first input is read, so it
is there even when the build stops on an error. The rest prints when the files are written.
With stderr piped or redirected, each phase starts with a plain line and long phases add a heartbeat every five
seconds as work advances, then a final line with the completed counts. `--quiet` disables progress. Ctrl-C exits
without a traceback and names the phase and relative path it was working on, including with `--quiet`.

### The build report

The report has four parts:

1. **The inputs**: the walk, and the file taken for each role. This prints before the first input is read.
2. **`check first`**: what makes the map show less, or other, than the case's files hold. It is left out when there is
   nothing to say. It holds files that may be sign-ins and weren't read, a sign-in file read only in part, cited files that
   can't be opened, timeline rows that aren't drawn, aliases and Host Scope rows that weren't used, cells that couldn't be
   parsed, a host whose Role and VM list disagree, and findings left out of the walk-through. It also holds what can
   mislead about time: a sign-in file that may have been cut off, timeline rows far from the rest, and findings outside
   the case window.
3. **`what was read`**: each source's rows and the times they cover, the VM files, the folders evidence was found in,
   links and exclusions.
4. **`what the map shows`**: the case window and the counts.

A long list names its first few and counts the rest, and says where the rest are: `--list-candidates`, or a field of
`casemap.json`. Row numbers count from 1, the first row under the header.

- **Files not read.** JSON files that aren't sign-ins are one count. `--list-candidates` names each and says why. A file
  is named without it only when something in it looks like a sign-in: a column name only sign-ins have in the part
  that was read, or `signin` in the file's name (spaces, `_` and `-` aside). Only then does the report say the manifest can
  name it as sign-ins.
- **Cited files that weren't found.** When none of the files the timeline cites was found, the report says so in one
  line, and says when the case has no `Parsed` folder or an empty one. The page says it too, above the Activity list.
  `inputs.timeline_citations` holds the count and each file that can't be opened, with the reason.
- **Copies of a list.** Other files that read as the same role are compared with the one used: the same contents, or
  older or newer (by modified time) with more, fewer or the same number of rows. A copy that is both newer and longer than the one
  used is under `check first`, since the case may have moved on. The comparison reads at most 256 MB in a build, and says when
  it stopped there. A copied file's modified time may be the time it was copied.

### What time each source covers

A busy day may only be where an export stopped. So the report and the page (Case details › Sources) give each source's
row count and the first and last time of its rows, in UTC: the Master Timeline, the Findings Tracker (by First Seen)
and each sign-in file. On the page each also has a bar, all on one scale.

- **They are the times of the rows read**, drawn or not. A row that is skipped or is a copy still counts. They say what the
  file holds, not what was asked for when it was exported.
- **A row with no readable time** is left out of the first and last, and counted (`no_time`).
- **The export limit is a hint.** The Entra portal puts at most
  [100,000 sign-ins in one download](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-download-logs).
  A sign-in file with exactly that many records may have been cut off there, and the report and the page say so. A file
  can hold that many by chance, and one cut off somewhere else isn't noticed. The count is the file's own, before copies are
  joined or rows skipped. Blank lines, and anything after an array's end, are no records. A file that can't be read to its
  end gets no hint, since its count isn't known.
- **The case window** is the timeline's span, or what the inputs manifest sets ([inputs.md](inputs.md), Setting the case
  window). Sign-ins and findings never stretch it, because
  [coverage](zones-and-iocs.md#coverage) is judged against it. The report counts the sign-ins outside it, and names each
  finding whose First Seen is outside it, or whose Last Seen is when its First Seen isn't. A withdrawn finding isn't named.
- **Timeline rows far from the rest.** One early row can stretch the window over many empty months. The rows are
  split wherever at least 30 days are empty, and the largest group is the rest. The others are pointed out when there are at
  most 5 of them, the rest are at least 5 times as many, and the whole is at least twice as long as the rest. No row is
  dropped. The page's time range opens on the rest, and Full span shows everything.

`casemap.json` has these as `sources[].times`, `sources[].outside`, `sources[].export_cap`, `story.times`, `story.outside`
and `case_window`. A map from before them has none.

## Merges

Accounts merge only when the evidence makes it certain (the same UPN, the same Entra object ID, or the same
Windows account with ASCII case aside and a Host boundary for local names) or the analyst joins names in an
aliases file, by default `<CASE>\Work\casemap\aliases.csv` (an Analyst merge,
drawn as the analyst's).
The rules and the file's format are in `docs/merges.md`.

## Host Scope, zones and IOC badges

The case's own lists join the map: every host in the Host Scope (`Host_Scope.csv` by convention) is a node, edges or
not, with its row; every node sits in a zone (the internal network, cloud with one box per Tenant, or internet) by
fixed rules; a host is drawn on-prem, in Azure or in AWS only when a Host Scope `Role` or the case's Azure VM list
(`az vm list` JSON) says so, and its card shows which; an account that belongs to one host sits with it; a host whose Role plainly says
firewall, load balancer or hypervisor, say, has an appliance's card, and one that is an Azure subscription or an AWS
account is a box with its known hosts inside; and IPv4, IPv6, Account and Device entries in `IOC_List.csv` badge the nodes they match, cited to their rows. Every entry, hashes, domains, file names and URLs too, is looked for in the
timeline's text: the hosts and rows that name it are marked, and Case details lists them all. The same Host Scope
row says how far that host's logs cover the timeline: the card says when the host was not collected, its logs don't
cover the case window, a log was cleared, or something is still in, and the Coverage toggle tints the hosts. The
rules, including exactly how a span is read and how values match, are in `docs/zones-and-iocs.md`.

## Timeline rows: connections, contact, account activity and listed rows

From the timeline, a row with a User and a Source Host or Source IP is a connection: a logon is two edges (Source → Account →
Host), and a remote execution is one (Source → Host). A row is a remote execution when its Artifact names the
channel and its Event ID is the event: `System 7045` and `Security 4697` (a service installed, as PsExec does),
`Security 4698` and `TaskScheduler 106` (a scheduled task), `WinRM 91`, and `WMI-Activity 5857`, `5860` and `5861`
(`REMOTE_EXEC` in `casemap/casemap.py`). A row with no source isn't a connection (a process run, a file drop, a
remote execution that doesn't say from where): it is listed in time order, with its citations, on its Host's panel
and its Account's. When its User names an account, it is also account activity. A row with a source and no User is
contact.

On every kind of row, a Source Host that holds an address is that IP's card, not a Host's, unless the case itself has a
host with exactly that name ([the rule](merges.md#an-address-in-source-host)).

### Whether a logon worked

A logon's result is `success`, `failure` or `unknown`. It is read from two columns together: **Artifact**, which names
the log, and **Event ID**. Other logs reuse the numbers, so an ID from another log is `unknown`. Event, Detail, Path
and Notes are never read for it: they are free text, or about a file. The rules are in `casemap/logons.py`.

| Log, as the Artifact names it | Success | Failure |
| --- | --- | --- |
| Windows Security: `Security`, `Security.evtx`, `Microsoft-Windows-Security-Auditing` | 4624 | 4625, 4771 |
| SQL Server: `Application`, `MSSQLSERVER`, `MSSQL$NAME`, `SQL Server`, `SQL Server ERRORLOG` | 18453, 18454, 18455 | 18451, 18452, 18456, 18458 to 18468, 18470, 18471, 18486, 18487, 18488 |
| Remote Desktop sessions: `TerminalServices-LocalSessionManager` | 21 | |
| IIS: `IIS`, `IIS W3C log`, `W3SVC1` | | 401.1 |

- **The log's name** comes first in the Artifact, before any number. ASCII case, words such as `Windows`, `Event`, `Log`
  and `WinEventLog`, and an `.evtx` ending don't matter. `Security` may be followed by anything after a space. The
  others must be the whole name, so `Application MyApp` and `SQL Server Agent` aren't SQL Server. A hyphen is part of a
  name: `Security-SPP` is another log. `Application` counts as SQL Server's because that is the Windows log it writes
  logins to, as `System 7045` counts for a service install.
- **The event** is the Event ID. When that is blank, it is the Artifact's first number, as in `Security 4624 type 10`.
- **When the Artifact names no log**, a few IDs are read all the same: 4624 is `success`, 4625 is `failure`, as they always
  were, and SQL Server's failures are `failure`, because a failure takes nothing for access. Its successes, and every
  other event, need their log.
- **Another log, or no log?** An Artifact names another log when it starts with one CaseMAP knows (`System`, `Setup`,
  `Sysmon`, `PowerShell`, `WinRM`, `IIS`, `Application` for a Windows ID, and the like), has a file with exactly such a
  name, after another word or not (`System.evtx`, `EvtxECmd W3SVC.evtx`), or has a log's form: a name that starts
  `Microsoft-Windows-`, or a channel such as `Acme/Operational`, which Windows writes `Acme%4Operational.evtx`
  in a file name. Then the ID is `unknown`. Everything else names no log: a blank, a number, `Event log`, a tool such
  as `EvtxECmd`, a host, and any other file, because exports are often named for their host
  (`DC01.evtx`, `DC01_Security.evtx`, `export.log`).
- **A row with a failure's ID and a success's** (Event ID 4624, Artifact `Security 4625`) is a `failure`, so a failed logon
  is never taken for a way in. An Event ID cell that holds several IDs, none a failure's, is `unknown`.
- **Written either way.** 4768, 4769 and 4776 are logged for a check that passed and one that didn't, and 4648 only says
  other credentials were tried. They stay `unknown`. So do 4778 and Remote Desktop's 25, which are reconnections, and
  1149, which comes before the session's logon.

**IIS.** Put the status and substatus in Event ID (`401.1`), or after the log's name in Artifact (`IIS 401.1`). A status
says what became of a web request, and only one says how a logon ended:

| Status | Result | Why |
| --- | --- | --- |
| 401.1 | `failure` | Microsoft defines it as "Logon failed". |
| 401 with no substatus | `unknown` | It is also the server's ordinary first answer, asking the browser to log on. |
| 401.2 to 401.5, 401.5xx | `unknown` | The server's set-up, a file's permissions, a filter or an address rule refused it. The user may have logged on. |
| 403 and its substatuses | `unknown` | The request was refused, often after a logon that worked. |
| 200, 206, 304 | `unknown` | The page was served. It may need no logon, or be the page that says the password was wrong. |
| 301, 302, 307 | `unknown` | A login form can redirect after a good password and after a bad one. |
| Anything else | `unknown` | It isn't about a logon. |

**A failure is never access.** Attack paths, blast radius and compromise state leave every failed logon out, the
Failures switch hides its line, and with no source it is only listed. A row numbered 4625 or 18456 from another log is
`unknown` on its line, because there the number means something else, but it still never counts towards compromise state
or as activity. A line that is `unknown` can be a step of a path, and says so.

The report counts them: `logon results: 12 success, 3 failure, 5 unknown`. When any of the
unknown have a Windows or SQL Server logon event's ID that wasn't read, the next line says how many and why.
`casemap.json` keeps the counts in `logon_results`. A map built before this doesn't have them, took success from 4624
and failure from 4625 whatever the log, and still opens and checks as it did.

Microsoft's documentation:
[4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624),
[4771](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771),
[SQL Server errors 18000 to 18999](https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-events-and-errors-18000-to-18999),
[IIS status codes](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/http-status-code),
[Remote Desktop Services 21](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/ee891131(v=ws.10)),
whose message is "Remote Desktop Services: Session logon succeeded".

### What an account did on a host

A row with a User, a Host, a time and a citation, but no source, shows that the account did something on that host:
a web server's app pool wrote a file, SQL Server's service account started a command. All of one account's rows on one
host are one line, Account → Host, kind `activity`, with their count, first and last time, phases and every row's
citation. It is how a web app or SQL intrusion, which has few logons, shows on the map.

The line says only that. It never says the account logged on, or came from anywhere, or that what it did worked (its
`result` is always `unknown`, and the viewer shows none). So it is drawn unlike a logon: a double line with a ring at
the host, no arrowhead, and a pill such as `active 09:12 ×4`. It is no movement: attack paths, blast radius and
Hops never use it.

The line can put an account on the map. Before, a row with no source never made an Account; now one that names who
did it does, by the same naming rules as a logon (`docs/merges.md`), so SYSTEM, `sa`, `ANONYMOUS LOGON`, `.\name`, a service
account or an app pool stays on its own host. Findings that cite such rows are on the map and in the walk-through, and the account gets its
IOC badges and, when a finding names it, a card of its own on the story's map.

These rows stay listed only, on no line:
- A row with no User. The host's panel lists it, and no account is guessed.
- Any failed logon (above), a credential check or a lockout: Event ID 4625, 18456, 4771, 4768, 4769, 4776 or 4740,
  whatever the log.
  When Event ID is blank, the numbers in Artifact are read instead. They don't show the account doing anything on the
  host, and 4768, 4769 and 4776 are written for refusals too.
- A row whose User is only `-`, which names nobody.

### Contact: a source, a host and no account

A web request, an exploit attempt, a scan or a firewall's deny names where it came from and the host it was recorded
on, and no account. It is often the way in. All of one source's rows on one host are one line, Source → Host, kind
`contact`, with their count, first and last time, phases and every row's citation.

The line says only that the rows record the source at the host. It never says anyone logged on, got in or got an
answer (its `result` is always `unknown`, and the viewer shows none). A failed logon with no user name and a
firewall's deny are contact too, and read the same: the lists and the panel show each row's Event as written, which is
where "Failed logon" or "Denied" is said. It is drawn as a thin line crossed by ticks that stops at a bar short of the
host, with a pill such as `contact 09:02 ×4`.

It is no movement. Attack paths, blast radius and Hops never use it, and it never makes a host or account touched or
suspected, whatever the row's Confidence. A path's panel does list the sources in contact with the path's first host
before the path moved on from it, under **Contact before this**: those in the IOC List first, then those a finding
cites, then by time. They aren't steps of the path. A row can only suggest that a request led to what came next.
Asked from a source that only made contact, a path or a blast radius says which hosts it contacted and that no
logon follows from it (see [Blast radius](#blast-radius)).

Which rows are contact:
- The User is blank, or only `-`, which is how Windows and web logs write an empty field. A `-` beside real names adds
  nobody. A row that names anyone, `ANONYMOUS LOGON` included, is a logon. A remote execution stays one,
  whoever it names.
- Source Host names the source when it names another machine; otherwise Source IP does. A Source Host that holds an
  address is that IP, as on every kind of row, unless a host of the case has exactly that name
  ([the rule](merges.md#an-address-in-source-host)). Blank, `-`, `0.0.0.0` and `::` are no source.
- When the only source is the host itself (`127/8`, `::1`, `localhost`, or its own name, ASCII case aside, in either
  column, and when that name is an address too), nothing
  came from elsewhere. The row is only listed on the host's panel, as one with no source is.
- When Source IP isn't one address (`203.0.113.xxx`, an address with a port, two in one cell) and Source Host names
  nothing, the row is skipped as **bad source**. A source is never guessed.
- One address is one card, however rows spell it (`2001:db8::7` and `2001:DB8:0::7`, `::ffff:203.0.113.7` and
  `203.0.113.7`), and the same card a logon or sign-in from it has ([the rules](merges.md#one-card-per-ip-address)).

**A scan.** Hundreds of sources on one host fold into their group's one card, by the same rule as any group of more
than 24 cards. A contact's source that is in the IOC List, or that a finding of the walk-through
cites, keeps its own card beside it, under **Notable IP addresses** (or **Notable hosts**). When sources that only
made contact are what took a group past 24 cards, so does every other card in it.

### Every row, counted once

The report counts every timeline row once, on every run: `timeline rows: 17 read, 14 became lines (1 connections, 1
contact only, 12 account activity on a host), 3 only listed, 0 skipped`. `casemap.json` keeps the same counts in
`timeline_rows`, and each row's place on its lines in `connections[].occurrences` or `rows[].occurrences`. A map built
before contact or activity lines existed doesn't have those counts, and still opens and checks as it did: in one built
before contact, these rows were skipped with the reason "no account".

A semicolon-separated User makes one logon per account with the same citation. Built-ins, SQL `sa`/`dbo`, `.\user`
and explicit `HOSTNAME\user` names stay on their own Hosts; cards show the Host while keeping the evidence
name. A remote Source Host wins; otherwise a remote Source IP wins over a blank or loopback Source Host.
Loopback (`127/8`, `::1`, Source Host `localhost`) means the row's own Host only when neither field names
a remote source. Naming, tracker
host qualifiers, Account IOC matching and saved-link compatibility are specified in `docs/merges.md`.

## Compromise state and dwell

Each Host and Account carries a case-wide `compromise` assessment: touched, suspected, clean or unknown. Its card
shows a quiet state mark and dwell; its panel shows each source's First Seen, Last Seen and dwell in UTC with
citations. Filters never change this assessment. Dwell is the interval between observed attacker activities,
not proof of continuous access. A single instant has dwell 0s; missing, invalid or reversed dates have no dwell.

Host Scope's optional `Status`, `First Seen (UTC)` and `Last Seen (UTC)` columns supply one assessment. Status
`touched`, `suspected` and `clean` are recognized, as is `not seen` (shown as clean with that original Status).
`not collected`, missing and unrecognized statuses remain unknown. Status matching ignores surrounding whitespace
and case. Clean is an analyst assessment, never inferred from the absence of activity.

A First Seen or Last Seen is read when it is `YYYY-MM-DD HH:MM:SS`, and also when it is that time written with a `T`
between the date and the time, with a fraction of a second (dropped), with a `Z`, or with an offset such as `+02:00`
(converted to UTC). With no `Z` or offset it is UTC, as the column says. The assessment then holds the time in UTC as
`YYYY-MM-DD HH:MM:SS`. A blank cell says nothing, and is no error. Anything else is not a time CaseMAP reads: a time
with no seconds (`2026-11-03 14:02`), a date alone, another order of day and month, a day no calendar has, or words.
It is never guessed at or completed. The assessment keeps the cell as written and names that end in `unread`, the
build's report says so under "check first" with the Host Scope row, `lists.host_scope.unread_times` lists the cell
(`row`, `column`, `value`), and that end is not compared with the timeline's.

The other source is the analyst's Master Timeline (the Story), only its cited, usable rows drawn or listed on
the map, excluding failed logons (see Whether a logon worked) and contact, which names nobody. Bulk Environment sign-ins never establish compromise. A row
contributes to its target Host, its named Source Host, and its User's Account when that Account exists on the map,
after merges. A Source Host that holds an address is an IP, which has no state, so that row gives none to its source.
`Confidence` confirmed (case aside) makes a node touched; other confidence values make it suspected.
Each timeline endpoint keeps all tied timeline rows and their evidence citations; its state cites the earliest
confirmed row, or the earliest activity when none is confirmed.

In `casemap.json`, each assessment's `sources` keeps Host Scope and timeline intervals separately, each with its
own `dwell_seconds` when valid. `disagreements` flags unequal usable first or last times and unequal known states.
The panel explicitly says **Sources differ** and shows both. The card says **Dwell differs** when times disagree.
When a Host Scope time is not one CaseMAP reads and the timeline has activity for the card, the card says **Dwell
unchecked** instead of the timeline's dwell (a known difference in the other time still says **Dwell differs**), and
the panel says which Host Scope time it is and shows it as written.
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
JSON arrays and Log Analytics query responses are decoded one item or row at a time; JSON Lines keep
their physical line numbers, blank lines included.
A cited file in UTF-16 or Windows-1252 is scanned from its start each time: no offsets are cached for it.
CSV UTF-8 validation covers exactly the prefix through the last requested record: invalid bytes before its
end make the file's requested rows unreadable, unless the file is Windows-1252; invalid bytes after it are ignored, even if already buffered.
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
the rest show their count and first and last times within it. The range opens on the whole span, or,
when a few timeline rows are far from the rest, on the rest: the panel says so, and Full span shows everything.

**Play** (or Space) steps through the story. It holds From and moves To to each finding's First Seen in order, then to
the end of the span, so each stop shows what had happened by then, and the panel says which step the stop is. There is
one stop for each moment of the story, never one for each time on the map, so a case with thousands of sign-ins plays
in as many seconds as its story has steps. The speed is stops per second: one at 1×, four at 4×. Space pauses and goes
on; pressed at the end, Play starts again from the first step. While Play is on a stop, that
stop's own steps show their failed attempts even with Failures off, as an open walk-through step does, so a first
step that is a failed attempt is drawn; the next stop takes them back, and the Failures switch is never changed.
A finding first seen before every time on the map stops at the first time, and one first seen after the last at the
end of the span: each is named at its stop, and its lines come in at their own times. A case with no findings plays every time on the map, as long as there are 60 or fewer; with
more, Play is off and the panel says there is no story to play.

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
A step about a failed attempt draws its own failed lines while it is open, whether Failures is on or off, and
they go again with the step: the walk-through never turns Failures on.
A mapped finding stays a step even if another filter or the time range hides its edges: the step says so and
offers to reveal them. The card sits above the
colour key, and clear of the side panel, so Next and Back stay clickable. When the key would squeeze the
card, it folds to a one-line Key control, which the analyst can open again when Next and Back still fit.
The action row comes first, then the zoom bar, then the Key: a side panel narrows before any of them
overlap, and the Key hides before the zoom bar does. The rule in full is in
`casemap/story.py`.

## The Activity list and its filter

The panel's Activity list has a filter, **All · Story · Findings**, that changes the list and never the map. It
opens on Story when the timeline has a row to list, and on All when it has none. A link is read as it always was:
one that names no filter (`act=`) means All, so a link saved before opens as it was saved, and a link copied from
the opening view says `act=story`. **Case details** (the counts, the case lists, the sources and the inputs) is a closed
section above the list, so it is never under the rows. All
lists every row the map draws, following its filters and the time range. Story lists the whole Master Timeline in
the time range, a row at a time, with each row's Event as written, the rows that aren't connections included (a
process run, a scheduled task; one that names its account opens that account's activity line), and the rows the map
skipped (an empty Evidence cell, no Host), marked skipped with the reason and never drawn. Findings lists only the timeline rows a finding cites, each tagged with its
Finding IDs, as the case's findings timeline; a finding none of whose events is a timeline row is listed on its own,
at its First Seen. A finding the walk-through leaves out (no Supporting Events, a First Seen that isn't a time)
tags the rows its events name just the same (with its ID, or its tracker row, "row 9", when it has none), and is
listed on its own, with why, only when it names none (with no usable time, last, under No usable time); only a
withdrawn finding is never listed. The full span reaches every row and finding; a narrowed range says how many it
leaves out. A row whose edge is drawn opens that edge; any other opens its Host. Switching the filter never changes
the map: a card or line picked stays picked. The map carries the connections, with their Event and Detail, in
`connections`, the rows that aren't connections in `rows`, the rows it skipped, as written with why, in `skipped_rows`, and the findings the walk-through leaves
out, with the timeline rows they name, in `story.excluded`.

## The story's map

Every case opens on its story: the attacker's path, and the network it ran through. Nothing is left out of the file,
and the whole map is one click away.

- **What has its own card.** Every Host, appliance and cloud account, where it lives, touched or not, however many
  there are: the story's map never folds a group of them for its size, as the whole map does past 24. An IP, Account,
  App or Device has its own card when the case names it: a Story line touches it, a timeline row names it, the IOC
  List names it, a finding names it, or the builder marked it to keep (a source that did more than make contact).
- **What a finding names.** The ends of the lines its rows draw, the accounts in its Accounts column, and any card
  whose name its text holds: the card's label, a name merged into it or another spelling of it, whole, in any case
  and however short. `sa` is named by "used sa." and "(sa)", and not by "usage" or "SAP01". An account is also
  named under a domain or as a UPN: `CORP\sa` and `sa@example.com` name `sa`, and `CORP\jdoe` names
  `jdoe@example.com`. A bare word never names an account the logs give with a domain ("the administrator
  password" does not name `CORP\administrator`): put the account in the finding's Accounts column.
- **What is rolled up.** Everything else is what only the bulk sign-in logs name. It is kept off the map, as a **roll-up** for
  each zone and type, with a count: IPs by what their sign-ins did (`only failed`, `failed, then got in`, `signed in`,
  `no clear result`), and the other accounts, apps, devices and tenants. A roll-up has no card and no lines on the map until it is opened.
  The panel's **On this map** section lists every roll-up with its count and an **Open** for each, in one plain list
  that ranks none of them; a roll-up's name there lists its cards.
- **Two kinds of roll-up are drawn, as one card with its lines**, because the case names their cards: sources that
  only made contact, when there are too many to draw each (a scan), and named cards past 24 in one zone and type
  ("14 more IPs the case names"). The 24 drawn are the ones a Story line moves through first. Nothing the case
  names is ever kept off the map.
- **Opening and closing.** **Open** draws a roll-up's cards and lines, and **Roll up** takes them off again and fits
  the story to the window as it opened. The link carries what is open.
- **Opening a big roll-up.** A roll-up of more than 24 cards opens as a block of cards in a frame of its own under
  the map, named for its zone ("Internet · IP addresses: only failed"). The story's cards and lines stay exactly
  where they were, and the page shows them with the block's first rows under them; the panel says how many cards
  are past the edge of the view, and **Fit** (or F) steps out to all of them and back. The cards of such a block
  draw no lines, as when they were rolled up: picking one in a list, a search, a row of the Activity list or a
  path brings that card beside the story with its lines.
- **Bringing a card back.** A search still finds a rolled-up card: Enter brings that card onto the map, alone. So
  does picking it from a list, a walk-through step or a path that needs it, and so does a link whose IP filter
  names it. The link keeps it there (`keep=`).
- **The whole map.** **Show the whole map**, or Whole map in the list of views, draws every card in its own group:
  IPs by network, and every account, app and device. **Back to the story** returns. A map too big to fit
  at the farthest zoom (4%) opens fitted to the story's cards instead: as many of the cards the Story lines end
  at as stand near enough each other to be read together (with no Story line, the hosts in scope). The panel says
  how many of them that is and how many cards are past the edge of the view, and **Fit** steps out as far as the zoom
  goes and back. A map that fits opens whole, however small.
- **A story too big for a window.** A timeline of hundreds of rows can give the story's map hundreds of Story lines
  and cards, far more than any window shows at a size that reads. When the story would fit only at under 10%, the
  page opens fitted to the start of the story instead: the first finding's first card, and each card after it in
  the findings' order that the window can show with those at 40% or more (with no finding that cites a line, the
  Story lines' cards in time order). The panel says how many of the story's cards that is and how many cards are
  past the edge of the view, and **Fit** steps out to the whole map and back. A line is 1.75 px wide on screen
  however far out, but never wider than the room the layout keeps clear beside it, so no line is drawn over a
  card; on such a map, zoomed far out, the lines are thinner than that.
- **Laid out to be read.** On the story's map a group of seven cards or more may stand its untouched cards beside
  the ones a line touches, and the cloud zones stand in one
  column, when that makes the map read larger in a small window. Below 70%
  zoom a card shows its name alone, larger. The whole map is laid out as it always was.
- **Hundreds of hosts in scope.** Every host in scope keeps its card, in its own zone's box, however many there
  are. When more than 24 cards of one group have no line (the servers the story never reaches), they stand in a
  block of short columns under the group's cards that do, and the story's cards and lines are laid out as if the
  block were not there. A group with more than 24 cards and no line at all stands at the foot of its zone's
  box. More than six boxes that no line enters (a cloud account in scope has a box of its own) stand in rows
  under the map. A zone that holds a block has a column of the map to itself. When another zone stands to its
  right (servers in Azure, with the internal network beyond them), the block stands under the row of zones
  instead, in a second box with the zone's name and "continued", starting under the zone's own left edge, and
  then every zone's block stands there, one under another. The zone's box in the row holds the cards the story
  reaches, no line crosses a box it has no card in, and the page opens as large as it would without those
  hosts. A zone none of whose cards has a line stands under the map whole. The second box is usually wider than
  the story above it, so the whole map has empty space to the right of the story. When the whole map would then be too
  small to read, the page opens fitted to the story, with the first rows of the block showing under it and the
  rest a drag or a zoom out away. The panel's **On this map** says how many more hosts are on the map past
  the edge of the view as it stands: the count follows a drag or a zoom, and with every card in view the line is
  gone. **Fit** (or F) pressed on the opening view steps back to show the whole map, and pressed again returns to
  the story.
- **No story.** A case whose timeline and findings draw no line opens the same way, with every host in scope, and
  the panel says there is no story to draw.

## Saved views

A **saved view** is kept in the page's link: the time range, Failures, Story only, the IP filter, the search, the
focused cards, the selection, the collapsed groups, Hops, Coverage, zoom and pan, the walk-through's step and the Activity
list's filter are written into the URL fragment (`casemap.html#view=...`) as you change them, so copying the link
keeps the view and opening it restores it. A link says the zoom, the place and the size of the canvas it was made
in, so a window of another size shows the same region of the map, fitted to it, and nothing the link showed is cut
off. The viewer saves nothing. A link starts with the view it is built on:
`view=story` is the story's map, which is also what a page with no link opens on; `view=map` is the whole map, and
means what it always has, so a link made before the story's map opens every card, fold, zoom and place it was saved
with. The panel's Saved view section offers those two, and says Custom view once you change anything. To see one
account's lines alone, select its card and choose **Show only** its edges in the panel; to see the story's lines alone, tick
**Story only** in the toolbar. Either is kept in the link like any other setting.

The viewer once offered ready-made views as well: Story only, and a footprint for each Account named in the Findings.
They are gone: each opened the whole map, which on a big case is too small to read, and the story's map does their
work. A link made for one (`view=story-only`, `view=footprint:...`) opens the story, and the panel says so. The map
still records which Account each finding names (`views.ready` in `casemap.json`); the story's map uses it to give
that Account a card of its own.

A link is read as untrusted: anything in it this map doesn't have is left out, and the
panel says so. The rules are in `casemap/views.js`.

## Blast radius

From a card's panel, **Blast radius** lists the other cards it can reach at or after a **Start moment (UTC)**.
It starts at the first row the map shows (the start of the time range), the same moment **Path from here** starts
at, so the two list the same cards; each panel says which moment that is. **First attacker row** starts it instead
at that card's first usable attacker row in the Story, including a listed row (never Host Scope's assessment or a
bulk sign-in), and **First row on the map** goes back. You can enter any UTC moment, including one between the
map's times or outside its span.

The search follows lines forward in time, allowing equal times; failures, interrupted sign-ins, account activity and
contact make no moves.
It uses only rows the current filters and time range show. Each card is listed at its earliest arrival, with ties going to fewer moves. One input row
or sign-in record is one move, including all its lines through an Account; the search never switches to a different
input while passing through an Account. Starting from an Account allows any of its outgoing inputs. Hops on and
off therefore reach the same cards at the same times.

The map lights the start, the reachable cards and their earliest paths, dimming the rest. On the story's map every
reachable card is drawn while the radius is shown: one inside a roll-up is brought onto the map, as a search brings
one, and goes back into its roll-up when the radius is cleared. The link keeps them there (`keep=`), so a copied
link opens with the same cards. A big case can reach over a hundred accounts held in roll-ups: each is drawn all the
same, and the map takes a few seconds to lay out again, saying so while it does. A collapsed group is lit
when it contains a reachable card; the panel lists individual cards, and **Show more** continues a long list.

A card that only made contact reaches nothing, and the panel says so: "This IP contacted 2 hosts; no logon follows
from it", with the hosts named, each opening its contact line and rows. The radius lights those contact lines, drawn
and labelled as contact, and not the hosts: nothing is followed on from them, even when a logon left one of them
later, because contact is not proof of access. **Path from here** says the same of such a card, and lights
the same lines while you pick a target and when no path is found. A card that both
moved and made contact lists the contact apart, under **Contact, not moves**.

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

### The map file's format

`casemap.json`, and the copy of it inside `casemap.html`, say their format in `"format"`. The builder writes
`casemap/2`. The viewer also opens a `casemap/1` map, the format before it, so an older page or file still works.

The two hold the same map. `casemap/1` writes each line's evidence as objects: an edge's `citations` are
`{"tool", "file", "row"}`, and its `occurrences` (one for each time the line was seen) are
`{"time", "cites", "input"}`, with a `phase` when the row has one. A hop's occurrences carry `folds` in place of
`input`. A case with many sign-ins on few lines repeated the same path, tool and key names once a sign-in, so the
file's size followed the evidence and not what is drawn. `casemap/2` writes those two lists **packed**, and
nothing else differently:

```
"format": "casemap/2",
"tables": {"files": [...], "tools": [...], "times": [...], "phases": [...]},

an edge's or a hop's
"citations":   [[tool, file, row, row, [first, last], ...], ...]
an edge's
"occurrences": [[time, input, cite, ...], ...]
a hop's
"occurrences": [[time, [fold, ...], cite, ...], ...]
```

- `tables` holds each file path, tool name and phase name once, and every distinct time once, in order. Every
  other number is a place in one of them, counted from 0.
- A citation block is one tool and one file, then the rows cited from it, in the order the citations had. Three
  or more consecutive rows are written `[first, last]`. A new block starts when the tool or the file changes, so the
  citations keep their order and their places: citation 0 is the first row of the first block.
- An occurrence is its time, its `input` (a hop's: its folds), then the place of each citation it cites. One with a
  phase ends with a negative number: `-1` is the first phase in the table, `-2` the second.

Nothing is left out or summarised: unpacking gives back the `casemap/1` map exactly, with every occurrence, every
citation in its place, and every `input` and phase. On a case of 378,000 occurrences and 1.5 million citations on
2,600 lines, `casemap.json` went from 341 MB to 51 MB and the page from 219 MB to 44 MB. The file still grows with
the evidence, by a few bytes for each citation.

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

A card's timeline rows and the Activity list are paged the same way, 400 rows at a time, without Copy all: a line
above each says which rows are on screen and out of how many. The pages you open on a card stay open while it is
selected, through a filter or a new time range. In the Activity list, a line, a row number or a link that opens a row
far down draws that row's page, not the rows before it; Show earlier adds the page before, and First rows goes back to
the start. J and K carry on past either end of the page. When the filters or the time range change the list and none
of its rows is open, it goes back to its first page.

## How to read this map

The **?** button on the toolbar, or the ? key, opens a short pop-up for someone who did not work the case, such as
a client's counsel: what the boxes and cards are, what a line and its colour mean, what is rolled up and where its
counts are, how to move, that a click shows the evidence behind a card or a line, and what Walk through and Play do.
It reads in about a minute.

It says only what the open map has, as the page stands. It names the zones that have a box and the kinds of card on
the map now, so a case with no cloud says nothing of one, and the whole map names more kinds than the story's map.
Lines are explained only when one is drawn, and roll-ups, the walk-through and Play only when the side panel has a
roll-up to open, a walk-through to start and a Play that can be pressed. Of how a line looks it says
only what is true of every such line drawn now: the bright lines are the story and their colour shows the phase, a
red, dashed line is a failed attempt whatever its phase (said while one is drawn, by the Failures switch or by a
story step), and the duller lines are other activity from the logs. For the rest it points at the key. While the
Failures switch is off and has failed attempts to show, it says they are hidden until it is ticked. When cards are
faint because all their lines are hidden, it says so; not when a search, a step or a lit IP is what dims them.

Esc, ?, its Close button or a click outside closes it, and focus goes back to where it was. While it is open no key
or click reaches the map: the selection, the view, the time range, a walk-through's step and the link stay as they
were. It never opens by itself, and it is not kept in a link.

## The viewer's look

The viewer's look and motion are ported from floorplan (MIT); ELK (EPL-2.0) lays it out, and Inter and
JetBrains Mono (OFL) set its type, all inlined and dark only. Click a card to see its edges; double-click a group
to open or collapse it. A click on an IP's card selects it like any other card; lighting one IP's activity is the
toolbar's IP filter, and stays on until it is set back to All IPs. The filter lists the IPs that have a card of
their own on the map as it is drawn, and counts the rest on a last line; search for one of those to bring its card on. As the window narrows, the search field shrinks first, then the filters move into one
menu beside the panel button, and the case name shortens with an ellipsis. The CaseMAP name stays whole, and
every filter stays reachable from the keyboard and in a saved view.

A line's time and outcome pill sits on a clear part of its route. When the route is too short, the pill moves
beside it, keeping its full label and staying clear of every card, including cards dimmed by a filter. The same
rule applies to pills revealed by a hover or selection on a large map.

With Hops on, a hop's label is the only place its account is named, so while 40 hop lines or fewer are shown the
map is laid out with each hop's line long enough to carry its label, and the label lies on that line with no other
line under it. Zoomed out, where every other pill is hidden, a hop's label stays as the account's name alone,
about as large as a card's name; its time, outcome and count come back as the map is zoomed in. An account that a
shown hop names keeps its card lit and says how many hops are its own, and a walk-through step counts a logon drawn
as one line as one move. Turning Hops on or off lays the map out again and fits it as the page opens: with a
walk-through step open, on that step.

The hops between the same two cards are drawn on one line, so they share one label: up to two account names, then
how many more (`CORP\adm-backup, CORP\svc-sql +18 accounts`), the accounts the story's steps name first, then by
first time. Zoomed in, it also gives the line's first time and all its rows. Pointing at the line lists every account;
a click picks one hop, whose panel lists every hop on the line by account, and each click again picks the next. Hops
the other way between the same two cards are another line, with a label of its own.

The label is about the hops of its line that are shown, and of those the ones a search matches, the IP filter lights,
or a selection lights (a picked hop, a card's lines, a walk-through step, an attack path, a blast radius): it names
those accounts alone and counts their rows. So it changes with the time range and Play, the phase filter, Failures
and Story only as its hops come and go, it is drawn whenever one of them is, and it is gone only when none is.

A pill belongs to its line wherever it sits: pointing at it lights that line, and a click on it picks that line.

## Installing on the case machine

`casemap/` is also a skill (`casemap/SKILL.md`): a case session runs the builder and relays its report. Copy the
`casemap` folder into the case machine's skills folder, beside the other DFIR skills. It needs only Python 3.9 or
later.
