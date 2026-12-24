# Entra sign-in logs: what the Entra adapter reads

The Entra adapter (`casemap/entra.py`) draws the Environment layer from the Entra admin center's sign-in log
downloads: Monitoring > Sign-in logs > **Download > JSON**, one file per tab (user sign-ins interactive and
non-interactive, service principal sign-ins, managed identity sign-ins). That's how the azure-collection playbook
(§4) collects them. It also reads the same sign-ins exported from a Log Analytics workspace
([below](#log-analytics-exports)), and the [portal's CSV downloads](#the-portals-csv). This page says what the adapter reads, where each field was confirmed, and what couldn't be.

## Sources

- **Download:** [How to download logs in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-download-logs).
  It confirms JSON and CSV downloads, timestamps in UTC, up to 100,000 sign-in records per file, and that the
  download holds every field whatever columns are shown. It lists the download options: interactive,
  non-interactive, application (service principal) and managed identity sign-ins.
- **Record fields:** the Microsoft Graph `signIn` resource,
  [beta](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta) and
  [v1.0](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0), with
  [`signInStatus`](https://learn.microsoft.com/en-us/graph/api/resources/signinstatus?view=graph-rest-beta) and
  [`deviceDetail`](https://learn.microsoft.com/en-us/graph/api/resources/devicedetail?view=graph-rest-beta).
- **Error codes:** [Microsoft Entra authentication and authorization error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes).

## Not confirmed, and how the adapter copes

- **The file's top-level shape.** Microsoft's pages don't describe the downloaded JSON's structure. The adapter
  reads a top-level JSON array of `signIn`-shaped records, and a citation's row is the record's position in that
  array, counted from 1. It also reads JSON Lines (below). A file of any other shape isn't read as sign-ins;
  the build report counts it, and `--list-candidates` names it with its reason.
- **The file names.** The pages don't document the default names, and the person downloading may change them, so
  the adapter ignores names. It finds files by content (below). The example case's names
  (`InteractiveSignIns_<from>_<to>.json` and so on) are invented.
- **That the download uses the Graph field names.** Assumed: the field names below are Graph's. If a real
  download differs, the record is skipped with a reason (it is never drawn with a value from another field).

## Finding the files

Each shape below is read in UTF-8, UTF-16 or Windows-1252 (`docs/inputs.md`, Text encodings).

Every `*.json` and `*.jsonl` file anywhere under the case root uses one shared content test (`json_format` in
`casemap/discover.py`), ignoring a leading byte order mark and whitespace within the first 64 KiB: `[` selects a
top-level array, `{` selects JSON Lines, or a
[Log Analytics query response](#file-shapes) when that is what the object is. The suffix never decides the format. The test reads that prefix once
and reuses the answer for the rest of the build. An inputs manifest can name the files instead (see
`docs/inputs.md`); they use the same test.

One object is read as the array it wraps: a
[Microsoft Graph list response](https://learn.microsoft.com/en-us/graph/api/signin-list), `{"@odata.context": ...,
"value": [...]}`, when the items of its `value` are sign-ins. That is what `az rest`, `Invoke-RestMethod` or a saved
Graph Explorer answer writes. A file can hold several such pages one after another (each page of a paged query,
appended): the rows count on through them, so a citation's row is the record's place in the whole file. The pages are
judged together, as the one array they are read as, so a page with no items doesn't hide the pages after it. When
every page is empty and the first one's `@odata.context` names `signIns`, the file is a sign-in export that holds
none: it is listed as read, with 0 rows. An empty response that doesn't say what it lists is other JSON.

A file of pages says when it is not the whole list, each under "check first" in the report:

| The file holds | What happens |
| --- | --- |
| an error response where a page would be (an object with `error` and no `value`, such as `{"error": {...}}`: a request that failed), first, last or between pages | it is passed over and the pages on either side of it are read, their rows counting on. The source says how many there were (`error_pages`) and is marked `partial`, and the report says the sign-ins they would hold are missing. A file of error responses alone doesn't say what it lists, and is other JSON |
| any other object with no `value` array where a page would be (a `value` that is null, text or an object) | the pages before it are drawn and the read stops there: the source is `incomplete`, at the record that would have come next. Pages after it are not read |
| anything else after the last page (an array, text) | the same: `incomplete` from there |
| a last page that is cut off | `incomplete`, as a cut-off array is |
| a last page with an `@odata.nextLink` | every record is drawn, and the source is marked `more_pages`: the export stopped before the end of the list |
| an `@odata.count` that isn't the number of rows in the file | every record is drawn, and the source carries the count (`stated_rows`). Reported, never a reason to refuse the file |
| an object with no `value` that is no error response, first | not read. The report names the file when it holds the fields of a sign-in |

An array *of*
pages (`[{"value": [...]}, ...]`), and a wrapper with another name than `value`, are not read: the report names such a
file under "check first" when it holds the fields of a sign-in.

Graph returns only interactive user sign-ins unless the query asks for the others (`signInEventTypes`, on the beta
endpoint), so a Graph export with nothing but interactive sign-ins may be the query and not the tenant.

For arrays, discover.py offers each file to the adapter. The adapter takes it when any of the first 100
complete values is an object with `createdDateTime` and either `ipAddress` or `status`. (A Graph or `az` list of
users or apps also has `createdDateTime`; the second test keeps those out.) Those values are taken from the
64 KiB prefix, so a list of other records is rejected without reading the rest of the file. Recognition never
reads past that cap. Any of those values, not just the first, can identify the file, so a metadata object or a
malformed first record does not hide the records after it when that value fits in the prefix. When the first
record is cut off, the complete top-level keys already in the prefix decide it, by the same test as a whole
record. A key inside a nested object or array, or text inside a string value, does not count. If those keys are
a sign-in, the normal input read takes the file. If they are not, the file is not read. When something in the part
read, or the file's name, looks like a sign-in, the report names it and says the manifest can name it as sign-ins
([The build report](reference.md#the-build-report)); otherwise it is counted. A later record cut off the same way is
treated alike. A discovered file is read only when its decision is sign-ins. Every
other decision stops at the prefix. An array the prefix classifies as broken, of any size, is an
unreadable JSON file and is not read; the build continues. A value the decoder cannot return (invalid JSON,
a number it will not convert, or nesting deeper than it can walk) is that unreadable file when the prefix
sees it. The same failure on a later record of an array already recognised stops that file: the records
before it are kept, and the report and the source name the file as incomplete (the record, the byte, the
file size, and how many were read) and say the rest was not read. It is not counted as one skipped row.
When the array has ended and a later byte is not text in the file's encoding, every record is kept: the report and the source give the
byte and how many records were read, and name no record, because none was lost.
The file is read once, one record at a time, and its records are drawn only after the last one is read.
A JSON Lines file skips only the bad line and keeps reading. A cited row that fails is reported. None of
this stops the build. A file the manifest names is still read as named,
whatever the prefix says. A file the prefix can reject as other JSON is counted, not named. Files are read in order
of their path under the case root, so the map is the same on every disk. Citations name the file relative to
`Parsed` when it is under the root's `Parsed` folder, and relative to the case root otherwise, with `\`
separators, like the case outputs' citations, and the record's 1-based position.

### JSON Lines

Sign-ins exported some other way often come as JSON Lines, one record per line: Graph exports, `az` output piped
through `jq -c '.[]'`, SIEM exports. For a file whose content selects JSON Lines, discover.py offers it
when its first 3 non-blank lines in that same prefix each parse as a JSON object with `createdDateTime` and
either `ipAddress` or `status`. A line cut off at 64 KiB is not judged. The adapter reads a discovered JSON
Lines file only when that decision is sign-ins; every other line decision stops at the prefix, and
`--list-candidates` says why. A file the manifest names is still read. Lines that are read go a line at a time, with the same
test on the first 100 records as for an array. JSON Lines saved as `.json` work the same way as `.jsonl`, and an array saved as `.jsonl`
is still read and cited as an array. A file that fails discovery's line test is counted in the report, and named when it looks like sign-ins.

- **Lines** are split at `\n` (a `\r` before it is whitespace), and a byte-order mark before the first line is
  dropped. A blank line is no record.
- **Citations** name the file, as above, and the record's **line number**: 1 is the file's first line, and blank
  lines are counted, so a citation points at the line an editor shows. The citation's tool is
  `Entra sign-in log (JSON Lines)` (an array's is `Entra sign-in log (JSON)`), and its record is carried into the map
  like an array's.
- **A line that isn't JSON** (cut off, or not text in the file's encoding) is skipped and counted under `entra: unreadable JSON line`; the
  rest of the file is still read. The report names it by line number under the file
  (`line 4 not JSON: skipped`), and the map lists each such file in `inputs.roles.entra.malformed` with how many
  lines and the first 20 line numbers. A line that is JSON but not an object is `entra: not a record`, as in an
  array.

## Log Analytics exports

The same sign-ins, sent to a Log Analytics workspace (Microsoft Sentinel uses one) and exported as JSON from a query,
are read as well, and draw the same map. They are found by their columns, whatever the file is called. A row has the
sign-in shape when it has `CreatedDateTime` and either `IPAddress` or `ResultType`, so a query that uses `project` must
keep those. `TimeGenerated` is never used instead of `CreatedDateTime`: Microsoft says it is when the record reached the
workspace.

### Tables

Each column below was checked against Microsoft's reference for each table:
[SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs),
[AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs) and
[AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
[AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs)
has every column read here that the service principal table has, except the ASN, so it is read too. A row whose `Type`
column names any other table (`ADFSSignInLogs` has similar columns) is skipped and counted.

| Column | Read as | Tables that lack it |
| --- | --- | --- |
| `Id` | `id` | |
| `CreatedDateTime` | `createdDateTime` | |
| `ResultType`, `Status`, `ResultSignature` | `status.errorCode` (below) | `Status`: service principal, managed identity |
| `UserPrincipalName`, `UserId`, `HomeTenantId` | the same names | service principal, managed identity |
| `ServicePrincipalName` | `servicePrincipalName` | non-interactive |
| `IPAddress` | `ipAddress` | |
| `ResourceDisplayName` | `resourceDisplayName` | |
| `DeviceDetail` | `deviceDetail` | service principal, managed identity |
| `ResourceTenantId` | `resourceTenantId` | service principal, managed identity |
| `AutonomousSystemNumber` | `autonomousSystemNumber` | managed identity |
| `LocationDetails` | `location` | |

Three columns look usable and aren't. `TenantId` is the workspace's ID. `ResourceOwnerTenantId` is the tenant that owns
the resource's app, not the one signed in to. `Location` is a country in `SigninLogs`, but the other tables' references
call it "the region of the resource emitting the event".

### File shapes

| Shape | Where it comes from | A citation's row |
| --- | --- | --- |
| An array of objects | [`az monitor log-analytics query`](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics), or a script that converts rows to JSON | the object's place, 1 the first |
| JSON Lines | Log Analytics [data export](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-data-export) to a storage account, `jq -c '.[]'` | the line number |
| A query response: `{"tables": [{"name", "columns", "rows"}]}` | the [query API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/response-format), as `curl` or `az rest` saves it | the row's place, 1 the first, counted on through every table |

- A query response cites as `Entra sign-in log (query response)`. Its carried row shows each value beside its column's
  name. A row that hasn't one value per column is skipped as `entra: not a record`, since its values can't be placed.
- A response is recognised by the columns of the tables that the file's first 64 KiB holds. Each table's `columns` must
  come before its `rows`, as Microsoft documents.
- A response can carry an `error` of its own when its query failed part way. Its rows are read, the source is marked
  `partial`, and the report says sign-ins may be missing.
- A response that stops being readable is reported as an array is: as damaged at a row, or as damaged after its tables.
- A response with sign-in columns and no rows is listed as read, with 0 rows.
- Not read: the retired batch API's `{"responses": [...]}`, a single object that isn't on one line (PowerShell's
  `ConvertTo-Json` writes one when a query returns one row: make it an array), and records sent straight from
  Entra's diagnostic settings to storage or an event hub, whose fields sit under `properties`.
- A table saved as **CSV** is read too: see [A table saved as CSV](#a-table-saved-as-csv).
- **Names in another letter case.** A Graph record saved by PowerShell (`Get-MgAuditLogSignIn | ConvertTo-Json`)
  writes every name with a capital: `CreatedDateTime`, `IpAddress`, `Status.ErrorCode`. It is read as a row of these
  tables is, with letter case set aside for the columns read and for `errorCode`, `deviceId`, `displayName` and
  `countryOrRegion` inside the objects. There `Location` is Graph's object and gives the country; in the tables it is
  text, and `LocationDetails` is used. The resource's ID is `ResourceIdentity` in the tables, where `ResourceId` is the
  log's own Azure resource (a path, never used); in a Graph record it is `ResourceId`.
- **One sign-in can be several rows.** Microsoft says a sign-in Entra shows as one line can be several rows in Azure
  Monitor (each step of a multifactor sign-in). Rows that share an `Id` and agree are counted once; see
  [Overlapping exports](#overlapping-exports).

### Values

- **Objects.** `Status`, `DeviceDetail` and `LocationDetails` are dynamic columns in `SigninLogs` and text in the other
  tables. An object and the same object as JSON text are read alike.
- **Nulls.** `az monitor log-analytics query` turns every value into Python text, so a null becomes the text `None`
  ([its source](https://github.com/Azure/azure-cli-extensions/blob/main/src/log-analytics/azext_loganalytics/custom.py)).
  In a Log Analytics row, `None` is therefore an empty value in every column. Otherwise two rows with no ID would both
  have the ID `None`, and count as one sign-in.
- **Time.** The workspace keeps fractions of a second. They are dropped, as they are for Graph.
- **Result.** `ResultType` holds the error code: the `SigninLogs` reference says so. The other tables' references say
  "Success or Failure", though Microsoft's own
  [example query](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/aadserviceprincipalsigninlogs)
  for one compares it with 0. Both are read. `Success` is code 0. `Failure` takes its code from `Status.errorCode`, or
  else from `ResultSignature`, and with neither the row is skipped as `entra: no status`. When `ResultType` and
  `Status.errorCode` give different codes, the row is skipped as `entra: result columns disagree`.
- **Values that can't be read.** A row whose time, account, IP, app or result can't be read is skipped and counted (see
  Skipped records). When only `DeviceDetail`, `LocationDetails` or `AutonomousSystemNumber` can't be read, or one of the
  two result columns can't, the sign-in is drawn without that value. The report names the column and how many rows,
  and the source lists them in `unreadable`.

### A table saved as CSV

The portal's "Export to CSV" (or `Export-Csv`) writes the table as a CSV whose header is the table's own column names.
It is read as the same rows are as JSON: the same columns, the same results, the same skips. Its citations' tool is
`Entra sign-in log (CSV)`, and a row is numbered as in [the portal's CSV](#rows).

- **Finding it.** A `.csv` file is one when its header has `CreatedDateTime` and either `IPAddress` or `ResultType`, the
  shape a row is known by as JSON. Names compare as in every CSV (letter case, spaces, `_` and `-` aside), and what
  follows a name in square brackets is not part of it (`CreatedDateTime [UTC]`). A header that reads as a case list is
  that list instead. A column is read under the same comparison its header was accepted by, so `Created_DateTime`,
  `created date time` and `IP-Address` are read as the table's own names are. A column read here that comes twice
  under two spellings is one column twice: the file is named, and neither is picked.
- **A header that only looks like it.** A query can `project` any column away. A header with a time column of the tables
  (`TimeGenerated` or `CreatedDateTime`) and at least two of a sign-in's four facts (`IPAddress`; `UserPrincipalName` or
  `ServicePrincipalName`; `ResourceDisplayName`; `ResultType`) that still can't be read is named under "check first"
  with what it lacks: `no CreatedDateTime column`, `no IPAddress or ResultType column`, or `more than one IPAddress
  column` when a column read here comes twice. Any other CSV is left alone.
- **Cells.** Every cell is text. An empty cell, or the text `None`, is an empty value. `Status`, `DeviceDetail` and
  `LocationDetails` hold their object as JSON text and are read as such. A cell there that isn't a JSON object is
  reported like any [value that can't be read](#values): the sign-in is drawn without it when `ResultType` still gives
  its result, and skipped as `entra: no status` when the result was only in that cell. It is never a crash.
- **Time.** As in [Dates in a CSV](#dates-in-a-csv). A time that names its zone (`2026-11-03T13:41:52Z`) is read as
  stated. One that names none is UTC only when the column's name says so: `CreatedDateTime [UTC]`.

**What is assumed.** Microsoft documents that the portal exports to CSV, and not the header's text or how a value is
written. That a time column's name is followed by ` [UTC]` (or by the zone chosen in the portal), and that a dynamic
column is written as JSON text, come from the research's notes and from how such files are commonly described, not
from a Microsoft page or a real export. A real header line would settle the first; a real row the second.

### The sign-in's ID

`Id` is the sign-in's ID. Microsoft describes it in the same words as Graph's `id` ("the identifier representing the
sign-in activity"), but no page found says outright that the two hold the same value for one sign-in. If they ever
differed, a sign-in in both exports would count twice. It could not join two different ones.

These columns are never used as an ID, because
[several sign-ins can share one](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details):

- `CorrelationId` groups the sign-ins of a session, and comes from the client.
- `OriginalRequestId` is the first request in an authentication sequence.
- `UniqueTokenIdentifier` identifies a token.

Copies are compared as in [Overlapping exports](#overlapping-exports), so an ID is never enough on its own: the time,
account, IP, app and code must agree too. That matters here. Microsoft says a multifactor sign-in that Entra shows as
one line appears in Azure Monitor as several. Rows with one ID and different results are all kept, and reported as
conflicts.

Graph's times are whole seconds in Microsoft's examples, and no page says whether they are cut or rounded. CaseMAP takes
them as cut. If Entra rounded one up, the two copies would differ by a second: both would be drawn, and reported as a
conflict.

## The portal's CSV

The same Download button also gives CSV, one file for each kind of sign-in: interactive, non-interactive, application
(service principal) and managed identity. Those files are read as well, and draw the same map. Their citations' tool is
`Entra sign-in log (CSV)`.

### What Microsoft documents, and what it doesn't

- **Documented:** the four downloads, up to 100,000 sign-ins a file, columns that don't change with the ones shown, and
  [timestamps in UTC](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-download-logs). The
  [Status options](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-customize-filter-logs) are
  Success, Failure and Interrupted. Graph's `id` is
  "[synonymous with the RequestID property](https://learn.microsoft.com/en-us/graph/api/signin-get?view=graph-rest-1.0)"
  in the portal.
  A file of exactly 100,000 gets a hint that it may have been cut off
  ([reference.md](reference.md#what-time-each-source-covers)).
- **Not documented:** the CSV's header, for any of the four, how it writes a date or a location, when it leaves the error
  code blank, and whether another portal language changes any of these.

The names below come from code others have published to read these files:
[one that compares the whole header of a user download](https://github.com/bitpusher2k/M365IRScripts/blob/main/02-ProcessEntraSignInLog.ps1),
and [one that reads `Service principal name`](https://github.com/gillies-ed/entra-m365-tools/blob/main/signin-analyser/index.html)
from an application download. No real export was used. No published header was found for the managed identity download: it
is read if it has the same names.

### Finding it

A `.csv` file is a sign-in download when its header has every needed column, wherever it is and whatever it is called. A
file whose header reads as a case list is that list instead.

| Column | Read as | |
| --- | --- | --- |
| `Date (UTC)` | `createdDateTime` | needed |
| `Request ID` | `id` | needed |
| `IP address` | `ipAddress` | needed |
| `Status`, with `Sign-in error code` | the result (below) | `Status` needed |
| `Resource` | `resourceDisplayName` | needed |
| `Username` | `userPrincipalName` | one of these two needed |
| `Service principal name` | `servicePrincipalName` | |
| `Location` | `location.countryOrRegion` | |
| `Resource tenant ID`, `Autonomous system number` | `resourceTenantId`, `autonomousSystemNumber` | |
| `User ID`, `Device ID`, `Home tenant ID` | `userId`, `deviceDetail.deviceId`, `homeTenantId` | expected only beside `Username` |

- Names compare as in every CSV: letter case, spaces, `_` and `-` don't matter. No other name is accepted, so a renamed
  or translated column is not recognised.
- With at least four of the six needed things, a file that lacks one, or has a column read here twice, is not read. The
  report names it and says which column. A file with fewer (a fully translated header, say) is reported the same way only
  when `signin` is in its name (spaces, `_` and `-` aside) or the inputs manifest names it. Otherwise it looks like any
  other CSV, and nothing is said. A name never makes a file sign-ins.
- An optional column that is missing is listed in the source's `missing_columns` and in the report.
- The "authentication details" downloads list each sign-in's authentication steps. By the published code that reads them
  they have no status, IP or resource, so they aren't read.
- Columns that look usable and aren't: `Application` (the client), `IP address (seen by resource)`, `User` (a display
  name), `Correlation ID`, `Unique token identifier`, `Resource owner tenant ID`. The CSV has no column for a device's name.

### Rows

- A citation's row is the CSV's record number, 1 the first after the header. A record with line breaks inside quotes is one
  row, and blank rows are counted, as for every CSV cited. A blank row is no sign-in.
- A row with more or fewer values than the header is skipped as `entra: not a record`, since they can't be placed.
- A quote that is never closed, a byte that isn't text in the file's encoding or a record over 1,048,576 characters stops the file there. The
  rows before it are kept, and the source and the report say it is `incomplete`, at which row and byte. When that is the
  first row, the file is unreadable and isn't read.

### Values

- **Time.** As in [Dates in a CSV](#dates-in-a-csv), below. The column's own name, `Date (UTC)`, says its times are UTC.
- **Result.** `Status` decides whether a sign-in succeeded, because the error code can be blank:

  | `Status` | Code | Drawn as |
  | --- | --- | --- |
  | Success | blank or 0 | success |
  | Failure or Interrupted | blank | failure or interrupted, as stated |
  | Failure | any but 0 | what [that code](#results) is for Graph |
  | Interrupted | any but 0 | interrupted |
  | Success with another code, or either of the others with 0 | | skipped as `entra: result columns disagree` |
  | blank, or any other word | any | skipped as `entra: no status` |

  A row whose `Status` is Interrupted is drawn as interrupted whatever its code: the word is Microsoft's own, and
  CaseMAP's [list of interrupt codes](#results) is only what it uses where no such word is given (Graph's JSON has
  none). When the same sign-in is also in a JSON export, the copies are one sign-in, drawn as interrupted. An
  interrupted sign-in is never drawn as a success, and the viewer's Failures filter doesn't hide it.
- **Country.** The two capital letters that end a location of three parts or more (`Columbus, Ohio, US`). With fewer parts
  they could be a state, so the location counts as unreadable.
- **Values that can't be read** in `Sign-in error code`, `Location` or `Autonomous system number` are reported and counted
  in `unreadable`. The sign-in is drawn without them.

### Dates in a CSV

Microsoft documents no format for the dates of either CSV (the portal's download, or a Log Analytics table saved as
CSV), and a spreadsheet that saves a file again writes them its own way. So a date is read only in a form that leaves
nothing to guess, and a row whose time would be a guess is never drawn. These forms are read, and no other:

| Form | Example | Read |
| --- | --- | --- |
| Year first, with seconds; `T` or a space; a fraction and a zone allowed | `2026-11-03T13:41:52Z`, `2026-11-03 13:41:52.123`, `2026-11-03T15:41:52+02:00` | always, when its zone is known (below) |
| Day and month first, `/`, `.` or `-` between (the same one twice), a four-digit year, an optional comma, then the time with seconds; a fraction allowed; twelve-hour with `AM` or `PM` (any letter case), or twenty-four-hour without | `11/3/2026, 2:02:00 PM`, `03/11/2026 14:02:00`, `3.11.2026 14:02:00`, `03-11-2026 14:02:00.123` | only when the file settles which comes first, and its zone is known |

- **Which comes first.** `11/3/2026` is the 3rd of November or the 11th of March. The file itself decides, from the
  rows of that column that are a real date in one order alone, which is to say a day above 12 (`11/13/2026`,
  `13/11/2026`). When some row shows one order and none shows the other, every such date in the file is read in that
  order. When no row shows an order, or rows show both, none of those rows is drawn: each is skipped as
  `entra: date order not settled`. A row that isn't drawn for another reason still counts towards the order. Dates
  written year first in the same file are read either way.
- **The zone.** A time that names its zone is read as stated. One that names none is UTC only when its column says so:
  the portal's `Date (UTC)`, or a table's `CreatedDateTime [UTC]`. In a table's column with no ` [UTC]` after its name
  (`CreatedDateTime`, `CreatedDateTime [Local Time]`), a time with no zone is skipped as `entra: no time zone`.
- **Not read**, each `entra: bad time`: a time with no seconds (`11/3/2026 13:41`, which a spreadsheet often writes: the
  map draws to the second), a two-digit year, a month's name (`3 Nov 2026`), a date that is none in either order
  (`13/13/2026`, `2/30/2026`), an hour its clock hasn't (`13:00:00 PM`, `25:00:00`), and a day-and-month-first date
  with a zone after it.
- **What the report says.** The source entry records the dates with the day and the month first (`local_dates`: the
  column, how many rows, the first of them as an example, and `day-first`, `month-first`, `unsettled` or
  `conflicting`), and the times with no zone (`no_zone`). When they were read the report says how: `3 dates in Date
  (UTC) are written like "11/13/2026, 2:02:00 PM": read month first, since a row has a day above 12`. When they were
  not, it says so under "check first", with the column, the example and why.

To settle a file that can't be read this way, download it again and don't open it in a spreadsheet, or export JSON.

### Copies in another format

`Request ID` is the sign-in's ID, compared as in [Overlapping exports](#overlapping-exports). A row with a blank error code
is a copy of the one sign-in with its ID that agrees on everything else, result included. If two would fit (one ID with two
failure codes), nothing says which, so it stays by itself as a conflict. Several rows can share a Request ID, an
interrupted step and then its success for example. All are kept, and reported as conflicts.

## Fields read

These are Graph's names. A Log Analytics or CSV row's columns are read as these fields (above).

| Field | Graph type | Used for |
| --- | --- | --- |
| `id` | String | Recognising copies of one sign-in across exports or within a file (below). |
| `createdDateTime` | DateTimeOffset, UTC (`2014-01-01T00:00:00Z`) | Edge times, as `yyyy-MM-dd HH:mm:ss` UTC. A fraction is dropped; an offset is converted. |
| `status.errorCode` | Int32 | The result (below). A digit string is read too. |
| `userPrincipalName` | String | The **Account** for user sign-ins, as written. Graph says it's always lower case. |
| `servicePrincipalName` | String (beta) | The **Account** when there's no UPN: service principal and managed identity sign-ins. |
| `userId` | String | The Account's Entra object ID, for automatic merges only (`docs/merges.md`). Not drawn. |
| `ipAddress` | String | The **IP**. The same string from the timeline is the same IP node. |
| `resourceDisplayName` | String | The **App**: "the name of the resource that the user signed in to". |
| `deviceDetail.deviceId`, `deviceDetail.displayName` | String | The **Device**, only when `deviceId` is set; labelled with `displayName`, or the id when that's empty. |
| `homeTenantId` | String (beta) | The Account's home **Tenant** (user sign-ins only; Graph: not applicable to service principal or managed identity sign-ins). |
| `resourceTenantId` | String (beta) | The App's **Tenant**. |

Read for the IP collapse (`casemap/network.py`; see "Big cases" in `docs/reference.md`), never to draw an edge:

| Field | Graph type | Used for |
| --- | --- | --- |
| `autonomousSystemNumber` | Int32 | The IP's ASN: a whole number above 0 (a digit string is read too), written as its decimal digits. |
| `location.countryOrRegion` | String | The IP's country, as written, when the records give no single ASN. |

Read by nobody yet, though the download has them: `appDisplayName` and `appId` (the client app, which for a
service principal is the principal itself), `servicePrincipalId`, the rest of `location`, `signInEventTypes`,
`isInteractive`, `correlationId`.

## Nodes and edges

Node ids: `account:entra-user:<UPN>`, `account:entra-sp:<servicePrincipalName>`, `app:<resourceDisplayName>`,
`tenant:<id>`, `device:<deviceId>`, and `ip:<ipAddress>` (shared with the timeline adapter). An Entra UPN and a
timeline account like `CORP\jsmith` are different nodes until a merge joins them (see [merges](merges.md)).

Each record gives these Environment edges, all citing the record:

| Edge | Kind | When |
| --- | --- | --- |
| IP → Account | `signin` | always |
| Account → App | `signin` | always |
| Device → Account | `signin` | `deviceDetail.deviceId` is set |
| Account → Tenant | `home-tenant` | a user record with `homeTenantId` |
| App → Tenant | `resource-tenant` | `resourceTenantId` is set |

Every edge from a record carries that record's result, so the failures toggle hides all of a failed record's
edges. Edges group by (from, to, kind, result, layer); each record behind an edge is one occurrence.

### Overlapping exports

Copies with the same sign-in `id` count as **one occurrence**, with a count of 1 and citations to every copy's
row, including repeated rows in one file. An absent, blank or non-text ID never joins records. IDs compare
exactly as written, including surrounding spaces and letter case; a hyphenated GUID alone ignores letter case.
The ID is independent of the export's format: a sign-in in a Graph file, a Log Analytics file and a portal CSV counts once.

Copies must agree on time, Account (including whether it is a user or service principal), IP, resource App and
status error code. A CSV row can state a result without a code ([how it compares](#copies-in-another-format)). Time compares in UTC to the whole second: differing or missing fractional seconds agree.
Only UPN-shaped user names compare with ASCII letters case-folded, using the [automatic Account merge rule](merges.md).
Other user names and service principal names compare exactly: `JSmith` and `jsmith`, or
`J Smith@example.com` and `j smith@example.com`, conflict. IPs compare by the rules that give each address one card
([One card per IP address](merges.md#one-card-per-ip-address)): equivalent IPv6 spellings agree, an IPv4-mapped address
agrees with its IPv4 one, and text that isn't an address compares exactly.
These comparisons use trimmed field text. App names and numeric status error codes must agree exactly.
If one ID has conflicting values, every distinct variant stays on the map, with matching copies of each variant
counted once. Different failure codes are conflicting results even when both draw as failure.

Every copy's optional facts survive. A blank field adds no fact and never erases another copy's value:

- The IP → Account and Account → App lines count the sign-in once and cite every copy.
- Each distinct non-blank Device, home Tenant and resource Tenant is drawn once for that sign-in. Its line
  cites only the rows that state that value. All lines of the sign-in share one input identity even when their
  citation lists differ.
- Every user ID is registered for the Account name on its own row, so automatic object-ID merges keep all
  their evidence. Alternative UPN spellings are registered too and use the existing Account merge rules.
- Every distinct ASN and country survives, citing the first row that states it in case-relative file-path
  then row order, whether or not its ID repeats. Network `records` counts
  distinct sign-ins; a value's `records` counts sign-ins stating that value, once per sign-in even if several
  copies state it. One sign-in may state several values.

For stable presentation, the core uses the lexicographically greatest original Account spelling among the copies; the
existing Account merge rules then choose its displayed name, and the IP's card lists every spelling with its rows. Read
order can't change either. A Device uses the greatest
non-blank display name its rows state, falling back to its ID when none does. This applies across different
sign-ins too. A chosen spelling or display name never removes any optional fact or adds a citation to a row
that does not state the line. Files, facts and citations are processed in stable order.

The report and Case details › Inputs give one line per file with duplicates or conflicts. `sources[].rows`
still counts all rows read. Optional `sources[].duplicates` counts redundant drawable rows after the first
copy in case-relative file-path then row order; optional `sources[].conflicts` counts all drawable rows whose
ID has conflicting variants, including their repeated copies. Optional `sources[].disagreements` separately
lists fields where agreeing copies state different non-blank values: `device`, `device_name`, `home_tenant`,
`resource_tenant`, `user_id`, `asn` and `country`. Each count is that file's rows stating a non-blank value for
the disputed field. A blank against a value is not a disagreement; GUID user-ID case alone is not one either.
The report and Inputs name these fields for each affected file. Counts belong to the file actually read,
including when two different files have the same citation text. Zero counts are omitted. These counts can
overlap, and duplicate rows are not skipped rows.

## Results

- `errorCode` 0 is **success**.
- **Interrupted**: an interrupt or a multifactor requirement, not a rejected credential. These codes, with the
  error-code page's names: 50072 UserStrongAuthEnrollmentRequiredInterrupt, 50074
  UserStrongAuthClientAuthNRequiredInterrupt, 50076 UserStrongAuthClientAuthNRequired, 50079
  UserStrongAuthEnrollmentRequired, 50125 PasswordResetRegistrationRequiredInterrupt, 50140 KmsiInterrupt, 50158
  (external security challenge not satisfied), 50199 CmsiInterrupt.
- Every other code is **failure** (50126 InvalidUserNameOrPassword, the spray's code, among them).

## Skipped records

A record is skipped and counted, never drawn with a made-up value, when it has:

| Reason | Meaning |
| --- | --- |
| `entra: bad time` | `createdDateTime` missing or not an ISO 8601 time; or a CSV's date in none of the [forms read](#dates-in-a-csv) |
| `entra: date order not settled` | a CSV's date with the day and the month first, in a file that doesn't settle [which comes first](#dates-in-a-csv) |
| `entra: no time zone` | a time that names no zone, in a column of a [table saved as CSV](#a-table-saved-as-csv) whose name doesn't say UTC |
| `entra: no status` | no `status`, or no usable `status.errorCode`; or a CSV `Status` that is none of its three words |
| `entra: result columns disagree` | a Log Analytics row whose `ResultType` and `Status` give different codes, or a CSV row whose `Status` and error code contradict each other |
| `entra: another table's row` | a Log Analytics row whose `Type` names a table that isn't read |
| `entra: no account` | neither `userPrincipalName` nor `servicePrincipalName` |
| `entra: not a record` | an array item, or a JSON Lines line, that isn't an object; or a query response's row or CSV row that hasn't one value per column |
| `entra: unreadable JSON line` | a JSON Lines line that isn't JSON (listed by line number, above) |

A missing tenant id or device id only means that edge isn't drawn.

Each file's own count of these is in its source entry (`not_drawn`). When that is every row of a file, the report
says so under "check first": `none of its 40 rows was drawn (bad time: 40)`. A file never gives the map nothing without
the report saying which file and why.

### Empty fields

Two fields a real export leaves empty do not cost the sign-in:

- **No IP address.** An export can leave `ipAddress` empty, as for a managed identity's sign-in. No Microsoft page
  found says when it is. The sign-in keeps its `Account -> App` line and its tenant and device lines, and has no IP and no `IP -> Account` line.
  The file's source entry counts them (`no_ip`), and the report says how many.
- **No app name.** When `resourceDisplayName` is empty the App is drawn under the resource's ID (Graph `resourceId`,
  Log Analytics `ResourceIdentity`, the CSV's `Resource ID`), or as `(unnamed app)` when the row gives no ID either.
  Every such sign-in of a case then meets at that one card, which says only that the export named no app. The source
  entry counts them (`unnamed_app`), and the report says how many.

An account is still needed: a row with neither `userPrincipalName` nor `servicePrincipalName` is skipped.
