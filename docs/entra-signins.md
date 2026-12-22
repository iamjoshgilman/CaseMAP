# Entra sign-in JSON: what the Entra adapter reads

The Entra adapter (`casemap/entra.py`) draws the Environment layer from the Entra admin center's sign-in log
downloads: Monitoring > Sign-in logs > **Download > JSON**, one file per tab (user sign-ins interactive and
non-interactive, service principal sign-ins, managed identity sign-ins). That's how the azure-collection playbook
(§4) collects them. This page says what the adapter reads, where each field was confirmed, and what couldn't be.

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
  array, counted from 1. It also reads JSON Lines (below). A file of any other shape isn't read as sign-ins and
  is named in the build report with its reason.
- **The file names.** The pages don't document the default names, and the person downloading may change them, so
  the adapter ignores names. It finds files by content (below). The example case's names
  (`InteractiveSignIns_<from>_<to>.json` and so on) are invented.
- **That the download uses the Graph field names.** Assumed: the field names below are Graph's. If a real
  download differs, the record is skipped with a reason (it is never drawn with a value from another field).

## Finding the files

Every `*.json` and `*.jsonl` file anywhere under the case root uses one shared content test (`json_format` in
`casemap/discover.py`), ignoring a leading UTF-8 BOM and whitespace within the first 64 KiB: `[` selects a
top-level array, `{` selects JSON Lines. The suffix never decides the format. An inputs manifest can name the
files instead (see `docs/inputs.md`); they use the same test.

For arrays, discover.py offers each file to the adapter, which reads it when any of the
first 100 items is an object with `createdDateTime` and either `ipAddress` or `status`. (A Graph or `az` list of
users or apps also has `createdDateTime`; the second test keeps those out.) Any item, not just the first, can
identify the file, so a malformed first record is skipped with its reason instead of hiding the file. Before
parsing an array, the file must contain `"createdDateTime"` somewhere: the whole file is scanned for it
in chunks, so a large first record can't hide it. Files are read in order of their path under the case root, so
the map is the same on every disk. A JSON file that starts like a sign-in download but doesn't parse is counted
under `entra: unreadable JSON file`, and the report names the file. Files not recognised as sign-ins are also
named with their reason. Citations name the file relative to `Parsed` when it is under the root's
`Parsed` folder, and relative to the case root otherwise, with `\` separators, like the case outputs' citations,
and the record's 1-based position.

### JSON Lines

Sign-ins exported some other way often come as JSON Lines, one record per line: Graph exports, `az` output piped
through `jq -c '.[]'`, SIEM exports. For a file whose content selects JSON Lines, discover.py offers it
when its first 3 non-blank lines (within its first 64 KiB) each parse as a JSON object with `createdDateTime` and
either `ipAddress` or `status`. The adapter then reads it a line at a time, with the same test on its first 100
records as for an array. JSON Lines saved as `.json` work the same way as `.jsonl`, and an array saved as `.jsonl`
is still read and cited as an array. A file that fails discovery's line test is named in the report with its reason.

- **Lines** are split at `\n` (a `\r` before it is whitespace), and a byte-order mark before the first line is
  dropped. A blank line is no record.
- **Citations** name the file, as above, and the record's **line number**: 1 is the file's first line, and blank
  lines are counted, so a citation points at the line an editor shows. The citation's tool is
  `Entra sign-in log (JSON Lines)` (an array's is `Entra sign-in log (JSON)`), and its record is carried into the map
  like an array's.
- **A line that isn't JSON** (cut off, or not UTF-8) is skipped and counted under `entra: unreadable JSON line`; the
  rest of the file is still read. The report names it by line number under the file
  (`line 4 not JSON: skipped`), and the map lists each such file in `inputs.roles.entra.malformed` with how many
  lines and the first 20 line numbers. A line that is JSON but not an object is `entra: not a record`, as in an
  array.

## Fields read

| Field | Graph type | Used for |
| --- | --- | --- |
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
| `entra: bad time` | `createdDateTime` missing or not an ISO 8601 time |
| `entra: no status` | no `status`, or no usable `status.errorCode` |
| `entra: no account` | neither `userPrincipalName` nor `servicePrincipalName` |
| `entra: no ip` | no `ipAddress` |
| `entra: no app` | no `resourceDisplayName` |
| `entra: not a record` | an array item, or a JSON Lines line, that isn't an object |
| `entra: unreadable JSON line` | a JSON Lines line that isn't JSON (listed by line number, above) |

A missing tenant id or device id only means that edge isn't drawn.
