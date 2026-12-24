<h1 align="center">
  <img src="docs/images/logo.svg" alt="CaseMAP logo: an account card and a host card joined by an elbow line" width="64" height="64">
  <br>
  CaseMAP
</h1>

<p align="center">
  Turn a DFIR case folder into one offline map, every line cited.
  <br>
  A picture of a finished case, to explain it to people who weren't in it: in a meeting, or handed over as one file.
  <br><br>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-7cc4ff?style=flat&amp;labelColor=2b2b2b" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-b49cff?style=flat&amp;labelColor=2b2b2b" alt="Python 3.9 or newer">
  <img src="https://img.shields.io/badge/offline-no_dependencies-63d2b8?style=flat&amp;labelColor=2b2b2b" alt="Offline, no dependencies">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a>
  ·
  <a href="#features">Features</a>
  ·
  <a href="#docs">Docs</a>
  ·
  <a href="#license">License</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/hero.png">
    <img src="docs/images/demo.gif" width="1024" alt="CaseMAP demo: a cited evidence row, then the path from 203.0.113.45 to DC01, numbered on the lines. Then the page as it opens, on the story, and Play stepping through it.">
  </picture>
  <br>
  <a href="docs/images/hero.png">Still of the page as it opens</a>
</p>

## Quick start

Python 3.9+ and any modern browser.

```
git clone https://github.com/iamjoshgilman/CaseMAP.git
cd CaseMAP
python -I casemap/casemap.py --case examples/hybrid-intrusion
```

Open `examples/hybrid-intrusion/Work/casemap/casemap.html` (a synthetic case).

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/pick.png" width="420" alt="PsExec line from WS01 to DC01 selected. The panel shows citation DC01_EventLogs.csv row 8 opened to the evidence row: EventId 7045, ServiceName PSEXESVC.">
      <br>
      <b>Every line is cited</b>
      <br>
      Read the evidence behind any line.
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/walkthrough.png" width="420" alt="Walk-through, or the S key, on step 3 of 4, finding F-001 (all 4 findings are on the map). Hops is on, so the move reads as one line from WS01 to DC01, labelled with its account, CORP\jsmith. Steps follow the Findings Tracker in First Seen order.">
      <br>
      <b>Walk through</b>
      <br>
      Step through findings chronologically.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/path.png" width="420" alt="Path from 203.0.113.45 to DC01: numbered steps on the lines, and the panel lists them in time order with their citations, Reverse, and Change target. Started from Path from here. The answer arrives earliest, along the lines, times never going backwards. A tie goes to the fewest moves.">
      <br>
      <b>Path</b>
      <br>
      The earliest path from one card to another.
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/blast.png" width="420" alt="Blast radius from 203.0.113.45. The map lights the start, the reachable cards and their earliest paths. The panel lists six cards, each on the map while the radius is shown: jsmith@example.com (Account, 1 move, 13:41:52), Office 365 Exchange Online (App, 1 move, 13:41:52), the tenant (1 move, 13:41:52), Office 365 SharePoint Online (App, 1 move, 13:55:03), WS01 (Host, 1 move, 14:02:11) and DC01 (Host, 2 moves, 14:31:55). Lines are followed forward from a start moment, the first row the map shows unless you choose another, each card at its earliest arrival, ties to fewer moves. Choosing a card shows that path and its citations. Reachability over what the map shows, not proof of compromise.">
      <br>
      <b>Blast radius</b>
      <br>
      Reachable from here. Not proof of compromise.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/timerange.png" width="420" alt="Time (UTC) narrowed to the afternoon of the intrusion. Hops is on: each logon's Source to Account to Host is drawn as one Source to Host line, labelled with the account. Play steps through the story. The whole view is kept in the page link.">
      <br>
      <b>Control the view</b>
      <br>
      Filter time, simplify hops, share the view.
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/large.png" width="420" alt="The whole map of a synthetic case of about 2,000 nodes and 5,000 edges, zoomed out to all of it. IPs grouped into networks. Environment lines between the same two rooms drawn as one summary line labelled with its count.">
      <br>
      <b>About 2,000 nodes</b>
      <br>
      IPs grouped by network.
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center">
      <img src="docs/images/help.png" width="420" alt="How to read this map, the pop-up the ? button opens: what the boxes, cards and lines are, what is rolled up, how to move around, that a click shows the evidence behind a card or a line, and what Walk through and Play do.">
      <br>
      <b>How to read this map</b>
      <br>
      The ? button explains the map to someone new to the case.
    </td>
  </tr>
</table>

## Use it on your case

```
python -I casemap/casemap.py --case /path/to/case-root
```

Point it at the case root: it finds each input by what the file is, and says which file it took and why.
[How it finds inputs](docs/inputs.md).

**Big cases**

```
python -I casemap/casemap.py --case /path/to/case-root --exclude "Raw"
```

- `--exclude "Raw"` skips a folder or file pattern, can be repeated, and is listed in the report. [Excluding paths](docs/inputs.md#excluding-paths).
- `--no-contents` builds without copying the cited rows into the map. Every citation stays. Use it to skip reading the cited files, or when the map shouldn't hold evidence values.
- A build shows its progress as it runs.

## Docs

<details>
<summary>Case folder</summary>

It finds each input by what the file is (its columns, or an Entra download's shape), wherever the case keeps it, and
takes a flag or a `casemap.inputs.json` for anything it can't tell ([docs/inputs.md](docs/inputs.md)). A case laid
out like this (the example is one) needs none of that:

```
<CASE>/
  Parsed/                     tool output; the timeline's citations point in here
    ...                       Entra sign-in logs (JSON or CSV downloads, or Log Analytics exports), anywhere in the case
  Work/
    deliverables/
      Master_Timeline.csv     the Story layer: one row per event, with its evidence citations
      Host_Scope.csv          every host in scope is a node, edges or not, with how far its logs cover the timeline
      IOC_List.csv            indicators, marked on the map where they match or a timeline row names them
      Findings_Tracker.csv    the findings the walk-through steps through
    casemap/
      aliases.csv             names the analyst joins into one account
```

Only `Master_Timeline.csv` is required. The rules for each input:

- [Entra sign-ins](docs/entra-signins.md): the sign-in logs the Environment layer reads
- [Merges](docs/merges.md): when several names are one account
- [Host Scope, zones and IOC badges](docs/zones-and-iocs.md)

</details>

<details>
<summary>Output</summary>

The builder writes two map files to `<CASE>/Work/casemap/` (`<CASE>/casemap/` when the case has no `Work` folder, or `--out`) and prints what it drew, what it skipped, and why. It also keeps a disposable `.row-index/` cache there for large cited CSVs ([carrying budgets and cache identity](docs/reference.md#cited-rows-carried-in-the-map)). The script is deterministic, not AI.

- `casemap.json`: the map as data, format `casemap/2`: its nodes, its edges with their citations and times, and the contents of the rows they cite. Each line's citations and times are [written packed](docs/reference.md#the-map-files-format), so the file's size follows what is drawn
- `casemap.html`: the viewer, with the map inlined. Dark. It fetches nothing and needs no server.

</details>

<details>
<summary>Reference and the skill</summary>

- [Reference](docs/reference.md): what the builder reads and draws, and what each viewer control does
- [Inputs](docs/inputs.md): how it finds each input under the case root, and the inputs manifest
- [Agent skill](casemap/SKILL.md): `casemap/` is also an agent skill. A case session runs the builder and relays its report. [Installing on the case machine](docs/reference.md#installing-on-the-case-machine).

</details>

## License

MIT. See [LICENSE](LICENSE).

The viewer's look and motion are ported from [floorplan](casemap/vendor/floorplan-LICENSE.txt) (MIT).<br>
Layout: [ELK](casemap/vendor/elkjs-LICENSE.md) (EPL-2.0). Fonts: [Inter](casemap/vendor/fonts/inter-LICENSE.txt) and [JetBrains Mono](casemap/vendor/fonts/jetbrains-mono-LICENSE.txt) (SIL OFL 1.1).
