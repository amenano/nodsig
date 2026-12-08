# The map: how the artifacts are built, what they hold, what reads them

This page is the visual companion of the other documents: five views of the
same toolkit, each a diagram with the table that says the same thing beside
it, so nothing is lost where the diagrams are not drawn.

| View | Question it answers |
|---|---|
| [1. The build flow](#1-the-build-flow) | Which commands, in which order, and which of them need the node |
| [2. What depends on what](#2-what-depends-on-what) | Which artifact declares which parent, and what follows when one changes |
| [3. What holds what, and how](#3-what-holds-what-and-how) | Which files are inside each artifact, what one record is, which technique makes it searchable |
| [4. Which question reads which artifact](#4-which-question-reads-which-artifact) | Which command answers a question, and from which files |
| [5. The three layers](#5-the-three-layers) | Where files, contracts and a query protocol sit |

The reasoning is elsewhere, and this page links to it instead of repeating it:
the commands with their options are in [`build-and-query.md`](build-and-query.md),
the artifacts in prose in [`ARTIFACTS.md`](ARTIFACTS.md), the byte layout of
every record in [`formats/`](formats/), the interfaces in
[`contracts/`](contracts/), the design in [`ARCHITECTURE.md`](ARCHITECTURE.md).
Directory names in angle brackets are placeholders: each is a path you choose
on the command line. Words such as watermark and perimeter are defined in
[`GLOSSARY.md`](GLOSSARY.md).

Two different things carry the word census: `census` is the command that
counts the UTXO snapshot, and the nonce census is the artifact `<nonces>/`.

## 1. The build flow

`archive scan` is the pass over the chain: it runs the block pass against the node and writes `<archive>/`. Three flags, all off by default, make the same pass also write `<graph>/` (`--graph`), `<headers>/` (`--headers`) and `<nonces>/` (`--nonces`). Another external input is the `<snapshot>`, a file made by `dumptxoutset`: `census` and `reuse prepare` read it and ask the node nothing. Four commands then seal what the pass left (`archive merge`, `headers fingerprint`, `nonces merge`, `graph fingerprint`), and every build command after them reads files only, with one exception: `nonces resolve` fetches blocks from the node. `reuse scan` runs the same block pass and needs the node too (diagram 1c).

### Diagram 1a. From the snapshot and the pass to sealed artifacts

```mermaid
flowchart TD
    btc("the node")
    snap("&lt;snapshot&gt;")
    census["census"]
    censuscsv[("census.csv")]
    prep["reuse prepare"]
    locks[("&lt;locks&gt;/")]
    subgraph pass["One pass over the chain"]
        scan["archive scan"]
        archraw[("&lt;archive&gt;/<br/>runs/, state.json")]
        hdrraw[("&lt;headers&gt;/<br/>three files, state.json")]
        nonraw[("&lt;nonces&gt;/<br/>runs/, state.json")]
        grraw[("&lt;graph&gt;/<br/>runs/, state.json")]
    end
    subgraph sealing["Sealing, offline"]
        merge["archive merge"]
        hfp["headers fingerprint"]
        nmerge["nonces merge"]
        gfp["graph fingerprint"]
    end
    arch[("&lt;archive&gt;/<br/>fused files, manifest.json, proof/")]
    hdr[("&lt;headers&gt;/<br/>with manifest.json")]
    non[("&lt;nonces&gt;/<br/>fused file, manifest.json")]
    sealg[("&lt;graph&gt;/<br/>with manifest.json")]
    snap --> census
    census --> censuscsv
    snap --> prep
    prep --> locks
    hdrraw -.->|"reuse prepare --headers"| prep
    btc --> scan
    scan --> archraw
    scan -.->|"--headers"| hdrraw
    scan -.->|"--nonces"| nonraw
    scan -.->|"--graph"| grraw
    archraw --> merge
    merge --> arch
    hdrraw --> hfp
    hfp --> hdr
    nonraw --> nmerge
    nmerge --> non
    grraw --> gfp
    gfp --> sealg
```

Legend: rectangle = command; cylinder = artifact on disk; rounded = external input or the node; solid arrow = reads or writes data; dotted arrow = optional path, taken only when the flag on the arrow is given. An arrow from the node to a command means the command talks to the node. A command reading its own directory on resume is not drawn.

| Command | Reads | Writes | Needs the node |
|---|---|---|---|
| `census` | `<snapshot>` | `census.csv` in the working directory, or the file given with `--csv` | no |
| `reuse prepare` | `<snapshot>`; exactly one of `--headers` (`<headers>/`, read through its `state.json`, no manifest needed) or `--height` | `<locks>/` (`--out`): the lock files and `manifest.json` | no |
| `archive scan` | the node; `<archive>/` itself on resume or growth | `<archive>/`: `runs/`, `state.json`; with `--graph`, `<graph>/`; with `--headers`, `<headers>/`; with `--nonces`, `<nonces>/` | yes |
| `archive merge` | `<archive>/`: `state.json` and the runs it names; `manifest.json` and `proof/` when present | `<archive>/`: the fused files, `manifest.json`, `proof/` | no |
| `headers fingerprint` | `<headers>/`: `state.json` and the three files it names (`headers.bin`, `coinbase.bin`, `coinbase_off.bin`) | `manifest.json` in `<headers>/` | no |
| `nonces merge` | `<nonces>/`: `state.json` and the runs | `<nonces>/`: the fused file and the sealed `manifest.json` | no |
| `graph fingerprint` | `<graph>/`: the graph-v2 files | `manifest.json` in `<graph>/` | no |

The three co-emission flags of `archive scan`:

| Flag | What the pass also writes | Format | On by default | Sealed afterwards by |
|---|---|---|---|---|
| `--graph` | the raw transaction graph, into `<graph>/` | `graph-v2` | no | `graph fingerprint` |
| `--headers` | the header archive, into `<headers>/` | `headers-v2` | no | `headers fingerprint` |
| `--nonces` | the nonce census, one 16-byte record per signature, into `<nonces>/` | `nonces-v3` | no | `nonces merge` |

A fourth flag, `--graph-digest`, writes no graph: it serializes the same records, checks them against the per-run digests of a graph already in `<graph>/`, and leaves `graph-digest.json` in `<archive>/`. It cannot be given together with `--graph`. `reuse scan` takes the same flag and leaves the file in `<checkpoint>/`.

### Diagram 1b. Downstream, offline

Two parts: what is built below the graph, and what is built below the archive.

#### 1b, part 1: below the graph

```mermaid
flowchart TD
    gr[("&lt;graph&gt;/")]
    non[("&lt;nonces&gt;/<br/>fused file, manifest.json")]
    btc("the node")
    pfile("publisher price file")
    ibuild["index build"]
    idx[("&lt;index&gt;/")]
    dbuild["derived build"]
    der[("&lt;derived&gt;/")]
    fsbuild["firstspend build"]
    fs[("&lt;firstspend&gt;/")]
    bsbuild["blockstats build"]
    bscsv[("block-stats CSV<br/>and its .meta.json")]
    pimport["price import"]
    series[("&lt;series&gt;/")]
    pbuild["price build"]
    bprice[("&lt;blockprice&gt;/")]
    tline["derived timeline"]
    tl[("&lt;timeline&gt;/")]
    nresolve["nonces resolve"]
    wit[("&lt;witness&gt;/")]
    gr --> ibuild
    ibuild --> idx
    idx --> dbuild
    dbuild --> der
    der --> fsbuild
    fsbuild --> fs
    gr --> bsbuild
    bsbuild --> bscsv
    pfile --> pimport
    pimport --> series
    series --> pbuild
    idx --> pbuild
    pbuild --> bprice
    der --> tline
    idx --> tline
    bprice -.->|"--price"| tline
    tline --> tl
    non --> nresolve
    idx --> nresolve
    btc --> nresolve
    nresolve --> wit
```

Legend: rectangle = command; cylinder = artifact on disk; rounded = external input or the node; solid arrow = reads or writes data; dotted arrow = optional path. An arrow from the node to a command means the command talks to the node: here only `nonces resolve`.

| Command | Reads | Writes | Needs the node |
|---|---|---|---|
| `index build` | `<graph>/` (`--graph`): its `state.json`, and its `manifest.json` if present | `<index>/` (`--index`), created or grown | no |
| `derived build` | `<index>/` (`--index`), sealed | `<derived>/` (`--out`), created or grown | no |
| `firstspend build` | `<derived>/` (`--derived`), sealed | `<firstspend>/` (`--out`), created or grown | no |
| `blockstats build` | `<graph>/` (positional), and its `manifest.json` if present | the CSV given with `--out` and `<out>.meta.json` beside it | no |
| `price import` | the publisher price file, CSV or JSON (`--from`) | `<series>/` (`--out`): `series.csv`, `series.json` | no |
| `price build` | `<index>/` (`--index`), sealed; one or more `<series>/` (`--series`, repeatable, at most 255) | `<blockprice>/` (`--out`): `blockprice.bin`, `blockprice.json` | no |
| `derived timeline` | `<derived>/` (`--derived`) and `<index>/` (`--index`); optionally `<blockprice>/` (`--price`) | `<timeline>/` (`--out`): `timeline_bands.csv`, `timeline_windows.csv`, `timeline.meta.json`; with `--price` also `timeline_priced.csv` | no |
| `nonces resolve` | `<nonces>/` (`--nonces`), sealed, with its fused file; `<index>/` (`--index`), sealed; blocks from the node | `<witness>/` (`--witness`), created if absent: `state.json`, `witness.bin`, `manifest.json` | yes |

#### 1b, part 2: below the archive

```mermaid
flowchart TD
    arch[("&lt;archive&gt;/")]
    locks[("&lt;locks&gt;/")]
    frbuild["firstreveal build"]
    fr[("&lt;firstreveal&gt;/")]
    aderive["archive derive"]
    curvecsv[("reuse curve CSV<br/>and its .meta.json")]
    ckpt[("&lt;checkpoint&gt;/")]
    acurve["archive curve"]
    revcsv[("archive curve CSV<br/>and its .meta.json")]
    arch --> frbuild
    frbuild --> fr
    arch --> aderive
    locks --> aderive
    aderive -.->|"--curve"| curvecsv
    aderive -.->|"--checkpoint"| ckpt
    arch --> acurve
    acurve --> revcsv
```

Legend: rectangle = command; cylinder = artifact on disk; solid arrow = reads or writes data; dotted arrow = optional output, written only when the flag on the arrow is given. No command in this part talks to the node.

| Command | Reads | Writes | Needs the node |
|---|---|---|---|
| `firstreveal build` | `<archive>/` (`--archive`), merged and sealed, with no runs left | `<firstreveal>/` (`--out`), created or grown | no |
| `archive derive` | `<archive>/` (`--archive`); `<locks>/` (`--locks`) | with `--curve`, a reuse curve CSV with its sidecar; with `--checkpoint`, `<checkpoint>/` (bitmaps and state); a report on stdout | no |
| `archive curve` | `<archive>/` (`--archive`) | the CSV given with `--out`, with its sidecar | no |

`<firstreveal>/` declares the archive as its parent, so it is not below the graph. `<firstspend>/` declares `<derived>/`.

### Diagram 1c. The reuse scan and its crosscheck

`reuse scan` runs the block pass too, against the locks that `reuse prepare` wrote. It can co-emit `<graph>/` and `<headers>/` like `archive scan`; it has no `--nonces`. `archive crosscheck` then compares the archive with the locks and, when given, with the scan's state.

```mermaid
flowchart TD
    btc("the node")
    locks[("&lt;locks&gt;/")]
    rscan["reuse scan"]
    ckpt[("&lt;checkpoint&gt;/")]
    gr[("&lt;graph&gt;/")]
    hdr[("&lt;headers&gt;/")]
    arch[("&lt;archive&gt;/")]
    xcheck["archive crosscheck"]
    curvecsv[("reuse curve CSV<br/>and its .meta.json")]
    btc --> rscan
    locks --> rscan
    rscan --> ckpt
    rscan -.->|"--graph"| gr
    rscan -.->|"--headers"| hdr
    arch --> xcheck
    locks --> xcheck
    ckpt -.->|"--reuse-state"| xcheck
    curvecsv -.->|"--curve"| xcheck
```

Legend: rectangle = command; cylinder = artifact on disk; rounded = the node; solid arrow = reads or writes data; dotted arrow = optional path, taken only when the flag on the arrow is given. An arrow from the node to a command means the command talks to the node: here only `reuse scan`. A command reading its own directory on resume is not drawn.

| Command | Reads | Writes | Needs the node |
|---|---|---|---|
| `reuse scan` | the node; `<locks>/` (`--locks`); `<checkpoint>/` (`--checkpoint`) on resume | `<checkpoint>/`: `state.json`, the bitmaps, `curve.csv` with its sidecar; with `--graph`, `<graph>/`; with `--headers`, `<headers>/` | yes |
| `archive crosscheck` | `<archive>/` (`--archive`); `<locks>/` (`--locks`); optionally `--reuse-state` (a scan `state.json`) and `--curve` (a reuse curve CSV with its sidecar) | stdout; with `--curve`, a temporary file beside the curve, removed at the end | no |

### Every build command and the node

The rows are in an order that gives each command its inputs. The code enforces only the part of this order listed in the next section.

| Command | Reads | Writes | Needs the node |
|---|---|---|---|
| `census` | `<snapshot>` | `census.csv`, or the file given with `--csv` | no |
| `reuse prepare` | `<snapshot>`; one of `--headers` (`<headers>/`) or `--height` | `<locks>/` | no |
| `archive scan` | the node; `<archive>/` on resume or growth | `<archive>/`; with `--graph`, `--headers`, `--nonces`: `<graph>/`, `<headers>/`, `<nonces>/` | yes |
| `archive merge` | `<archive>/` | `<archive>/`: fused files, `manifest.json`, `proof/` | no |
| `headers fingerprint` | `<headers>/` | `manifest.json` in `<headers>/` | no |
| `nonces merge` | `<nonces>/` | `<nonces>/`: fused file, sealed `manifest.json` | no |
| `graph fingerprint` | `<graph>/` | `manifest.json` in `<graph>/` | no |
| `index build` | `<graph>/` | `<index>/` | no |
| `derived build` | `<index>/` | `<derived>/` | no |
| `firstspend build` | `<derived>/` | `<firstspend>/` | no |
| `blockstats build` | `<graph>/` | a CSV and its `.meta.json` | no |
| `price import` | a publisher price file | `<series>/` | no |
| `price build` | `<index>/`; one or more `<series>/` | `<blockprice>/` | no |
| `derived timeline` | `<derived>/`, `<index>/`; optionally `<blockprice>/` | `<timeline>/` | no |
| `nonces resolve` | `<nonces>/`, `<index>/`, blocks from the node | `<witness>/` | yes |
| `firstreveal build` | `<archive>/` | `<firstreveal>/` | no |
| `archive derive` | `<archive>/`, `<locks>/` | optionally a curve CSV with its sidecar (`--curve`) and `<checkpoint>/` (`--checkpoint`) | no |
| `archive curve` | `<archive>/` | a CSV with its sidecar | no |
| `reuse scan` | the node; `<locks>/`; `<checkpoint>/` on resume | `<checkpoint>/`; with `--graph`, `--headers`: `<graph>/`, `<headers>/` | yes |

No build command has an optional node: it is either required or never asked.

All the commands that talk to the node, build or not:

| Needs the node | Commands |
|---|---|
| yes | `archive scan`, `reuse scan`, `nonces resolve`, `nonces address`, `nonces bench` |
| optional | `check`: only when `--rpc` is given (it has no default there). `curve dates`: unless `--headers` is given |
| no | every other command: none of them has a node option |

### Order the code enforces

Only refusals that exist in the code are listed. Where nothing is listed, the code does not check the order.

- `reuse prepare` takes exactly one of `--headers` or `--height`. With `--headers`, it refuses a header archive that does not hold the snapshot's base block.
- `archive scan` refuses `--graph` together with `--graph-digest`. It refuses to scan when a fusion was interrupted: `archive merge` has to finish it first.
- A co-emission cannot start on a resumed scan: each emitter refuses a new archive when the scan resumes above height 1, and the graph emitter refuses a graph whose watermark is not the resume height minus one.
- `archive merge` refuses an archive with no `state.json` (the scan comes first). A missing `manifest.json` is not a refusal: the fusion writes the first generation.
- `graph fingerprint` refuses a graph already sealed in a format other than `graph-v2`.
- `index build` does not refuse an unsealed graph. It needs the graph's `state.json`; with no graph manifest it seals the index with no declared parent and prints a note to stderr. When a graph manifest is present, it must be `graph-v2` and sealed at or above the index height, otherwise the build is refused at seal.
- `index build` also refuses an index left in the middle of a rewind, and an `--end` below the height the index already covers.
- `blockstats build` behaves like `index build` towards the graph manifest: none is required, and one that is present must be `graph-v2` and sealed through the height of the stream.
- `derived build` requires a sealed index in format `outpoint-index-v3` that is strict (no unresolved spends). It refuses when the index changes while the build is open and, on append, when the index no longer agrees with the sealed derivatives below their coverage.
- `firstspend build` requires sealed `outpoint-derived-v3` derivatives. On append it refuses derivatives that do not extend the table's parent, and does nothing when the coverage is the same.
- `derived timeline` refuses derivatives whose declared parent is not the index given. With `--price`, it refuses a price table built on another index.
- `price build` needs an index that opens as sealed, and accepts at most 255 series. Every series checks the digest of its `series.csv` when opened.
- `nonces resolve` refuses a census that is not `nonces-v3`, a census with pending runs (`nonces merge` comes first), and an index that does not cover the census heights.
- `firstreveal build` refuses an archive with no manifest and an archive with unfused runs: `archive merge` comes first in both cases.
- `archive derive` refuses `--curve` under a narrowed perimeter (`--no-faces`, `--no-cosigners`). It refuses locks whose snapshot block is not the archive tip, unless `--allow-base-mismatch` is given.
- `reuse scan` refuses a `<locks>/` with no `manifest.json` in format `locks-v2` (`reuse prepare` comes first). On resume it refuses a checkpoint made against different locks or with different perimeter flags. It refuses a scan that ends past the snapshot's block, unless `--allow-base-mismatch` is given.
- `blockstats build`, `price build` and `derived timeline` have no order among themselves in the code: each depends only on its own parent. The same holds for `firstspend build` and `derived timeline`, and for `derived build`, `price build` and `nonces resolve`.

## 2. What depends on what

A sealed artifact says two separate things about itself. Its fingerprint names what the artifact is: it is computed over the artifact's own files and nothing else. Its manifest (or, for a CSV, the sealed sidecar next to it) also declares the parent it was built from, under `build.parent`; the declared parent is outside the fingerprint. The diagram below draws the declared parents and the other artifacts a child records by fingerprint or digest. The roots have no parent: they are made from the blocks read through the node or from the `<snapshot>`.

### Diagram 2. Declared parents

```mermaid
flowchart TD
    blocks("blocks, read through the node")
    snap("&lt;snapshot&gt;")
    series("&lt;series&gt;/<br/>series.csv + series.json")

    arch[("&lt;archive&gt;/")]
    proof[("&lt;archive&gt;/proof/")]
    frev[("&lt;firstreveal&gt;/")]
    acurve[("archive curve CSV<br/>revelations.csv + sidecar")]
    dcurve[("reuse curve CSV, derive road<br/>curve.csv + sidecar")]
    hdr[("&lt;headers&gt;/")]
    locks[("&lt;locks&gt;/")]
    cp[("&lt;checkpoint&gt;/")]
    scurve[("reuse curve CSV, scan road<br/>curve.csv + sidecar")]
    non[("&lt;nonces&gt;/")]
    wit[("&lt;witness&gt;/")]
    gr[("&lt;graph&gt;/")]
    bstats[("block-stats CSV + sidecar")]
    idx[("&lt;index&gt;/")]
    der[("&lt;derived&gt;/")]
    tl[("&lt;timeline&gt;/")]
    fs[("&lt;firstspend&gt;/")]
    bprice[("&lt;blockprice&gt;/<br/>blockprice.bin + blockprice.json")]

    blocks -.->|"archive scan"| arch
    blocks -.->|"a scan with --headers"| hdr
    blocks -.->|"archive scan --nonces"| non
    blocks -.->|"a scan with --graph"| gr
    blocks -.->|"reuse scan"| cp
    blocks -.->|"nonces resolve"| wit
    snap -.->|"reuse prepare"| locks
    hdr -.->|"reuse prepare --headers"| locks
    locks -.->|"identity member"| cp
    arch -.->|"archive derive --checkpoint"| cp
    locks -.->|"archive derive"| dcurve

    arch -->|"build.parent"| proof
    arch -->|"build.parent"| frev
    arch -->|"sidecar parent"| acurve
    arch -->|"sidecar parent"| dcurve
    cp -->|"sidecar parent"| scurve
    non -->|"build.parent"| wit
    idx -->|"build.index"| wit
    gr -->|"build.parent"| idx
    gr -->|"build.parent"| bstats
    idx -->|"build.parent"| der
    der -->|"build.parent"| tl
    der -->|"build.parent"| fs
    idx -->|"parents.index"| bprice
    series -->|"parents.series"| bprice
    idx -.->|"opened as a pair"| tl
    bprice -.->|"--price, build.price"| tl
```

Legend: cylinder = artifact on disk; rounded = external input or the node. An arrow goes from parent to child. Solid arrow = the child records it by fingerprint or digest, under the key on the label; `build.parent` is the declared parent. Dotted arrow = the child is built from it or read together with it, and it is not a declared parent.

What a child records (the solid arrows); `build.parent` is the declared parent:

| Child | Declared parent | Where it is declared | Checked when the child is built | A stale or mismatched pairing is refused | When the parent is not sealed |
|---|---|---|---|---|---|
| `<archive>/proof/` | `<archive>/` (format, fingerprint, coverage) | `build.parent` | the same fusion writes both, so the parent is the archive it seals | `archive verify` refuses a proof whose coverage or declared parent fingerprint differs from the archive's; a fusion, and a scan that grows a sealed archive, refuse when proof and archive disagree | does not arise: the fusion that seals the archive writes the proof |
| `<firstreveal>/` | `<archive>/` (format, fingerprint) | `build.parent` | refuses an archive with unfused runs, an append below the sealed height, and an archive that changed while the build was open | `firstreveal verify --archive` refuses a mismatch | refused: `firstreveal build` asks for `archive merge` first |
| archive curve CSV (`revelations.csv`) | `<archive>/` (format, fingerprint, coverage) | the sidecar `<csv>.meta.json` | not compared by the writer | not compared: the curve verification takes no parent | `parent: None` |
| reuse curve CSV, derive road (`archive derive --curve`) | `<archive>/` (format, fingerprint, coverage) | the sidecar `<csv>.meta.json` | not compared by the writer | not compared by the curve verification; `archive crosscheck` refuses on different locks or perimeter | `parent: None` |
| reuse curve CSV, scan road (`<checkpoint>/curve.csv`) | the `reuse-scan-v2` state of `<checkpoint>/` (state fingerprint, coverage 1 to the last height) | the sidecar `curve.csv.meta.json` | not compared by the writer | not compared: the curve verification takes no parent | does not arise: the checkpoint has no manifest, its state carries the fingerprint |
| `<witness>/` | `<nonces>/` | `build.parent` | refuses a census that is not `nonces-v3` and a census with pending runs | `nonces witness-verify --nonces` refuses a census whose fingerprint is not the declared one | the build reads the census manifest: a sealed census is an input |
| `<witness>/` | `<index>/` | `build.index` (recorded, not the parent key) | refuses an index whose watermark is below the census height | not compared at verification | the build opens a sealed index |
| `<index>/` | `<graph>/` | `build.parent` | refuses a graph manifest that is not `graph-v2` and a graph sealed below the index height | `index verify --graph` refuses a graph with no manifest, another format, a graph manifest that does not match its own identity, a seal below the index, and a missing or different parent | accepted: the index is sealed with `parent: None` and a note goes to stderr |
| block-stats CSV | `<graph>/` | `build.parent`, in the sidecar `<csv>.meta.json` | refuses a graph manifest that is not `graph-v2` and a graph sealed through a height other than the stream's | `blockstats verify --graph` recomputes the graph fingerprint and refuses a mismatch, or a series that declares no parent | `parent: None` |
| `<derived>/` | `<index>/` | `build.parent`, always declared | refuses an index that is not `outpoint-index-v3` or has unresolved spends; on append, an index that changed below the coverage, that changed while the build was open, or that has the same counts and another fingerprint | `derived verify --index` refuses a missing parent or another fingerprint; every reader that opens the pair refuses derivatives whose declared parent is not the index given | the build needs a sealed, strict index |
| `<timeline>/` | `<derived>/` | `build.parent`, in `timeline.meta.json`, always declared | the builder opens the pair through the reader that refuses derivatives not built on the index given, then writes the derivatives' fingerprint | `derived timeline-verify --derived` refuses a mismatch | does not arise: the parent is always declared |
| `<firstspend>/` | `<derived>/` (format, fingerprint) | `build.parent` | reads the derivatives' manifest and accepts only `outpoint-derived-v3`; refuses a table naming a spender at or above the parent's transaction count; on append, derivatives that do not extend the table's parent or that changed while the build was open | `firstspend verify --derived` refuses a missing or different parent | the build needs sealed derivatives |
| `<blockprice>/` | `<index>/` (format, fingerprint, coverage) | `parents.index`, in `blockprice.json` | the builder opens the sealed index and writes its fingerprint; nothing compares it with a parent named by the caller | `price verify --index` and `price daily` refuse another index; `derived supply --price` and `derived timeline --price` refuse a table built on another index | the build opens a sealed index |
| `<blockprice>/` | each `<series>/` (one digest per series) | `parents.series`, in `blockprice.json` | each series checks its own digest when it is opened; the builder writes the digests | `price verify --series` refuses a series whose digest is not the declared one, and a recomputed table that differs from the file | does not arise: a series carries a digest in `series.json`, not a manifest |

Built from, or read together, without being a declared parent (the dotted arrows):

| From | To | Label | What the link is |
|---|---|---|---|
| blocks, read through the node | `<archive>/` | `archive scan` | the scan needs the node and writes the archive; the archive has no parent |
| blocks, read through the node | `<headers>/` | a scan with `--headers` | co-emitted by `archive scan` or `reuse scan`, off by default; no parent |
| blocks, read through the node | `<nonces>/` | `archive scan --nonces` | co-emitted by `archive scan` only, off by default; no parent |
| blocks, read through the node | `<graph>/` | a scan with `--graph` | co-emitted by `archive scan` or `reuse scan`, off by default; no parent |
| blocks, read through the node | `<checkpoint>/` | `reuse scan` | the scan needs the node and writes the checkpoint |
| blocks, read through the node | `<witness>/` | `nonces resolve` | the command reads blocks from the node besides the census and the index |
| `<snapshot>` | `<locks>/` | `reuse prepare` | required input; the lock set records `parent: None` and declares the snapshot counts in `build` |
| `<headers>/` | `<locks>/` | `reuse prepare --headers` | optional: the command reads a header archive when given `--headers` |
| `<locks>/` | `<checkpoint>/` | identity member | `state.json` names the locks fingerprint under `locks`; it is a member of the checkpoint's identity, not a parent. A scan, `reuse stats` and `archive crosscheck` refuse a checkpoint made against other locks |
| `<archive>/` | `<checkpoint>/` | `archive derive --checkpoint` | the second way a checkpoint is written |
| `<locks>/` | reuse curve CSV, derive road | `archive derive` | the command reads the locks; the sidecar's parent is the archive |
| `<index>/` | `<timeline>/` | opened as a pair | the builder opens `<derived>/` together with the index it was built on |
| `<blockprice>/` | `<timeline>/` | `--price`, `build.price` | optional: the table's digest is recorded under `build.price`, not in the parent; `derived timeline --price` refuses a table built on another index |

### If this changes, what follows

The graph line, as steps. A step needs the one above it; rows with the same step number have no order between them in the code.

| Step | Command | What it does |
|---|---|---|
| 1 | the scan with `--graph` | appends runs and `state.json` to `<graph>/`; the graph grows with the same scan, from the same height |
| 2 | `graph fingerprint` | rewrites `<graph>/manifest.json`. It is needed only for a declared parent: without it step 3 seals with `parent: None`, and with a seal left below the index height step 3 refuses |
| 3 | `index build` | appends to `<index>/` |
| 3 | `blockstats build` | the block-stats CSV is rebuilt whole from the graph |
| 4 | `derived build` | appends to `<derived>/` |
| 4 | `price build` | `<blockprice>/` is recomputed whole |
| 4 | `nonces resolve` | `<witness>/` is rebuilt whole. It is not a child of the graph; it uses the index, whose watermark has to be at or above the height of the nonce census |
| 5 | `firstspend build` | appends to `<firstspend>/` |
| 5 | `derived timeline` | `<timeline>/` is rebuilt whole, in one pass over the history |

Rewinds go in the same order: index, then derivatives, then first-spend table.

| What changed | What is brought forward after it, in order | Appends or rebuilt whole |
|---|---|---|
| `<graph>/` | steps 2 to 5 above: `graph fingerprint`; then `index build` and `blockstats build`; then `derived build`, `price build` and `nonces resolve`; then `firstspend build` and `derived timeline` | manifest rewritten; index appends; block stats rebuilt whole; derivatives append; block price recomputed whole; witness table rebuilt whole; first-spend table appends; timeline rebuilt whole |
| `<index>/` | first `derived build`, `price build` and `nonces resolve`; then `firstspend build` and `derived timeline` | derivatives append; block price recomputed whole; witness table rebuilt whole; first-spend table appends; timeline rebuilt whole |
| `<derived>/` | `firstspend build` and `derived timeline`, in either order | first-spend table appends (it refuses derivatives that do not extend its parent); timeline rebuilt whole |
| `<archive>/` | first `archive merge`, which seals the archive and writes `proof/` in the same fusion; then `firstreveal build` | first-reveal table appends, only above its sealed height (anything else is a rebuild in a fresh directory). The curve sidecars name the archive they were computed from and no command compares them with it |
| `<nonces>/` | first `nonces merge` (no pending runs); then `nonces resolve`, with an index whose watermark is at or above the census height | witness table rebuilt whole |
| `<headers>/` | nothing: no artifact declares the header archive as its parent. `reuse prepare --headers` reads it when a lock set is made | not applicable |
| `<locks>/` | a checkpoint made against the previous lock set is refused by the scan, by `reuse stats` and by `archive crosscheck` | not an append: the scan refuses to mix results |
| `<series>/` | first `price build`; then `derived timeline --price` | block price recomputed whole; timeline rebuilt whole. `price verify --series` and `derived timeline-verify --price` compare the recorded digests |

### Roots: no parent artifact

- `<locks>/`: the manifest records `parent: None`.
- `<archive>/`: the manifest has no `parent` key. `build.fused_onto` names the previous archive fingerprint and is not treated as a parent.
- `<headers>/`
- `<nonces>/`
- `<graph>/`
- `<checkpoint>/`: no manifest; `state.json` names the locks as an identity member, not as a parent.
- Without a parent and not functions of the chain alone: the price series, the address book, the check report, the census CSV.
- Conditional: `<index>/` and the block-stats CSV have `parent: None` when they were built on a graph with no manifest.
- Conditional: the curve sidecars have `parent: None` when the archive is not sealed.

## 3. What holds what, and how

This part of the map goes down to the files: for each artifact, the files inside it, the information one record carries, and the technique that makes that record findable without reading the whole file. Table 3a lists the artifacts, table 3b their files, and diagrams 3c and 3d turn the question around and start from the technique. The byte-by-byte layout of each record is in [`formats/`](formats/); this page links there and does not repeat it. Directory names in angle brackets are placeholders: the caller chooses the real name.

### Table 3a. Artifacts

| Artifact | Format tag | What it is | Sealed by | Measured size | Format page |
|---|---|---|---|---|---|
| `<archive>/` | `reveal-archive-v4` | per digest of a revealed key or script (categories keys, scripts20, scripts32): a byte and the first height | `manifest.json` | 111.8 GB measured on a 3.0.x run, of which the sealed archive is 53.9 GB | [RevealArchive-v4](formats/RevealArchive-v4.md) |
| `<archive>/proof/` | `reveal-proof-v1` | the programs seen (programs20, programs32) and the candidate scripts no program has proven yet (unproven20, unproven32) | `proof/manifest.json` | 57.9 GB, counted inside the 111.8 GB of the archive | |
| `<checkpoint>/` | `reuse-scan-v2` | the state of the reuse scan: one bitmap per lock type, `state.json`, `curve.csv` | no manifest: `state.json` carries the `reuse-hits-v2` fingerprint | tens of MB in all (group figure) | [ReuseScan-v2](formats/ReuseScan-v2.md) |
| `<locks>/` | `locks-v2` | per lock type, the lock hashes with their satoshi totals, written by `reuse prepare` from the snapshot | `manifest.json` | 1.5 GB | |
| `<headers>/` | `headers-v2` | the header archive: per height the 80 header bytes, size and weight, and the coinbase scriptSig | `manifest.json` | | [Headers-v2](formats/Headers-v2.md) |
| `<nonces>/` | `nonces-v3` | the nonce census: one 16-byte record per signature (point, height, flags) | `manifest.json` | 59.7 GB | [Nonces-v3](formats/Nonces-v3.md) |
| `<witness>/` | `nonces-witness-v2` | the table `nonces resolve` writes from the census, the index and blocks of the node: 124-byte rows | `manifest.json` | tens of MB in all (group figure) | [Nonces-witness-v2](formats/Nonces-witness-v2.md) |
| `<graph>/` | `graph-v2` | the raw transaction graph: block records with their transactions, inputs and outputs | `manifest.json` | ~301 GB | [Graph-v2](formats/Graph-v2.md) |
| block-stats CSV (caller-named) | `block-stats-v3` | one row of counts and values per block, built from the graph | sidecar `<csv>.meta.json` | tens of MB in all (group figure) | [BlockStats-v3](formats/BlockStats-v3.md) |
| `<index>/` | `outpoint-index-v3` | the outpoint index: blocks, txids, outputs and the spender of each output, addressed by ordinal | `manifest.json` | 229.6 GB | [OutpointIndex-v3](formats/OutpointIndex-v3.md) |
| `<derived>/` | `outpoint-derived-v3` | what is derived from the index: the history of each lock, the inputs of each transaction, the fee of each transaction | `manifest.json` | 185.3 GB | [OutpointDerived-v3](formats/OutpointDerived-v3.md) |
| `<timeline>/` | `derived-timeline-v2` | CSV aggregates written by `derived timeline`: balance bands per checkpoint, creation and spend windows | sidecar `timeline.meta.json` | tens of MB in all (group figure) | [DerivedTimeline-v2](formats/DerivedTimeline-v2.md) |
| `<firstspend>/` | `firstspend-v1` | one row per lock ever spent from, sorted by spending transaction | `manifest.json` | 37.0 GB | [FirstSpend-v1](formats/FirstSpend-v1.md) |
| `<firstreveal>/` | `firstreveal-v2` | one row per revealed key, sorted by first height | `manifest.json` | 34.0 GB | [FirstReveal-v2](formats/FirstReveal-v2.md) |
| `reuse-hits-v2` identity (no directory of its own) | `reuse-hits-v2` | the fingerprint over the locks, the perimeter and the four bitmaps of `<checkpoint>/` | not sealed by a manifest: it is the fingerprint stored in `state.json` | | |
| reuse-stats JSON (`reuse stats --json`) | `reuse-stats-v2` | the JSON output of `reuse stats` | not sealed | | |
| `curve.csv` (in `<checkpoint>/`, or caller-named from `archive derive --curve`) | `reuse-curve-v2` | the reuse curve: per checkpoint height, hits and satoshis per lock type | sidecar `<csv>.meta.json` | tens of MB in all (group figure) | |
| archive curve CSV (caller-named, logical name `revelations.csv`) | `archive-curve-v2` | per window of heights, the counts of records first revealed in the window | sidecar `<csv>.meta.json` | tens of MB in all (group figure) | |
| `<snapshot>` | `dumptxoutset` v2 | the UTXO snapshot, an external input that this project does not write | not applicable | | |
| `<blockprice>/` (the price table, `price build --out`) | `blockprice-v2` | one price per height: `blockprice.bin` and `blockprice.json` | a digest in `blockprice.json` | | [BlockPrice-v2](formats/BlockPrice-v2.md) |
| `<series>/` (a price series, `price import --out`) | `price-series-v2` | an imported series of prices, an external input: `series.csv` and `series.json` | a digest of `series.csv` in `series.json` | | [PriceSeries-v2](formats/PriceSeries-v2.md) |
| address book (caller-named JSON) | `address-book-v2` | groups of labelled addresses, an input of `check --address-book` | not sealed | | [AddressBook-v2](formats/AddressBook-v2.md) |
| check report (caller-named JSON, `check --json`) | `check-report-v3` | the JSON output of `check` | not sealed | | [CheckReport-v3](formats/CheckReport-v3.md) |
| census CSV (default `census.csv`) | none | aggregates of the snapshot per script type and range of 50,000 heights | not sealed | tens of MB in all (group figure) | |

An empty size cell means no measured figure. "Group figure" means the size is measured only for the small artifacts taken together.

### Table 3b. Files

One sub-table per artifact. "Width" is the record width in bytes, given only where it is fixed. "In fingerprint" says whether the file is one of the logical files the seal covers. Ladder files (`.lad`) are caches and are never inside a fingerprint. The directories `<archive>/`, `<headers>/`, `<nonces>/`, `<witness>/`, `<graph>/`, `<index>/`, `<derived>/`, `<firstspend>/` and `<firstreveal>/` also hold a `state.json`, and each sealed one a `manifest.json`; they are not record files and are not listed. The `state.json` of `<checkpoint>/` is listed, because it carries that directory's fingerprint.

**`<archive>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `runs/run_<start>-<through>_<cat>.bin` (cat: keys, scripts20, scripts32, programs20, programs32) | digest, byte, first_height | 24 (keys, scripts20, programs20), 36 (scripts32, programs32) | sorted by the whole record, digest first | runs then merge | no |
| `archive_<cat>_gNNNN.bin` (cat: keys, scripts20, scripts32) | digest, byte, first_height; one record per digest (keys: the byte is the OR of flags; scripts: the largest inner-key count; first_height is the minimum) | 24, 24, 36 | sorted by digest | generations; sorted + ladder; merged from the runs | yes |
| `archive_<cat>_gNNNN.lad` | ladder: every 2048th key | | as the data file | ladder (cache) | no |

**`<archive>/proof/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `proof_programs20_gNNNN.bin`, `proof_programs32_gNNNN.bin` | digest, byte, first_height; the byte is the program bits (output created, or P2SH-P2WSH nested) | 24, 36 | sorted by digest | generations; sorted + ladder | yes |
| `proof_unproven20_gNNNN.bin`, `proof_unproven32_gNNNN.bin` | digest, byte, first_height; the byte is the saturating count of key-shaped pushes in the candidate script; a candidate moves to the archive when a program for it appears | 24, 36 | sorted by digest | generations; sorted + ladder | yes |
| `proof_<cat>_gNNNN.lad` | ladder: step 2048 | | as the data file | ladder (cache) | no |

**`<locks>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `locks_p2pkh.bin`, `locks_p2sh.bin`, `locks_p2wpkh.bin` | lock hash160, satoshi total | 28 | sorted by lock hash, one record per distinct hash, satoshis summed | runs then merge; sorted | yes |
| `locks_p2wsh.bin` | lock sha256, satoshi total | 40 | sorted by lock hash, satoshis summed | runs then merge; sorted | yes |

**`<checkpoint>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `hits_p2pkh.bin`, `hits_p2sh.bin`, `hits_p2wpkh.bin`, `hits_p2wsh.bin` (and `.new` while a commit is pending) | one bit per lock of the matching locks file: bit i is lock i | | positional by lock index | bitmap | yes, as digests under the names `hits_<type>` |
| `state.json` (JSON) | format, road, locks, locks_height, perimeter, last_height, last_block_hash, base_hash, base_seen_at, stats, totals, fingerprint | | not applicable | two-phase commit: bitmaps under `.new`, then this state, then promotion | no (it holds the fingerprint) |
| `curve.csv` | one row per checkpoint: height, hits and satoshis per lock type (p2pkh, p2sh, p2wpkh, p2wsh), the `reuse-hits-v2` fingerprint of that height | | ascending height | CSV + sealed sidecar | yes, as the one logical file of the sidecar |
| `curve.csv.meta.json` | sealed meta: identity over `curve.csv`, fingerprint, build (road, parent, grid, locks, perimeter, rows) | | not applicable | sealed sidecar | not applicable |

**Curve CSVs, caller-named**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| archive curve CSV (`archive curve --out`, logical name `revelations.csv`) | one row per window of heights: height, points, scripts20, scripts32, total (records first revealed in the window) | | ascending window end | CSV + sealed sidecar | yes, as the one logical file of the sidecar |
| its `<csv>.meta.json` | sealed meta with build: road `archive`, parent (the archive), grid, rows, columns, reconstruction | | not applicable | sealed sidecar | not applicable |
| reuse curve CSV (`archive derive --curve`, logical name `curve.csv`) and its `<csv>.meta.json` | same columns as `curve.csv` of `<checkpoint>/`; the sidecar's build has road `derive` and the archive as parent | | ascending height | CSV + sealed sidecar | yes, as the one logical file of the sidecar |

**`<headers>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `headers.bin` | the 80 header bytes verbatim, size, weight | 88 | positional: record i is height i, genesis at index 0 | positional | yes |
| `coinbase.bin` | the coinbase scriptSig of each block, verbatim, concatenated | variable | by height, through `coinbase_off.bin` | offset table | yes |
| `coinbase_off.bin` | the offset in `coinbase.bin` where the height's scriptSig starts | 5 | positional by height | offset table; positional | yes |

**`<nonces>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `nonces_gNNNN.bin` | point, height, flags | 16 | sorted by the whole record; nothing deduplicated | generations; sorted + ladder; runs then merge | yes, as `nonces` |
| `runs/run_<start>-<through>.bin` | point, height, flags | 16 | sorted per run | runs then merge | no |
| `nonces_gNNNN.lad` | ladder: every 4096 records, key = point | | as the data file | ladder (cache) | no |

**`<witness>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `witness.bin` | r, x, key_seen, s, count, height, flags | 124 | rows sorted by their raw bytes | read whole and walked once, grouped by key in memory (no ladder, no index) | yes, as `witness` |

**`<graph>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `runs/run_<start>-<through>.bin` | one block record: height, block hash, time, transaction count, then per transaction txid, flags, inputs (prev txid, prev vout), outputs (value, script) | variable | heights ascending | the concatenation of the run files in height order | only through the logical file `stream`, the sha256 of the whole concatenated stream |

**Block-stats CSV, caller-named**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| the CSV (`blockstats build --out`) | one row per block: height, time, n_tx, n_inputs, n_outputs, value_created_sats, n_unspendable, unspendable_sats | | ascending height | CSV + sealed sidecar | yes, as `csv` |
| `<csv>.meta.json` | sealed meta: identity over `csv`; build: parent (the graph), rows, totals, csv_sha256, rule, reconstruction | | not applicable | sealed sidecar | not applicable |

**`<index>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `blocks.bin` | first_tx, first_out, time | 14 | positional: record 0 is height 1 | positional | yes |
| `txids.bin` | txid | 32 | positional by transaction ordinal | positional (ordinal to txid) | yes |
| `tx_first_out.bin` | first output ordinal of each transaction | 5 | positional by transaction ordinal; strictly increasing | positional; also searched by value through its ladder (sorted + ladder) | yes |
| `tx_first_out.lad` | ladder: every 8192 records, key = the 5-byte value | | as the data file | ladder (cache) | no |
| `outputs.bin` | value, lock hash160 | 27 | positional by output ordinal | positional | yes |
| `txid_index_gNNNN.bin` | txid, first_out, n_out | 40 | sorted by txid; for a duplicated txid the record with the highest first_out is kept | dictionary (txid to first output ordinal); sorted + ladder; generations; runs then merge | yes, as `txid_index` |
| `txid_index_gNNNN.lad` | ladder: every 1024 records, key = txid | | as the data file | ladder (cache) | no |
| `spender_of_gNNNN.bin` | per output ordinal, the spending transaction ordinal (0 is unspent; 2^40 - 1 is "more than one") | 5 | positional by output ordinal; rewritten in full for each generation | positional; generations | yes, as `spender_of` |
| `spend_extra_gNNNN.bin` | spent_out, spender_tx; empty on a chain without duplicate spends | 10 | sorted | read resident, refused above 1024 records; generations | yes, as `spend_extra` |
| `runs/run_<start>-<through>_txids.bin`, `runs/run_<start>-<through>_rawspends.bin`, `runs/sort_<seq>_spends.bin` | txids runs: txid, first_out, n_out; rawspends runs: prevout txid, prevout vout, spender; spends runs: two 5-byte ordinals | 40, 41, 10 | sorted per run | runs then merge | no |

**`<derived>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `history_gNNNN.bin` | lock, out_ord, spender_tx, value; one row per output, spender 0 when unspent | 37 | sorted by (lock, out_ord) | generations; sorted + ladder; runs then merge | yes, as `history` |
| `history_gNNNN.lad` | ladder: every 1024 records, key = lock | | as the data file | ladder (cache) | no |
| `tx_inputs.bin` | spender_tx, out_ord; one row per spend | 10 | sorted by (spender_tx, out_ord) | sorted + ladder; fixed name, grows in place, produced from the spends runs by one streamed merge | yes, as `tx_inputs` |
| `tx_inputs.lad` | ladder: every 4096 records, key = spender_tx | | as the data file | ladder (cache) | no |
| `fees.bin` | the fee of one transaction | 7 | positional by transaction ordinal; grows in place | positional | yes, as `fees` |
| `runs/run_<seq>_history.bin`, `runs/run_<seq>_spends.bin` | history runs: as `history_gNNNN.bin`; spends runs: spender, out_ord, value | 37, 17 | sorted per run | runs then merge | no |

**`<timeline>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `timeline_bands.csv` | checkpoint, band_floor_sats, locks, sats; one row per (checkpoint, balance decade) with non-zero content | | checkpoint ascending, then decade ascending | CSV + sealed sidecar | yes, as `bands` |
| `timeline_windows.csv` | create_from, spend_from, outputs, sats, sat_heights_created, sat_heights_spent; one row per (creation window, spend window or unspent) | | sorted by (creation window, spend window) | CSV + sealed sidecar | yes, as `windows` |
| `timeline_priced.csv` (only with a price table) | `create_from`, `spend_from`, `sats_priced`, `cost_at_creation_<currency>` | | as `timeline_windows.csv` | CSV; its digest is recorded under `build.price` in the sealed meta | no |
| `timeline.meta.json` | sealed meta: identity over `bands` and `windows`; build: parent (derived), grid, checkpoints, rows, files, totals, conventions, price | | not applicable | sealed sidecar | not applicable |

**`<firstspend>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `firstspend_gNNNN.bin` | spender_tx, lock; one row per lock ever spent from | 25 | sorted by (spender_tx, lock) | generations; sorted + ladder; runs then merge | yes, as `firstspend` |
| `firstspend_gNNNN.lad` | ladder: every 2048 records, key = spender_tx | | as the data file | ladder (cache) | no |
| `runs/run_<seq>_firstspend.bin` | spender_tx, lock | 25 | sorted per run | runs then merge | no |

**`<firstreveal>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `keys.bin` | the key digest; one row per revealed key | 20 | sorted by (first_height, digest) | offset table (through `first_off.bin`); sorted; runs then merge on build | yes |
| `first_off.bin` | entry i (zero-based) is the row index in `keys.bin` of the first row of height i+1; one closing entry equal to the row count | 5 | positional by height | offset table; positional | yes |
| `runs/run_<seq>_firstreveal.bin` | first_height, key | 23 | sorted per run | runs then merge | no |

**`<blockprice>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `blockprice.bin` | price_micro, series; series 0 means no price | 9 | positional: height h at record h-1 | positional | no (its digest is in `blockprice.json`) |
| `blockprice.json` | format, kind, rule, record, currency, heights, watermark, priced, priced_from, parents, sentence, prefix, file, digest, built_at, producer | | not applicable | digest of `blockprice.bin` | not applicable |

**`<series>/`**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| `series.csv` | ts, price; one row per observation | | strictly ascending unix seconds | CSV; its digest is in `series.json` | no |
| `series.json` | format, currency, step, stale_after, observation, rule, rows, coverage, origin, file, digest, imported_at, producer | | not applicable | digest | no |

**Other files**

| File | One record | Width | Ordering | Technique | In fingerprint |
|---|---|---|---|---|---|
| address book (caller-named JSON) | an object with a `groups` list; each group has `label`, `claim` (`separate` or `watching`), `addresses`, `origin` | | as written in the file | | no |
| check CSV (`check --csv`) | address, kind, answer, detail, balance_sats, then one column per per-address capability (history, co_inputs, nonce_exposure) | | report order | | no |
| census CSV (default `census.csv`) | type, height_from, height_to, entries, satoshis; one row per (script type, range of 50,000 heights) | | sorted by (type, range start) | | no |
| `graph-digest.json` (in `<archive>/` or `<checkpoint>/`, only with `--graph-digest`) | format, last_height, last_block_hash, contiguous, stream_sha256, beyond, skipped, intervals | | not applicable | per-interval hashes of the serialized graph records, compared with the per-run digests of the reference graph | no |

### Diagrams 3c and 3d. The techniques

The files that use one of eight named techniques, seen from the technique; the other files are only in table 3b. An edge goes from a technique to an artifact, and its label names the files of that artifact that use it.

**Diagram 3c: positional, sorted + ladder, offset table, dictionary**

```mermaid
flowchart LR
    pos{{"positional"}}
    lad{{"sorted + ladder"}}
    off{{"offset table"}}
    dict{{"dictionary"}}
    hdr[("&lt;headers&gt;/")]
    idx[("&lt;index&gt;/")]
    der[("&lt;derived&gt;/")]
    frev[("&lt;firstreveal&gt;/")]
    price[("&lt;blockprice&gt;/")]
    arch[("&lt;archive&gt;/")]
    proof[("&lt;archive&gt;/proof/")]
    non[("&lt;nonces&gt;/")]
    fsp[("&lt;firstspend&gt;/")]
    pos -->|"headers.bin, coinbase_off.bin"| hdr
    pos -->|"blocks.bin, txids.bin, tx_first_out.bin, outputs.bin, spender_of_gNNNN.bin"| idx
    pos -->|"fees.bin"| der
    pos -->|"first_off.bin"| frev
    pos -->|"blockprice.bin"| price
    lad -->|"archive_&lt;cat&gt;_gNNNN.bin"| arch
    lad -->|"proof_&lt;cat&gt;_gNNNN.bin"| proof
    lad -->|"nonces_gNNNN.bin"| non
    lad -->|"tx_first_out.bin, txid_index_gNNNN.bin"| idx
    lad -->|"history_gNNNN.bin, tx_inputs.bin"| der
    lad -->|"firstspend_gNNNN.bin"| fsp
    off -->|"coinbase.bin through coinbase_off.bin"| hdr
    off -->|"keys.bin through first_off.bin"| frev
    dict -->|"txid_index_gNNNN.bin"| idx
```

Legend: hexagon = technique; cylinder = artifact on disk; solid arrow = the technique is used by the files named on the arrow.

| Technique | What it means | Where it is used |
|---|---|---|
| positional | the place of a record is computed from the height or ordinal it belongs to (a height, a transaction ordinal, an output ordinal), with no search | `<headers>/`: `headers.bin`, `coinbase_off.bin`. `<index>/`: `blocks.bin`, `txids.bin`, `tx_first_out.bin`, `outputs.bin`, `spender_of_gNNNN.bin`. `<derived>/`: `fees.bin`. `<firstreveal>/`: `first_off.bin`. `<blockprice>/`: `blockprice.bin` |
| sorted + ladder | the file is sorted by its key, and a `.lad` cache beside it samples one key every N records (1024 to 8192, by file) | `<archive>/`: `archive_<cat>_gNNNN.bin`. `<archive>/proof/`: `proof_<cat>_gNNNN.bin`. `<nonces>/`: `nonces_gNNNN.bin`. `<index>/`: `tx_first_out.bin`, `txid_index_gNNNN.bin`. `<derived>/`: `history_gNNNN.bin`, `tx_inputs.bin`. `<firstspend>/`: `firstspend_gNNNN.bin` |
| offset table | the data file is addressed through a second file of fixed-width offsets, one entry per height | `<headers>/`: `coinbase.bin` through `coinbase_off.bin`. `<firstreveal>/`: `keys.bin` through `first_off.bin` |
| dictionary | sorted records that turn a key into a value: a txid into its first output ordinal | `<index>/`: `txid_index_gNNNN.bin` |

**Diagram 3d: generations, runs then merge, bitmap, CSV + sealed sidecar**

```mermaid
flowchart LR
    gen{{"generations"}}
    runs{{"runs then merge"}}
    bmp{{"bitmap"}}
    csv{{"CSV + sealed sidecar"}}
    arch[("&lt;archive&gt;/")]
    proof[("&lt;archive&gt;/proof/")]
    non[("&lt;nonces&gt;/")]
    idx[("&lt;index&gt;/")]
    der[("&lt;derived&gt;/")]
    fsp[("&lt;firstspend&gt;/")]
    frev[("&lt;firstreveal&gt;/")]
    locks[("&lt;locks&gt;/")]
    ckpt[("&lt;checkpoint&gt;/")]
    curve[("curve CSVs, caller-named")]
    bst[("block-stats CSV")]
    tl[("&lt;timeline&gt;/")]
    gen -->|"archive_&lt;cat&gt;_gNNNN.bin"| arch
    gen -->|"proof_&lt;cat&gt;_gNNNN.bin"| proof
    gen -->|"nonces_gNNNN.bin"| non
    gen -->|"txid_index_gNNNN.bin, spender_of_gNNNN.bin, spend_extra_gNNNN.bin"| idx
    gen -->|"history_gNNNN.bin"| der
    gen -->|"firstspend_gNNNN.bin"| fsp
    runs -->|"runs/, then archive_&lt;cat&gt;_gNNNN.bin"| arch
    runs -->|"locks_&lt;type&gt;.bin"| locks
    runs -->|"runs/, then nonces_gNNNN.bin"| non
    runs -->|"runs/, then txid_index_gNNNN.bin"| idx
    runs -->|"runs/, then history_gNNNN.bin and tx_inputs.bin"| der
    runs -->|"runs/, then firstspend_gNNNN.bin"| fsp
    runs -->|"runs/, then keys.bin"| frev
    bmp -->|"hits_&lt;type&gt;.bin"| ckpt
    csv -->|"curve.csv"| ckpt
    csv -->|"archive curve CSV, reuse curve CSV"| curve
    csv -->|"the CSV"| bst
    csv -->|"timeline_bands.csv, timeline_windows.csv"| tl
```

Legend: hexagon = technique; cylinder = artifact on disk; solid arrow = the technique is used by the files named on the arrow.

| Technique | What it means | Where it is used |
|---|---|---|
| generations | the file name carries a generation number (`_gNNNN`) | `<archive>/`: `archive_<cat>_gNNNN.bin`. `<archive>/proof/`: `proof_<cat>_gNNNN.bin`. `<nonces>/`: `nonces_gNNNN.bin`. `<index>/`: `txid_index_gNNNN.bin`, `spender_of_gNNNN.bin`, `spend_extra_gNNNN.bin`. `<derived>/`: `history_gNNNN.bin`. `<firstspend>/`: `firstspend_gNNNN.bin` |
| runs then merge | the pass writes run files, each sorted on its own, and a merge fuses them into the sorted file | `<archive>/`: `runs/`, then `archive_<cat>_gNNNN.bin`. `<locks>/`: `locks_<type>.bin` (the runs are temporary files, deleted at the end). `<nonces>/`: `runs/`, then `nonces_gNNNN.bin`. `<index>/`: `runs/`, then `txid_index_gNNNN.bin`. `<derived>/`: `runs/`, then `history_gNNNN.bin` and `tx_inputs.bin`. `<firstspend>/`: `runs/`, then `firstspend_gNNNN.bin`. `<firstreveal>/`: `runs/`, then `keys.bin` |
| bitmap | one bit per record of another file, in that file's order | `<checkpoint>/`: `hits_<type>.bin`, one bit per lock of the matching locks file |
| CSV + sealed sidecar | a CSV whose sha256 is sealed in a `.meta.json` beside it | `<checkpoint>/`: `curve.csv`. Curve CSVs, caller-named: the archive curve CSV and the reuse curve CSV. Block-stats CSV. `<timeline>/`: `timeline_bands.csv`, `timeline_windows.csv` |

### The same question, two techniques

`firstspend between` and `firstreveal between` both answer "what happened first in this window of heights", and they find the start of the window in two different ways. The first-spend table is sorted by the ordinal of the spending transaction, not by height, so `firstspend between` needs `<index>/` too: the index's `first_tx` array (from `blocks.bin`, positional by height, held in memory) turns the two heights into a window of transaction ordinals. It then bisects the table's ladder, held in memory with one key every 2048 rows, for the rightmost sample strictly below the low key, and reads forward, skipping the rows below the low key and stopping at the high key. The first-reveal table is sorted by (first_height, digest) and carries its own offset table: `first_off.bin` is loaded whole, and the rows of height h are `keys.bin` from entry h-1 to entry h of it, one read per height. It needs no ladder, no bisection and no other artifact.

| Command | Reads | How the start of the window is found |
|---|---|---|
| `firstspend between` | `<firstspend>/` and `<index>/` | heights to transaction ordinals through `first_tx` of `<index>/blocks.bin`, then a bisection of the ladder (one key every 2048 rows) and a forward read to the high key |
| `firstreveal between` | `<firstreveal>/` only | `first_off.bin`, one entry per height: the rows of height h are `keys.bin` from entry h-1 to entry h |

## 4. Which question reads which artifact

The CLI has 19 commands that answer a question from artifacts already built. This section says which artifacts each of them opens, which file holds the answer where that is fixed, and which of them contact the node: one always, one only with `--rpc`, one unless `--headers` is given, sixteen never.

### Matrix 4a. Queries and the artifacts they read

The matrix is split in two by family. A command that reads from both families is in both.

**Archive, nonce and reuse side**

| Command | `<archive>/` | `<headers>/` | `<nonces>/` | `<witness>/` | `<firstreveal>/` | curve CSV | other | node |
|---|---|---|---|---|---|---|---|---|
| `check` | o | | | o | | | o | optional |
| `archive lookup` | R | | | | | | | |
| `nonces groups` | | | R | | | | | |
| `nonces lookup` | | | R | | | | | |
| `nonces address` | | | o | | | | | yes |
| `headers show` | | R | | | | | | |
| `firstreveal between` | | | | | R | | | |
| `curve deltas` | | | | | | R | | |
| `curve dates` | | o | | | | o | | optional |

**Graph, index and derived side**

| Command | `<graph>/` | `<index>/` | `<derived>/` | `<firstspend>/` | other | node |
|---|---|---|---|---|---|---|
| `check` | | o | o | | o | optional |
| `nonces address` | | R | R | | | yes |
| `graph show` | R | | | | | |
| `index lookup` | | R | | | | |
| `derived history` | | R | R | | | |
| `derived fee` | | R | R | | | |
| `derived cospends` | | R | R | | | |
| `derived supply` | | R | R | | o | |
| `firstspend between` | | R | | R | | |
| `blockstats summary` | | | | | R | |
| `price at` | | | | | R | |
| `price daily` | | R | | | R | |

Legend: `R` = required; `o` = optional; empty = not read. Node column: `yes` = the command contacts the node; `optional` = only on the conditions below; empty = never.

- `check`: `--index` and `--derived` go together, one without the other is refused. "Other" is the address book (`--address-book`). The node is contacted only with `--rpc`, which has no default here.
- `nonces address`: `--nonces` is optional and needs a census with a fused file.
- `curve dates`: one of `--curve` (a `curve.csv`) or `--heights` is required. The node is contacted unless `--headers` is given.
- `curve deltas`: the curve CSV is read with its sidecar, which is checked.
- `derived supply`: "other" is a price table built on this index (`--price`).
- `blockstats summary`: "other" is the block-stats CSV. `price at` and `price daily`: "other" is `<blockprice>/` (`--blockprice`).
- No query reads `<locks>/` or `<checkpoint>/`.
- A directory flag marked `R` that is not given on the command line takes `$NODSIG_HOME/<role>` when that directory exists, except `--blockprice`, `--index` of `price daily` and the positional CSVs, which are always given.

### Table 4b. The question, the command, the file

The file column names the file whose records hold the answer (table 3b). It is empty where more than one file takes part and the reading path is not fixed in one sentence. The table is a selection: matrix 4a has every query.

| Question | Command | Artifact | File that holds the answer |
|---|---|---|---|
| Has this key been revealed? (by address or key) | `check --archive` (capability `exposure`) | `<archive>/` | the merged files `archive_<cat>_gNNNN.bin` through their ladder, and any runs not fused yet |
| Has this key been revealed? (by digest) | `archive lookup` | `<archive>/` | |
| The history of a lock | `derived history` with `--lock` or `--spk` | `<derived>/` and `<index>/` | `history_gNNNN.bin`: one row per output of the lock, with its spender and value |
| The fee of a transaction | `derived fee` with `--derived` and `--index` | `<index>/` and `<derived>/` | the txid becomes a transaction ordinal through `<index>/` (`txid_index_gNNNN.bin`, then `tx_first_out.bin`); `<derived>/tx_inputs.bin` is read to recognise a coinbase; the fee is read from `<derived>/fees.bin`, 7 bytes at ordinal x 7. No node |
| Co-spends of a transaction or output | `derived cospends` with `TXID[:VOUT]` | `<derived>/` and `<index>/` | |
| The spender of an output | `index lookup` with `TXID:VOUT` | `<index>/` | `txid_index_gNNNN.bin` turns the txid into its first output ordinal; `spender_of_gNNNN.bin` holds the spending transaction ordinal of each output ordinal, and `spend_extra_gNNNN.bin` the spenders when the slot says more than one |
| Keys revealed in a window of heights | `firstreveal between --from --to` | `<firstreveal>/` | `keys.bin`, through `first_off.bin` |
| Locks first spent from in a window of heights | `firstspend between --from --to` | `<firstspend>/` and `<index>/` | `firstspend_gNNNN.bin` through its ladder; `<index>/blocks.bin` turns the heights into transaction ordinals |
| A nonce point of the census | `nonces lookup` with the points | `<nonces>/` | `nonces_gNNNN.bin`, read together with any pending runs |
| The groups of the census | `nonces groups` | `<nonces>/` | `nonces_gNNNN.bin`, read together with any pending runs |
| The nonce exposure of an address | `check --witness` (capability `nonce-exposure`) | `<witness>/` | `witness.bin`, walked once |
| Per-block statistics | `blockstats summary` | block-stats CSV | the CSV, one row per block |
| The reuse curve and its deltas | `curve deltas` | `curve.csv` | the CSV, with its sidecar checked |
| The dates of the heights of a curve | `curve dates --curve` | `curve.csv`, and `<headers>/` or the node | with `--headers` the dates come from `<headers>/`, offline; without it, from the node |

### Diagram 4. What check plugs in

`check` is the one query whose artifacts are all optional. Each thing it is given fills one or more capabilities of its report; everything is optional, and a capability with nothing plugged in still appears in the report, filled by a stub.

```mermaid
flowchart LR
    addr("addresses, keys, a list file")
    book("address book")
    arch[("&lt;archive&gt;/")]
    idx[("&lt;index&gt;/")]
    der[("&lt;derived&gt;/")]
    wit[("&lt;witness&gt;/")]
    btc("the node")
    chk["check"]
    expo>"exposure"]
    hist>"history"]
    coin>"co-inputs"]
    lnk>"linkage"]
    nexp>"nonce-exposure"]
    bal>"balance"]
    addr -->|"positional, --key, --file"| chk
    book -->|"--address-book"| chk
    arch -->|"--archive"| chk
    idx -->|"--index"| chk
    der -->|"--derived"| chk
    wit -->|"--witness"| chk
    btc -->|"--rpc"| chk
    chk -->|"--archive"| expo
    chk -->|"--index with --derived"| hist
    chk -->|"--index with --derived"| coin
    chk -->|"--index with --derived"| lnk
    chk -->|"--witness"| nexp
    chk -->|"--rpc"| bal
```

Legend: rectangle = command; cylinder = artifact on disk; rounded = external input or the node; flag shape = capability of the report. Solid arrow into `check` = what it reads, with the option that names it; solid arrow out of `check` = the capability that option fills.

| Option | What it names | Capability it fills | Optional |
|---|---|---|---|
| `--archive` | `<archive>/` (`reveal-archive-v4`) | `exposure` | yes |
| `--index` with `--derived` | `<index>/` (`outpoint-index-v3`) and the `<derived>/` (`outpoint-derived-v3`) built on it | `history`, `co-inputs`, `linkage` | yes, both or neither |
| `--witness` | `<witness>/` (`nonces-witness-v2`) | `nonce-exposure` | yes |
| `--rpc` (with `--cookie-file`) | no artifact: a live node | `balance` | yes |
| `--address-book` | an `address-book-v2` JSON file | none: it adds addresses, and the groups for `linkage` | yes |
| positional addresses, `--key`, `--file` | no artifact: the addresses and keys to check | none | at least one address, key, file or address book is given |

`--linkage-depth N` (default 1) is not an input: it sets the depth of `linkage`. The four directory options default to `$NODSIG_HOME/<role>` when that directory exists. `check` takes no `<graph>/`, `<headers>/`, `<nonces>/`, `<locks>/`, `<firstspend>/`, `<firstreveal>/` or `<checkpoint>/` option.

### Table 4c. Verify and maintain

| Command | Kind | Artifact it works on | What it reads besides | Needs the node |
|---|---|---|---|---|
| `reuse verify` | verify | `<locks>/` | | no |
| `archive verify` | verify | `<archive>/` | its `proof/`, when present | no |
| `archive crosscheck` | verify | `<archive>/` | `<locks>/`; optionally the scan's `state.json` (`--reuse-state`) and a curve CSV with its sidecar (`--curve`) | no |
| `nonces verify` | verify | `<nonces>/` | | no |
| `nonces witness-verify` | verify | `<witness>/` | optionally `<nonces>/` (`--nonces`) | no |
| `headers verify` | verify | `<headers>/` | | no |
| `headers crosscheck` | verify | `<headers>/` | `<index>/`, sealed: `blocks.bin` and `txids.bin` | no |
| `graph digest` | verify | `graph-digest.json` in the scan's own directory (`--scan`: `<archive>/` or `<checkpoint>/`) | | no |
| `index verify` | verify | `<index>/` | optionally `<graph>/` (`--graph`) | no |
| `derived verify` | verify | `<derived>/` | optionally `<index>/` (`--index`) | no |
| `derived timeline-verify` | verify | `<timeline>/` | optionally `<derived>/` (`--derived`) and a price table (`--price`) | no |
| `firstspend verify` | verify | `<firstspend>/` | optionally `<derived>/` (`--derived`) | no |
| `firstreveal verify` | verify | `<firstreveal>/` | optionally `<archive>/` (`--archive`) | no |
| `blockstats verify` | verify | block-stats CSV and its `.meta.json` | optionally `<graph>/` (`--graph`) | no |
| `price series-verify` | verify | `<series>/` | | no |
| `price verify` | verify | `<blockprice>/` | optionally `<index>/` and every price series (both are needed to recompute) | no |
| `report` | maintain | up to nine artifact directories, at least one: `--graph`, `--headers`, `--archive`, `--nonces`, `--witness`, `--index`, `--derived`, `--firstspend`, `--firstreveal` | the host's CPU and memory description | no |
| `reuse stats` | maintain | `<checkpoint>/` (a bitmap commit left pending is finished or unwound) | `<locks>/` | no |
| `nonces rewind` | maintain | `<nonces>/`, rewritten in place | | no |
| `nonces bench` | maintain | none: a timing measurement that writes no file | | yes |
| `headers stats` | maintain | `<headers>/` | | no |
| `graph stats` | maintain | `<graph>/` | | no |
| `index rewind` | maintain | `<index>/`, rewritten in place | `<graph>/` (one block hash) | no |
| `index stats` | maintain | `<index>/` | | no |
| `derived rewind` | maintain | `<derived>/`, rewritten in place | `<index>/`, already rewound | no |
| `derived stats` | maintain | `<derived>/` | | no |
| `firstspend stats` | maintain | `<firstspend>/` | | no |
| `firstspend rewind` | maintain | `<firstspend>/`, rewritten in place | `<derived>/`, already rewound | no |
| `firstreveal stats` | maintain | `<firstreveal>/` | | no |
| `price stats` | maintain | `<blockprice>/` | | no |
| `manifest reseal` | maintain | the `manifest.json` of a directory, rewritten; a statement file is created beside it when absent | optionally the manifest of the parent directory (`--parent`) | no |

## 5. The three layers

```mermaid
flowchart LR
    bulk("bulk and streaming reads<br/>billions of records")
    ext("extension within the same runtime")
    point("point queries or remote access")

    l0[("L0 data at rest<br/>the .bin formats + canonical fingerprint")]
    l1["L1 in-process interfaces<br/>the contracts"]
    l2["L2 inter-process / network<br/>the query protocol<br/>documented, no endpoint in the code"]

    bulk -->|"shared files, mmap/pread: always here"| l0
    ext -->|"direct call"| l1
    point -->|"UDS / stdin-stdout / TCP / HTTP / gRPC"| l2
    l2 -.->|"the same L1 operations over a transport"| l1
```

Legend: cylinder = data on disk; rectangle = a layer that is an interface, not a file; rounded = the access pattern that arrives from outside. Solid arrow = that access pattern goes through this layer, over the transport on the label. Dotted arrow = L2 carries the L1 operations. L2 is drawn as documented: no file in the code exposes a query endpoint.

| Layer | What it is | Transport | Access pattern | Documented in | In the code today |
|---|---|---|---|---|---|
| L0, data at rest | the `.bin` formats and the canonical fingerprint | shared files, `mmap`/`pread`, zero-copy | bulk and streaming (billions of records): always here, never over the network | [`formats/`](formats/) | each artifact's module defines its format tag; sealing and verification are shared in `src/nodsig/artifact.py` (`seal_manifest`, `verify_sealed`, `reseal`, `declared_parent`, `make_identity`, `identity_fingerprint`) |
| L1, in-process interfaces | the contracts, idiomatic per language | direct call | extension within the same runtime | [`contracts/`](contracts/) | the contract names are not identifiers in `src/nodsig/`; the code refers to `docs/contracts/Artifact.md` in docstrings only |
| L2, inter-process or network | an exchange protocol: the same L1 operations over a transport, only the point-query surface (`lookup/fee/exposure/balance`), default UDS or localhost | UDS / stdin-stdout / TCP / HTTP / gRPC | point queries or remote access, where the round-trip amortizes | [`ARCHITECTURE.md`](ARCHITECTURE.md) | no file in `src/nodsig/` exposes a query endpoint; the only network code is the outbound clients to the node |

The access rule: "the access pattern chooses the transport. Bulk scans stay at L0; NEVER wrap the hot streaming path in an RPC. The network touches only the point-query surface."

The L1 contracts, by group:

- Readers: [IndexReader](contracts/IndexReader.md), [HistoryBackend](contracts/HistoryBackend.md), [BalanceBackend](contracts/BalanceBackend.md), [FeeBackend](contracts/FeeBackend.md), [CoSpendBackend](contracts/CoSpendBackend.md), [ExposureLookup](contracts/ExposureLookup.md), [AddressCodec](contracts/AddressCodec.md), [NonceExposureBackend](contracts/NonceExposureBackend.md), [LinkageBackend](contracts/LinkageBackend.md)
- Builder: [Artifact](contracts/Artifact.md)
- External input: [PriceSource](contracts/PriceSource.md)
- Live seams: [LiveSource](contracts/LiveSource.md), [Matcher](contracts/Matcher.md)
- Node: [NodeClient](contracts/NodeClient.md)
