# Changelog

What changed, and — the section no generic changelog has — **what it costs
you**. Updating this tool is free; rebuilding artifacts is not, and the honest
unit for that is hours, not megabytes.

This file exists for a reason particular to this repository: the public history
starts from a single squashed root, so "read the commits" is not an answer
available to anyone arriving from outside.

Three questions are answered under every release:

1. **what changed on the command line** — the promise until the next major;
2. **what changed in the formats**, with the old and new tags;
3. **do your existing artifacts still work?** and if not, **how long it takes
   to rebuild them, in real hours**.

The two clocks of this project stay separate, as
[the README's *Stability* section](README.md) says: the **formats** are the
contract, the **CLI** is convenience, and `reveal-archive-v2` inside a tool
numbered 1.3.0 is not a discrepancy. Artifacts are identified by their
fingerprint, never by a tag.

## 3.4.10 (a reveal archive no longer seals a height its files do not reach)

A correction to `archive merge`, found by reading the code for a design
review and then reproduced: no format moves, no fingerprint moves, no command
changes.

**What was wrong.** A fusion takes the height it seals from `state.json`.
Put an older sealed archive back beside a newer state that has no run left
(a restore that brings back the files and not the state, or a copy taken
while a fusion ran) and `archive merge` sealed the state's height over the
older bytes. On the five-block chain of the suite: an archive at height 3
beside the state of height 5 came out sealed as `1..5` with the files of 3,
and `archive verify --deep` passed, because nothing in the files says where
the chain ends. A key revealed only at heights 4 or 5 would then have been
answered "not revealed up to 5". Present since 3.4.3, where the seal began
to follow a watermark that moved without writing a run; the two cases looked
the same.

**It takes a wrong restore to get there.** Scanning and fusing in one
directory does not produce it.

**What changed.** `state.json` names the seal it stands on (`seal`, the
manifest's fingerprint). `archive scan`, `archive merge`, `archive verify`
and the readers that open an archive with its state refuse a state that names another seal than the one on disk, before any file
is touched. [RevealArchive-v4](docs/formats/RevealArchive-v4.md) has the
rule.

### Do your artifacts still work?

Yes, all of them, and nothing is rebuilt: no sealed byte and no fingerprint
moves. A `state.json` written by
an earlier release has no `seal` and is read as before; the field appears the
first time this release writes the state. Until then that directory is not
covered by the check.

**If you ever restored an archive without its state**, compare the
`coverage.to` of its `manifest.json` with what you know you scanned; an
archive you built and fused in place is not concerned.

**A manifest edited and re-sealed by hand** is now also noticed by
`archive verify` when the state beside it still names the original seal.

## 3.4.9 (the repeated points of the census, without a step of Python per signature)

A small release of speed for `nonces groups` and `nonces resolve`: no format
moves, no fingerprint moves, no command changes.

**Finding the repeated points.** Both commands begin by walking the whole
fused census to find the points sighted more than once, and that walk took a
step of Python per signature: 3.9 billion steps on the 2026 chain, where it
was measured at 1,276 s of the 1,446 s a `nonces resolve` takes. All but a
few rows in a thousand are points sighted once. The walk now goes by slabs
(`columns.same_as_before`, as the fusion's own count already did) and reads
one at a time only the rows that repeat: the same groups, the same counts,
the same sampled heights, the same sha256 checked as the bytes go past.

**What is measured, and what is not yet.** On a laptop, on a synthetic
census of 20 million records, the loop took 27.5 s and the walk by slabs
2.3 s, of which 1.5 s is reading the file and its sha256. It has not yet
been timed on the full chain as released.

**Where the loop stays.** A census with runs not yet fused, and
`--min-count 1`, are still walked a record at a time.

**The same groups.** `tests/test_blockwise_equivalence.py` pins the walk by
slabs to the per-record loop on random censuses, with groups that open and
close across the end of a slab.

**A docstring that said the opposite.** `witness._heights_of_groups` claimed
it made no pass over the whole file. It always made one; it says so now.

### Command line

Nothing changed.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are, with the same fingerprints.

## 3.4.8 (opening the index no longer takes a step of Python per block)

A small release of speed for every question that opens the index, and a
correction of a cost the documents understated: no format moves, no
fingerprint moves, no command changes.

**Opening the index.** `blocks.bin` is held in memory as three arrays, and
every command that opens the index (`index lookup` and `check` with an
index among them) filled them with a step of Python per block: about a million steps on the 2026 chain, at every
question. The same arrays are now filled a byte column at a time
(`columns.field_values`), from the same slabs, checked against the same
sha256, with the same errors.

**What is measured, and what is not yet.** On a laptop, on a synthetic
`blocks.bin` of 978,310 records, the loop took between 1.0 and 1.4 s and the
column road takes 0.08 s. It has not yet been timed on the full chain as
released. A build or an append opens the index a handful of times: this is a
gain for single questions, not for a pass.

**The same values.** `tests/test_blockwise_equivalence.py` pins the new road
to the per-record loop on random slabs.

### Command line

Nothing changed.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are, with the same fingerprints.

### Documentation

The README, `docs/ARTIFACTS.md`, `docs/building.md`,
`docs/build-and-query.md` and the help of `--nonces` said the nonce census
costs "~10% CPU" of a scan. Measured between equal roads it adds 29% of the
scan's time on early blocks and 41% on recent ones, and a scan that emits the
census or the graph runs on the reference road, about half as fast as the
archive-only scan on the native kernel. `docs/ARTIFACTS.md` also said the
graph "costs disk, not time": it costs about 6% of the pass between equal
roads. The documents now say what was measured.

## 3.4.7 (six more loops over whole files walk them by slabs and columns)

A release of speed for an append and a rewind, with one refusal for an input
that can only be corrupt: no format moves, no fingerprint moves, no command
changes.

3.4.6 took the slab road in the index and the derivatives. What was left of a
one-day append of the 2026 chain was then measured the same way, and six more
loops of Python over whole files came out of it. Each is now asked of byte
columns, a slab at a time (`columns`, which gains `field_max` and
`same_as_before`):

| loop | on the 2026 chain | a prototype of the new road |
|---|---|---|
| the six tallies of the nonce census, recounted at every fusion | 803 s of a 921 s fusion | 132 s |
| the scan of `firstspend` over `history` | 740 s | see below |
| the rewind of `txid_index` in an index rewind | 367 s | 132 s |
| the scan of `firstreveal` over the archive's keys | 278 s | 27 s |
| the graph's fingerprint (two sha256 of every byte) | 276 s | 160 s of wall time, on two cores |
| the join of `resolve` against the whole resolver | 118 s | 37 s |

**What is measured, and what is not yet.** The times on the left are of 3.4.6
on the full chain. The ones on the right are of prototypes on the same files,
at the density of an append, and for two loops the road in this release is
NOT that prototype: the first prototypes of the `firstspend` scan and of the
`resolve` join won on an append and lost on a first build, where every record
is wanted (3.3 and 2.3 times the loop's time on synthetic files). They were
redrawn until one road held at both ends. On synthetic files of a few million
records, on a laptop, against the loops of 3.4.6:

| | first build | half-way | append |
|---|---|---|---|
| `firstspend` scan | 1.01 | 0.85 | 0.29 |
| `resolve` join | 0.99-1.03 | 0.63 | 0.35 |
| `firstreveal` scan | 0.77 | | 0.13 |

(the new road's time over the loop's: below 1 is faster). None of the six
roads has yet been timed on the full chain as released. A first build is not
meant to be faster: the aim there was not to be slower.

**The same bytes.** `tests/test_blockwise_equivalence.py` writes each replaced
loop the old way and pins the new road to its rows, counts and refusals, with
slabs of one record and up, thresholds on the byte boundaries, groups that
cross a slab, and a resume from every state a scan writes on its way. An
outside review ran its own comparisons of the six roads against the code of
3.4.6, some 300,000 cases, and found no difference in bytes. What it did find
is fixed or said here: an exception of the wrong kind in `firstspend` for a
floor no spender can reach (a corrupt manifest), now the empty answer the loop
gave; the cost of a txid the resolver does not hold (below); and two branches
the suite did not reach, the checkpoints by the clock, which now have a test.

**Four things do change, none of them in an artifact:**

- **the graph's fingerprint uses two threads**, and so up to two cores, for
  the wall time of one hash. The number is the same.
- **the scans of `firstspend` and `firstreveal` cut their intermediate runs
  elsewhere.** `firstspend` checkpoints at the end of a slab (still on the
  first row of a lock); `firstreveal` does the same for the checkpoint its
  clock calls. The runs are fused, so the tables are the same bytes; a scan
  interrupted under 3.4.6 resumes under 3.4.7, and the other way round.
- **a rewind of the index refuses two records with one txid** in a
  `txid_index` generation its own fusion deduplicated (`OutpointError`, with a
  count of the pairs). The old sift dropped one in silence. No fusion writes
  such a file.
- **`index build --tolerate-unresolved` pays more for each spend of a txid the
  resolver does not hold**: about twice the loop's time on a synthetic file
  where every spend is one. That flag is for deliberately partial data, and an
  index built with it is not for publication.

### Command line

Nothing changed.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are, with the same fingerprints. An index that trips
the new refusal was already corrupt under 3.4.6; the message says which file
and asks for a rebuild.

### Documentation

`docs/ARCHITECTURE.md`, under step (2), says which loops took the slab road in
this release, what each cost on the 2026 chain and what the prototypes took.

## 3.4.6 (the loops over whole files of an append walk them by slabs and columns)

A release of speed, and three refusals for inputs that can only be corrupt:
no format moves, no fingerprint moves, no command changes.

Measured on a one-day append of the 2026 chain, 73% of the time of the index
and the derivatives went to three loops of Python over whole files that change,
or count, a handful of their records: the fusion of `spender_of.bin` (725 s),
the derivatives' re-read of it to find one cycle's edges (241 s of a 269 s
phase), and the derivatives' seal (743 s, of which 620–690 s the statistics of
`history` and 97 s the sum of `fees`). A fourth was in the derivatives'
rewind: the per-row sift of `history` (1,589 s). Each now walks its file a slab
at a time and asks its questions of byte columns (new module `columns`): the
slabs are copied, hashed or summed whole, and only the records a column test
singles out are settled one by one. The fusion of `spender_of.bin` takes the
same road inside a rewind of the index.

**What is measured, and what is not yet.** Prototypes of these roads, run on
the same files of the 2026 chain, took 36, 25, 310, 22 and 421 s against the
725, 241, 690, 97 and 1,589 above. The roads in this release are not those
prototypes, and they have not yet been timed on the full chain. What has been
timed is the fusion of `spender_of.bin` on a synthetic file of 2 million slots,
on a laptop: an append that gives a few slots an edge went from 1.1 s to
0.07 s, and a first build, where nearly every slot receives one, took 1.19 s
against 1.18. A first build is not faster, and is not meant to be: the work
there is the edges themselves.

**The same bytes.** `tests/test_blockwise_equivalence.py` writes each replaced
loop the old way and pins every road to its bytes, digests and counts, on
random records with slabs small enough that every case falls across a
boundary, and with cuts drawn from a list a random draw seldom gives (zero,
one, byte boundaries, a first significant byte of 0xFF). An outside review of
the new roads against 3.4.5 found no difference in bytes; the refusals it
found the suite did not reach now each have a test that fails without them.

**Three refusals are new**, all `OutpointError`, all for inputs the old loops
could only have met as corruption:

- **spend runs out of order** are refused where they are seen. The per-slot
  walk refused an edge below its position only at the end; written by
  position, it would land on a slot already settled.
- **two `history` rows with one key** in a generation its own fusion
  deduplicated are refused with a count of the pairs. The old sift dropped the
  second one in silence.
- **a state that miscounts the slots** of the previous `spender_of.bin` is
  refused. With fewer slots than the file holds, the old loop used the first
  ones in silence; with more, it stopped on a bare `StopIteration`.

### Command line

Nothing changed.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are, with the same fingerprints. An artifact that
trips one of the new refusals was already corrupt under 3.4.5; the message
says which file and asks for a rebuild.

### Documentation

`docs/ARCHITECTURE.md` names `columns` among the shared components and, under
step (2), says which four loops took the slab road, what each cost on the
2026 chain and what the prototypes took. It also says that the derivatives'
rewind of `history` no longer sifts row by row.

## 3.4.5 (a rewind of the derivatives summed its fee tail in pieces that split records)

A correction, and nothing else: no format moves, no fingerprint moves, no
command changes.

**`derived rewind` committed a wrong fee total and its seal refused it.** A
rewind takes the fees of the transactions it drops off the committed total,
and read that tail of `fees.bin` in fixed 8 MiB pieces. A fee is 7 bytes and 7
does not divide 8 MiB: from the second piece on every record was split across
two reads and summed as two wrong numbers. The seal re-adds the whole file and
compares it with the committed total, so it refused, as it should; the files
themselves were cut right, since the cut does not depend on that sum. The tail
is now read with `read_slabs`, which only ever yields whole records. Only a
rewind that drops more than 8 MiB of fees, about 1.2 million transactions,
reached the bug, which is why the synthetic chains of the tests never did.

The first real rewind of the derivatives found it. A new test sums the tail in
slabs smaller than it and not a multiple of 7, shows that the old piecewise
reading differs, and rewinds a chain with the tail read two records at a time.

### Command line

Nothing changed.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are. A build and an append never read the tail; a
rewind that dropped less than 8 MiB of fees summed it right. A rewind that was
refused left `history` fused and `fees.bin` and `tx_inputs.bin` cut, with a
wrong total in its state and the phase at `seal`: the previous manifest is
still beside it, and nothing was sealed. Its fee total is the one the
derivatives were sealed with at the target height, if you have that manifest;
otherwise rebuild them from the index (`derived build` into an empty
directory), which reaches the same fingerprint.

### Documentation

Nothing changed: no document described how the tail is read.

## 3.4.4 (an append of the nonce census counted its repeated points twice)

A correction, and nothing else: no format moves, no fingerprint moves, no
command changes.

**`nonces merge` refused to seal an append.** A fusion with a previous
generation fuses the new runs through the k-way stage, which counts the pairs
of equal points it meets, and then walks the result beside the base record by
record, which counts every adjacent pair again. Under the rule of the nonce
census nothing is dropped, so the pairs inside the runs reached the walk and
were counted by both; the two counts were added. The census compares that
total with a pass over the file it wrote, found more pairs counted than the
file holds, and refused to seal, as it should: the fused bytes were right, the
counter was not. The stage's count is now added only under the rules that
reduce a pair before the walk can see it (`last` and the combining rules),
which is where it was always needed. The nonce census is the only artifact
that fuses under the rule that drops nothing with a base beside it: the index,
the derivatives and `firstspend` fuse under `last`, and their counts were right.

The first real append of the census found it: a handful of pairs counted
twice over millions. The randomized test of the stage beside a base never drew an equal
pair inside a run on this road; a new test writes the shapes out (a pair and a
group of three inside a run, a pair across two runs, a run point equal to a
base point, a pair inside the base) on both roads of the stage, and fails
without the change.

### Command line

Nothing changed.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are. The count was wrong only in the fusion, and
the seal compares it with a pass over the file it wrote: a census whose counts
disagreed was refused, never sealed, so every sealed census, the published ones
included, passed that comparison. A refused append left the previous generation
in place, because the check runs before the commit: run `nonces merge` again
under this release and it seals.

### Documentation

Nothing changed: no document described the count of the stage.

## 3.4.3 (three corrections found on a synthetic chain)

Three corrections, and nothing else: no format moves, no fingerprint of a
published artifact moves, no command changes. Each case was found on a
synthetic chain, and each has a test that fails without its correction.

**`nonces address` read the census to a height its file did not reach.** The
census's horizon came from its state, which counts the runs a later scan left
unfused, while the lookup searches the fused file only. With runs pending, a
lock that signed above the fused height showed its signatures in the index
and none in the census, and the command refused the two as different chains;
a stranger's sighting above that height would have gone uncounted instead. The
horizon is now the height the fused file covers, and the lock line prints it.

**`firstreveal build` could not seal an archive that reveals nothing.** The
loop that closes the offsets wrote the entry of height 1 a second time when no
row had written it, so `first_off.bin` held one entry too many and the seal
refused it. Only an archive with zero revelations reaches this; the table it
seals now is the empty one the format describes, and growing it afterwards
equals a fresh build.

**`archive merge` left the seal below the watermark after a scan that wrote
no run.** A stretch of chain that reveals no key the archive does not already
hold writes no run, so `merge` printed "nothing to fuse" and left the manifest
at the old height while the state stood at the new one: the archive declared
less than it had read, and a child sealed higher than its parent could be
refused by whoever compared them. The fusion now runs whenever the seal is
below the watermark, and lands on the bytes of a one-shot scan.

That fusion has a crash window of its own: killed between the archive's
manifest and the proof's, it leaves no run to mark the window, which is what
the code looked for, and the archive would have been refused from then on as
standing beside a proof it was not sealed with. The window is now recognized by
the proof as well: the previous one, sealed beside the archive the new one was
fused onto. A scan refuses on top of it and the next `merge` finishes it, as
for a fusion with runs.

### Command line

Nothing changed. `nonces address` may print a lower census height than
before, when the census has runs not fused yet: the height it actually reads.

### Formats

Nothing changed, and no byte of a published artifact moves.

### Do your artifacts still work?

Yes, all of them, as they are. The merge case needs a scanned stretch in which
no block reveals a key: on the real chain only a very short extension can be
that, made of blocks with nothing but a coinbase paying to a hash. An archive
whose last scan was such a stretch kept its seal at the height before it;
the next `merge` under this release moves the seal to the watermark, on the
fingerprint a one-shot scan to that height gives. The published artifacts
were each sealed by a merge that fused runs, and are unaffected.

### Documentation

Nothing changed: no document described these cases.

## 3.4.2 (a scan refuses before it changes anything)

A correction, and nothing else: no format moves, no fingerprint moves, no
command changes.

A scan opens up to three plugs beside its own archive: the graph, the header
archive and the nonce census. Opening one heals it: a plug that is ahead of
the scan's resume point (the crash window between two checkpoint writes) cuts
itself back to that point, and the scan then feeds the blocks again. The
plugs were opened one after the other, each one checking and healing in the
same step. So when a later plug refused the scan, the earlier ones had
already been cut by a scan that never ran.

The case that found it: a fresh scan directory pointed at a sealed header
archive and at a fused nonce census. The census refuses, rightly, because a
fusion cannot be undone by dropping runs; but the header archive had opened
first and cut itself back to genesis, leaving the manifest of the sealed
archive beside the shorter files. Putting it back took a whole scan. The graph
had the same exposure when it was ahead of its host and a later plug refused.

Now every plug answers a read-only check first, with every refusal its
opening can raise, and the scan opens none of them until all have passed.
The same holds for `reuse-scan`, which carries the graph and the headers. The
sweep of files no state names (`clean_orphans`) also raises its refusals
before it removes the first file. What a refused scan can still leave behind
is the crash debris of its own archive (runs its state does not name) and an
empty directory for the lock: nothing a state committed.

The cost is reading each plug's state twice when a scan starts. No
per-record path changed.

### Command line

Nothing changed.

### Formats

Nothing changed, and no artifact byte moves.

### Do your artifacts still work?

Yes, all of them, as they are.

### Documentation

Nothing changed: no document described the order in which the plugs open.

## 3.4.1 (a fusion asks for the open files it needs)

A correction, and nothing else: no format moves, no fingerprint moves, no
command changes.

A many-way merge opens every one of its sources together. A scan to height
957,301 leaves 1,154 runs in one category, and the usual soft limit on open
files is 1,024: on a system with that limit the first `archive merge` after
the scan stopped on whichever run crossed it, with an `[Errno 24] Too many
open files` that named a file and no remedy, after the hours of the scan.
Nothing was lost (the runs were intact and the merge ran once the limit was
raised by hand), but nothing in the tool or in its documents said what to do.
It had not shown before because the machine every earlier build ran on has a
limit a thousand times higher.

Now every merge asks first. The call each of them already makes to size its
read buffers (`recio.budgeted_slab`) also raises the process's soft limit as
far as that merge needs, which the process is allowed to do up to the hard
limit. When the hard limit itself is too low, the step refuses before opening
anything and prints the number to ask for, as `ulimit -n` and as
`LimitNOFILE=`. This covers the fusions of the archive, the index, the
derivatives, the nonces, the first-spend and first-reveal tables, and the
reads that merge pending runs.

The cost is one `getrlimit` per merge. No per-record path changed.

### Command line

Nothing changed.

### Formats

Nothing changed, and no artifact byte moves.

### Do your artifacts still work?

Yes, all of them, as they are.

### Documentation

`docs/building.md`, under *Running it at chain scale*, says that a fusion
opens every run at once and what happens when the limit is too low.
`docs/ARCHITECTURE.md` names the new call in its description of `recio`.

## 3.4.0 (the artifacts in hand say what they answer, and the headers say what they cost to make)

A release about the distance between the artifacts and the person holding
them. Nothing in it changes a format or moves a fingerprint. What it changes
is how much a reader has to know before asking a question, and how much a
figure carries with it when it is cited.

- **`NODSIG_HOME`.** Set it to a directory that holds the artifacts under
  their roles' names (`archive`, `index`, `derived`, …) and the reading
  commands find them without being named: `nodsig check --stdout <address>`,
  `nodsig index lookup <txid>:<vout>`, `nodsig report`. The variable fills in
  a directory a reading command would otherwise refuse to run without, and
  nothing else: a command that writes an artifact takes no default, for its
  output or its inputs, and an optional flag takes none either, because
  there the flag is the request (`archive scan --graph` turns on a
  co-emission). `check` and `report`, which speak about the artifacts as a
  set, take every backend they find and say which. An explicit flag wins,
  and with the variable unset every command behaves exactly as before. The
  list of commands that take a default is written out by hand in the suite
  and held against the parsers, so a default added to a builder fails by
  name.
- **`report` says what you can ask.** Which artifacts a question needs, in
  which order they are built and which heights have to agree was knowledge
  the documents held. The page now says it about the set in hand: each
  question with its command when its artifacts are sealed, what it waits on
  when they are not, and what builds the missing ones, in build order. It
  prints a build and never runs one, and it still names no directory. Two
  things cheap to see from the manifests and expensive to discover later get
  a line: a set holding more than one height, and an archive whose `proof/`
  is gone.
- **`check` names the lock.** `derived history` takes a lock, not an
  address, on purpose; `check` is the command that decodes addresses, so
  beside every history summary that has events it now prints the lock in
  the form `derived history --lock` takes. Text report only: the CSV and
  `check-report-v3` are unchanged.
- **`headers verify` measures the proof of work.** Whether a header's id is
  under the target its own bits encode is arithmetic on the 80 bytes kept,
  and so is the work that target stands for; `verify` and `fingerprint`
  count the headers that meet their target and add the work up into the
  **chainwork** a node prints for the same tip, so the comparison is between
  two strings. Whether bits is the *right* value for its height is the
  retarget rule: that is consensus, it is not reimplemented, and it is not
  needed, since a chain that declares an easy target adds up to a chainwork
  that gives it away. Reported, never raised, like the BIP 34 tally; the
  tally lands in `build.pow`, outside the identity. On the chain through
  957,301 all 957,302 headers meet their target, in nine seconds, and the
  chainwork, `…013657d6784ec97d727c30cf2a`, is the one the node reports for
  that tip.
- **What a fingerprint proves, on one page.** `docs/trust-model.md`
  separates the file being the artifact it claims to be (which `verify`
  establishes) from the artifact being what the chain contains (which only
  a rebuild or an independent builder's fingerprint establishes, and so far
  the published fingerprints come from one builder) from the question of
  which chain (the header archive's tip and chainwork). It lists, artifact
  by artifact, what binds it to the chain and whether that can be re-checked
  from what is kept.
- **The README keeps the map, `docs/building.md` keeps the figures.** The
  README opened with the largest number in the project; it now opens with
  what a question actually needs, from nothing for a Taproot address to one
  artifact of 54 GB for the exposure question. Its long middle moved,
  verbatim, to `docs/building.md`: the sequence with the reasoning behind
  each flag, every measured cost and the history of those measurements. The
  archive figures three pages still quoted from the 1.x generation (97.7 GB,
  3.58 billion records) are the sealed v4 archive's: 53.9 GB, 2.19 billion,
  40.8 GB of it the key partition, read off the files.

**Two corrections to 3.3.0, which stays as it was published.** The tag
`v3.3.0` carries `__version__ = "3.2.0"`: `nodsig --version` from that tag
answers 3.2.0, and an artifact built from it declares `producer.version`
3.2.0 beside the right commit. This release bumps the number and adds a
test holding it to the first entry of this file. And that entry says the
1.x artifacts had been sealed "a year and two majors earlier": two majors,
yes; the run that sealed them completed in August 2026 and the rebuild ran
on 16-20 September 2026, weeks apart, not a year. The comparison stands as
described; the interval was misstated.

### Command line

Nothing renamed, nothing removed. Added: the `NODSIG_HOME` variable; two
sections in `report`; one line per address in `check`'s text report; the
proof-of-work lines in `headers verify` and `headers fingerprint`.

### Formats

Nothing changed. `headers-v2` manifests gain `build.pow`, declared and
outside the fingerprint, as `build.bip34` already was; an archive sealed
without it verifies unchanged.

### Do your artifacts still work?

Yes, all of them, with the same fingerprints, and nothing here needs
rebuilding.

### Documentation

README (rewritten around the map), `docs/building.md` (new, the moved
figures), `docs/trust-model.md` (new), `docs/build-and-query.md`
(`NODSIG_HOME`, `report`), `docs/formats/Headers-v2.md` (proof of work),
`docs/ARTIFACTS.md`, `docs/exposure-check.md`, `docs/why-artifacts.md`,
`docs/nonce-check.md`, `docs/quickstart.md`.

## 3.3.0 (every artifact rebuilt, and four fingerprints that did not move)

No command changed, no format changed, and nothing here asks you to rebuild
anything. What this release carries is the rebuild itself: every artifact
from the archive up was built again, from scratch, on a chain whose tip had
not moved, and held against the ones a 1.x release had sealed a year and two
majors earlier.

**Four fingerprints came back identical.** `headers-v2`, `outpoint-index-v3`,
`outpoint-derived-v3` and `firstspend-v1` reproduce byte for byte: 229.6 GB
of index and 185.3 GB of derivatives, rebuilt from a 301 GB graph by code two
majors newer, sealing the same names. 2.0.0's format table had promised
exactly this, listing those tags as *unchanged, bytes and fingerprints
alike*; now the promise has been executed rather than asserted. The artifacts
whose tag did change — `firstreveal-v2`, `nonces-witness-v2`,
`derived-timeline-v2`, `blockprice-v2` — are exactly the ones whose
fingerprint moved, each for a reason the format table already gave.

- **What it costs, measured end to end.** The table under *Building the
  artifacts* in the README no longer holds projections. Every row is a figure
  the builder sealed, which is the same figure `nodsig report` reads back out
  of your own manifests: index 20 h 39, derivatives 21 h 52, timeline 4 h 28,
  block stats 3 h 26, first-reveal 3 h 08, first-spend 2 h 22, the reuse table
  2 h 52, the nonce witness 3 h 10. Composed, with the shared pass counted
  once, **~129 h and ~960 GB** against the ~110 h and ~950 GB the projections
  gave. The projections missed in both directions — the derivatives were given
  15 h and took 21 h 52, the index was given 23 h and took 20 h 39 — because a
  per-record cost measured on early blocks does not survive the late ones.
- **The archive is bigger than it was said to be**: 111.8 GB, of which 57.9 GB
  is the proof beside it, against the ~105 and ~54 carried until now.
- **The reuse curve moved, and the archive is why.** At the same height the
  v4 archive strikes 36,316 more locks and exposes 681 more BTC under P2PKH
  than the 1.x generation, because it sees revelations the earlier scans
  missed. The ledger map's percentages do not shift; its bars do.
- **The nonce resolutions moved, and the format is why.** `nonces-witness-v2`
  resolves a point by the whole scalar where v1 resolved it by a prefix: on
  the whole scalar, 188 points that could not be told apart each turn out to
  carry a single signature, so `one-signature` goes 209 to 397 and
  `undetermined` falls by the same 188. The old `prefix-collision` row was
  never a resolution and is now reported as what it is, a note about one
  census prefix covering more than one scalar.
- **The exposure page carried a written transcript, and the run contradicts
  it.** That page had shipped with an explicit *pending* note and a
  placeholder fingerprint; it now carries the run. The address it showed as
  PROTECTED until first spend is exposed, and has been since height 1: its
  key was paid to directly, in the pay-to-pubkey form of the earliest blocks.
  A transcript is captured here, never composed, and this is why.
- **Every figure in the gallery has a script in `tools/` now.**
  `plot_ledger.py` draws the ledger map and the reuse curve, `plot_timeline.py`
  the five timeline figures; both were held to the published images and
  reproduce them byte for byte from the same CSVs. Two of the eleven had no
  script at all before this, which is how the P2PK and Taproot bars came to
  carry typed round numbers (1,720,000 and 217,000 BTC) where the census says
  1,715,819 and 216,699. Redrawn from the rebuilt chain, **eight of the eleven
  figures come out byte for byte identical**; the three that move are the two
  above and the nonce resolutions.
- **The second road was walked again, and the two roads meet.** `reuse scan`
  crossed the whole chain from the node in 25 h 04, counting reuse with
  different code and different structures from the archive's, and
  `archive crosscheck` put the two results side by side: the same
  fingerprint, `353300dd…`, on the same perimeter, down to the last satoshi
  of each of the four lock types (8,820,680 locks struck, 5,085,431.66987009
  BTC). The curve was not compared on totals but row by row, all 96 of them
  on the 10,000-block grid, replayed from the archive. This is the check that
  keeps the second road alive, and it is the reason the reuse figures in
  these pages can be read as a result rather than as one program's opinion.
- **The price table is a single public series now.** The block price rests on
  CoinMetrics community alone, dropping the hourly exchange series: a CSV in a
  public git repository that anybody can fetch and re-import to the same
  digest — verified, a month later, to the byte — is worth more to a project
  that sells reproducibility than an hour of look-ahead instead of a day. The
  cost is stated: that series ends on 2026-05-23, so the last priced block is
  951,046 and the final 6,255 blocks carry no price.

### Do your artifacts still work?

Yes, and this is the release that proves it rather than promising it. An
index, a set of derivatives, a first-spend table or a header archive sealed
by a 1.x release carries the same fingerprint the current code produces from
the same blocks: they were rebuilt side by side and compared. Nothing here
needs rebuilding. If you rebuild anyway, the hours above are what it costs.

The artifacts whose format changed before this release — `firstreveal-v2`,
`nonces-witness-v2`, `derived-timeline-v2`, `blockprice-v2` — still need the
rebuild their own entries described; that has not changed, and their
fingerprints differ for the reasons those entries give.

### Documentation

README (*Building the artifacts*, the cost table and the composed total),
`docs/ARTIFACTS.md` (*Rough sizes*, measured), `docs/gallery.md` (the witness
transcript and the resolution figure), `docs/exposure-check.md` (the run,
replacing a composed transcript), `docs/build-and-query.md`,
`docs/nonce-check.md`, `docs/why-artifacts.md`, and `tools/plot_ledger.py`
and `tools/plot_timeline.py` for the figures that had no script.

## 3.2.0 (the fusion's k-way stage in the kernel, and a bounded round)

The second piece of the native kernel, and the closing of the correction
3.1.0 made to 3.0.2: the stage that sorts and reduces the runs of a first
fusion now exists in C as well as in Python, held to the same bytes, and the
round it works on is bounded, which is what the first real fusion was
missing more than speed.

- **The k-way stage in the kernel.** A round of the fusion gathers, from
  every source, the records below a key every source has reached; with the
  1,200 sources of a full scan that is 1,200 pieces of a few records each,
  and sorting them in one list has nothing to bite on. The pieces are each
  already sorted, so `nodsig_kway.h` merges them over a heap of piece heads
  and reduces the equal keys on the way out, under the four rules the fusion
  has (keep-last, count, and the archive's two combiners). A piece that is
  not sorted is refused and the round takes the reference road, so the two
  roads agree on every input, not only the well-formed one. The suite holds
  the C function to a reference under every rule at every width, the
  extension to it, and the stage's two roads to each other on random
  matrices. Same kernel, same switch: built with the scan's, `NODSIG_NATIVE=0`
  forces the reference.
- **The round is bounded.** The threshold of a round was the smallest last
  key among the sources, and at the start of a fusion every slab of every
  source covers the same stretch of keys (random digests, one slab each), and
  again each time every source has refilled: such a round gathered the whole
  read budget, 22.3 million of 22.35 million records on a pile of 1,200
  sources, into one Python list, followed by a thousand rounds of three
  records each paying the walk over every source. The threshold now looks a
  bounded number of records past each source's head, so a round is about
  64,000 records whatever the pile, every key it emits is still whole, and
  the bytes are the same.
- **What it costs, measured** on a synthetic pile of the first fusion's shape
  (1,200 sources, 89.4 million records of 24 bytes, the archive's reduction
  rule, 45 % of the records reductions), each road its own process, the
  same file, ladder and count from all of them:

  | road | µs per record read | peak resident |
  |---|---|---|
  | Python, before the bound | not measurable: out of memory at 5.6 GB plus swap on an 8 GB machine | |
  | Python, bounded round | 1.67 | 1.1 GB |
  | kernel, bounded round | 0.61 | 1.1 GB |

  A two-level fusion (sources in groups, then the groups) was the other
  candidate 3.1.0 named; measured on the same pile it gave nothing over the
  bounded Python round (1.63 µs) and cost 0.4 GB more, and it is not in this
  release. The full-scan fusion of 3.0.x (5 h 04 min for 145 GB of pile)
  has not been repeated: the next full scan will say what the two changes
  do to it. The floor they cannot move is the disk, and it is smaller than it
  first looks: at the 80 MB/s that disk sustains, reading a 145 GB pile is
  about half an hour, and about fifty minutes once the 105 GB it writes is
  counted with it — against the five hours the fusion took.

**A correction to 3.1.0.** It attributed the 4.2 GB the first real fusion
peaked at to the cache of struct formats, and bounded the cache. The cache
was real (295 MB per record shape, measured), but the peak was mostly the
round itself, unbounded then: a first round of the whole read budget as
Python objects. On the pile above the same road went out of memory at
5.6 GB resident with the swap exhausted, and took the machine with it; with
the round bounded it peaks at 1.1 GB, the slabs' budget and little else.

### Command line

Nothing changed.

### Formats

Nothing changed, and no artifact byte moves. The manifest's `kernels` field
still says which road **scanned**; which road fused is not recorded, the
two writing the same bytes.

### Do your artifacts still work?

Yes, all of them, with the same fingerprints. A pile of runs written under
3.0.x or 3.1.0 fuses under 3.2.0 to the same bytes on either road; a
previous generation gallops over the result as before.

### Documentation

README (*Requirements*), `docs/ARCHITECTURE.md` §4.

## 3.1.0 (the scan has a native kernel, and the same bytes)

The first native kernel, and with it the first proof that the formats are a
contract and not this code: the archive scan's per-block body exists twice,
as the Python reference (`reveal_archive.block_records`) and as C
(`src/nodsig/native`), and the two are held to the same records, the same
counters and the same refusals by conformance vectors any third
implementation can run.

- **`tests/fixtures/scan/vectors.json`**: ten synthetic blocks with their
  bytes included and 200 real blocks from five eras (heights 100000, 300000,
  480000, 650000, 830000, forty each) referenced by height and hash; for each
  the sorted, reduced run of every record category (count and sha256), the
  counters from zero, and the header facts a parser must agree on. The recipe
  is spelled out in the file; `tools/make_scan_vectors.py` regenerates it.
- **The kernel**, plain C99 with no dependency: SHA-256, RIPEMD-160, the
  parser with the parser's own refusals, the push walk, the key forms, the
  sightings, the block loop. `python3 -m nodsig.native.build` compiles it
  from a checkout; `pip install` compiles it when a C compiler is there and
  ships a pure-Python wheel when it is not. `nodsig.kernel` chooses the road;
  `NODSIG_NATIVE=0` forces the reference.
- **What it costs, measured** on eighty real blocks (heights 560,000 and
  950,000, 445,041 inputs) with the two forms alternated on the development
  machine (no SHA-NI): 24.8 to 6.2 microseconds an input for hash, parse,
  extraction and records, of which about 3.5 are the hashes, the same in C
  and in Python. Projected over the chain's 3.4 billion inputs, about
  17 hours less CPU for a full scan; the fetch and the run writing are
  unchanged.
- **Where the reference stays**: a scan that co-emits the graph
  (`--graph`, `--graph-digest`) or the nonce census (`--nonces`) reads the
  parsed block and keeps the Python road; `--headers` rides on either.
- **The fusion's memory**: 3.0.2's sort-based stage compiled one struct
  format per length of piece it met, and the first real fusion peaked at
  4.2 GB resident on an 8 GB machine; the pieces are now split by powers of
  two, at most thirteen formats per record shape. Same bytes. **3.2.0 corrects
  the attribution**: the cache was real, but most of that peak was the round
  itself, which had no bound.

**A correction to 3.0.2.** It projected the first `archive merge` of a full
scan at about two hours. The first one done, on the 3.0.x pile of 5,300 runs
(145 GB), took 5 h 04 min: 2.1 minutes per GB of pile, the same rate as
2.1.0's 2 h 19 min on 68 GB. The 16-run measurement behind the projection
did not see what a pile of 1,200 runs per category does to the sort-based
stage: with the read budget shared by 1,200 sources a slab holds 18,000
records and a round gathers them in 1,200 pieces of about 15, below the
natural-run length timsort merges cheaply, so the sort pays per record what
the heap paid, and 1,200 gallops a round on top. The bytes were the same,
the speed was not; the fix is a stage that keeps the pieces long (a
two-level fusion, or the k-way merge in the native kernel) and it is not in
this release.

### Command line

Nothing changed. One environment variable is new: `NODSIG_NATIVE=0`.

### Formats

`reveal-archive-v4` is unchanged; its manifest gains one field in `build`,
outside the identity: `kernels`, which road scanned the runs (`["python"]`,
`["native"]`, or both across resumes). No fingerprint moves.

### Do your artifacts still work?

Yes, all of them, with the same fingerprints. A scan started under 3.0.x
can be resumed under 3.1.0 on either road: the runs are the same bytes
whichever road wrote them, and the suite scans its chain on both and seals
the same archive, proof and header archive.

### Documentation

README (*Requirements*), `docs/ARCHITECTURE.md` §4 and §6, the manifest
table of `docs/formats/RevealArchive-v4.md`, `tests/fixtures/README.md`.

## 3.0.2 (the fusion sorts the runs instead of merging them)

A release of speed and nothing else, like 3.0.1: the same bytes, the same
fingerprints, faster where 3.0.1 did not look.

The first fusion of a scan has no previous generation to gallop over: a few
thousand sorted runs of random digests, every record the runs' turn, so the
shared fusion paid Python's per-record price three times (the run's
generator, the heap's step, the writer's loop): 3.25 microseconds per record
read on the real pile, and the 2 h 19 min the 2.1.0 fusion took was that,
not the disk (8 MB/s read). Now the runs come in by slabs and a k-way stage
gathers, round by round, every record below a key all sources are known to
have reached, sorts them in one list (timsort finds the runs and merges
them in C) and finds the equal keys by column instead of by record; the
proof joins the candidates with the programs as a set operation and cuts
each blob around the few it proves. The previous generation, when there is
one, still gallops over the result.

On 16 real runs per category, read from a running scan's pile (34 million
keys, 25 million script candidates, 4.6 million programs), with the same
sha256 of every file written under both releases:

| fusion | 3.0.1 | 3.0.2 |
|---|---|---|
| keys | 3.25 µs/record | 1.26 |
| programs | 3.85 | 1.51 |
| proof of the candidates | 2.72 per candidate | 1.49 |

Projected on the pile of a full scan, the first `archive merge` goes from
about four to five hours to about two. **That projection was wrong, and 3.1.0
says by how much**: the first real fusion took 5 h 04 min. The index's, the derivatives', the
nonces' and the first-spend fusions take the same road, unmeasured.

### Command line

Nothing changed.

### Formats

Nothing changed, and no artifact byte moves.

### Do your artifacts still work?

Yes, all of them, with the same fingerprints. A scan started under 3.0.0 or
3.0.1 can be fused under 3.0.2: the fusion reads the same runs and writes
the same bytes whichever release wrote them.

### Documentation

`docs/ARCHITECTURE.md` no longer says the archive keeps a fusion of its
own: it has shared `genstore.merge_to_file` since 3.0.0, and the paragraph
now describes the one function, its three rules and its two roads.

## 3.0.1 (the scan does each piece of work once)

A release of speed and nothing else: the same bytes, the same
fingerprints, faster.

3.0.0 said its extraction costs less per input than 2.1.2's, and that is
true, but it left out what the scan does with what it extracts: it now
writes about 56% more records (the candidates the proof needs), and on the
stretch of chain from 510,000 to 570,000 the 3.0.0 scan ran 1.36 times
slower than 2.0.0's, bound to one core. Measured piece by piece, most of
the difference was work done twice or done the expensive way:

- a compressed key was hashed twice (since 2.0.0): 7.28 to 3.49
  microseconds per key;
- RIPEMD-160 was looked up by name on every call: 3.38 to 2.24 per
  hash160;
- a candidate that is a key or a signature was read as a script by raising
  and catching an exception, which 95% of them do: 2.58 to 1.01;
- the last push of a P2PKH spend was hashed once as a key and again as the
  candidate redeem script, and every key inside a candidate was recognised
  twice;
- every record was built as a tuple and taken apart to be written: 7.53 to
  3.73 per record, writing whole records;
- every output was run through the key templates, where one length test
  answers nearly all of them: 0.91 to 0.74 per output;
- the parser copied each transaction out of the block to hash it: 6.67 to
  6.29 per transaction, hashing it in place.

On 200 real blocks (heights 560,000 and 950,000, 1,191,173 inputs) the scan's
work without fetching and parsing goes from 29.4 to 16.9-17.7 microseconds per
input, and the runs it writes have the same sha256 under both releases.
Projected over the chain's 3.4 billion inputs, about 11 hours less CPU for a
full scan.

### Command line

Nothing changed.

### Formats

Nothing changed, and no artifact byte moves.

### Do your artifacts still work?

Yes, all of them, with the same fingerprints. A scan started under 3.0.0 can
be resumed under 3.0.1: the runs are the same bytes whichever release wrote
them.

### Documentation

None: the measurements are in the code beside each change, and the tests
that pin them compare every faster road with a reference written the old
way.

## 3.0.0 (the archive keeps a script when the chain proves it one)

2.1.2 said the next major would replace the archive's shape filter with a
proof. This is that release.

The scan sees the input that spends, never the output it spends, so it cannot
tell a redeem script from a public key: a 33-byte script that starts with `02`
and a compressed key are the same bytes. 1.x kept every candidate and filled
its script partitions with keys and signatures; 2.0.0 decided by the shape and
dropped real scripts. Measured against the 1.9.0 archive of the chain through
height 957,301: **73 P2SH and 17 P2WSH locks answered "protected" after their
script had been revealed**, and **2,699 keys inside the dropped candidates were
never recorded**.

The proof is in the chain, only not in the input: a redeem script runs only
behind a P2SH output with its hash, a witness script only behind a witness
program with its hash. The scan now keeps every candidate and records the
programs of every P2SH and P2WSH output created, and the witness program every
P2SH-P2WSH spend pushes; the fusion keeps a candidate exactly when its digest
is among them. The candidates no program opens yet, and the programs, are kept
beside the archive in `proof/`, sealed in the same fusion: a program created
later promotes a candidate revealed earlier, which is what keeps growing equal
to rebuilding. The keys inside every candidate are archived whether or not it
turns out to be a script. The declared exception of `reveal-archive-v3` no
longer exists: what the archive leaves out of its script partitions, the chain
has proved is not a script of any lock up to the watermark.

The rule, one line and no list: **an item is excluded only when the chain
proves it cannot be what it would be archived for; a shape is not a proof, a
position is not a proof.** A control block and an annex stay out, because their
first byte fails any script: that is a proof too.

The second road needed none of this. `reuse scan` burns a candidate only against
a lock, and a lock is a program the chain created: its lock set was always its
proof. The two roads now reach the same scripts by two different facts instead
of by one rule written twice.

### Command line

- **`archive merge`** seals two artifacts, the archive and `proof/`
  (`reveal-proof-v1`), and prints per script partition how many records the
  programs proved and how many candidates they did not.
- **`archive verify`** verifies the proof beside the archive when it is there
  and says what its absence costs when it is not; **`--deep`** also checks that
  the proof was applied (every script is a program, no candidate set aside is).
- **`archive scan`** grows a sealed archive that arrived without its state, from
  the watermark and the block its manifest names, when its proof came with it.
  It refuses to grow an archive without its proof or beside another archive's,
  and refuses to scan on top of a fusion interrupted between its two manifests
  (`merge` finishes it).
- **`archive lookup`, `derive`, `curve`, `crosscheck`, `check --archive` and
  `firstreveal build`** read an archive that has no `state.json`.
- The scan's counters: `filtered_key_shaped` and `filtered_signature_shaped`
  are gone, `filtered_control_or_annex` is `control_or_annex`,
  `malformed_inner_script` is `unparsed_candidates` (it counts mostly keys and
  signatures walked as scripts, and now says so), and `program_outputs` and
  `nested_programs` are new. `reuse scan` renames the same two.
- `check` no longer prints the limit sentence about the archive's exception.

### Formats

| artifact | 2.1.2 | 3.0.0 | why |
|---|---|---|---|
| revelation archive | `reveal-archive-v3` | `reveal-archive-v4` | the script partitions hold the candidates a created program opens, not the ones a shape filter let through; the keys inside every candidate; `build` names the block at the watermark, the proof, the generation fused onto and how many candidates the proof holds |
| proof of the archive | (none) | `reveal-proof-v1` | new: the programs the chain created and the candidates none of them opens yet, sealed with the archive as declared parent |

`firstreveal-v2` keeps its bytes and is now defined over `reveal-archive-v4`.
`reuse-scan-v2`, `reuse-hits-v2` and the curve sidecars keep their layouts; the
walk they record now looks for keys inside every candidate, as the archive's
does. `check-report-v3` prints one limit string fewer. Graph, headers, nonce
census, outpoint index, derivatives, first-spend table, lock set, block stats,
timeline and prices are untouched.

### Do your artifacts still work?

**The archive must be rebuilt** (a `reveal-archive-v3` is refused by its tag),
and with it everything read out of it: the first-reveal table, the reuse table
and its curve, the archive's curve, any `check` answer kept from a previous
run. The rebuild is the scan of the chain and a merge; see the README's cost
table, measured on the earlier formats. What moves, in both directions:

- **the extraction costs less per input than 2.1.2's, not more**, measured
  with `nonces bench` on the same blocks from the same node, one run each:
  14.23 against 13.28 microseconds per input on 1,000 blocks spread over the
  chain, 12.16 against 11.04 on 200 consecutive recent blocks. Hashing and
  walking every candidate costs less than the shape filter did (a DER reader
  and the taproot slots on every input). Not in that number: the two byte
  comparisons per output and one per input that record the programs;
- **the run pile grows** by the candidates 2.x dropped (about 1.47 billion
  records on the chain through 957,301, by the 2.0.0 counters) and by the
  programs (780 million P2SH and 56.8 million P2WSH outputs before
  deduplication);
- **the first merge reads that pile and writes the proof** beside the archive:
  up to about 45 GB of candidates plus the programs, whose distinct 20-byte
  digests alone take 7.2 GB, a projection from the counts above;
- **the archive a reader holds stays the size of v3's**, and a lookup in a
  sealed archive costs what it did; with runs pending, a script lookup also
  reads the proof.

Keeping `proof/` is only for whoever means to grow the archive. Without it the
archive answers every question up to its watermark, and says it cannot grow.

### Documentation

`RevealArchive-v4` replaces the v3 page: the proof and why what it has not
proven is kept, `reveal-proof-v1`, the commit order of the fusion and its one
crash window, and an archive read and grown without its state. `BlockStats-v3`
no longer says its pass can write the sets of programs: it never had that
option, the sets were counted by a script outside the tool. `FirstReveal-v2`,
`ReuseScan-v2`, `CheckReport-v3`, `ExposureLookup`, `ARTIFACTS` and
`build-and-query` follow the archive.

## 2.1.2 — a key is archived wherever it sits: 2.0.0 and 2.1.x lose 707,356 of them

A fix, and the defect it fixes is the one this toolkit exists to avoid:
**Every 2.x release before this one answers "protected" about keys the chain
published.**
Anyone holding an archive built by them should rebuild it.

2.0.0 stopped archiving the witness items a taproot spend could put a Schnorr
signature in. The aim was to keep a 65-byte signature whose lead happens to be
04/06/07 from being read as an uncompressed key — a false positive, and the
harmless kind: a digest can only ever match its own preimage, which is why the
archive over-collects everywhere else.

The exclusion was not harmless, because the rule answers without knowing the
input's type: for a witness of three items or more it calls everything but the
last two a signature slot. A P2WSH spend of a conditional script carries
`[signature, key, preimage, branch, script]` — the shape a Lightning HTLC has
on the chain — so its genuine 33-byte key sits in a slot and was dropped.

Measured against the archive 1.9.0 built from the same chain through height
957,301, digest by digest: **707,356 key records missing**, of which 704,657
are this defect (the rest is named below). In a lock set distilled from the
UTXO snapshot at that height, **1,615 locks that 1.9.0 reported as exposed are
called protected** by 2.0.0 and 2.1.x.

The rule with no exceptions, restored: the archive excludes an item only when
the chain proves it cannot be what the archive would record it as. A control
block and an annex cannot be scripts — their first byte executes and fails —
and that exclusion stays. Shape is not a proof. Position is not a proof.
`_taproot_slots` keeps the job it was written for, the nonce census, where a
false positive invents a point and with it a repetition that never happened.

**Still open, and fixed in the next major.** 2,699 of the 707,356 are keys
*inside* a candidate script that the shape filter dropped: when the candidate
goes, the keys it held go with it. That filter is the declared exception of
`reveal-archive-v3`, and the next major replaces it with a proof — a candidate
is dropped only when the chain shows no output was ever locked to it — which
closes this and the exception together.

### Command line

Nothing changed.

### Formats

Nothing changed: `reveal-archive-v3` holds what it always said it held. What
changed is that the code now writes it. An archive built by any earlier 2.x is
missing records, so its fingerprint is not the one this release produces from
the same chain.

### Do your artifacts still work?

**The archive must be rebuilt, and everything derived from it with it**: the
first-reveal table, the reuse table and its curve, any `check` answer kept from
a previous run. The census of nonce points, the outpoint index, the
derivatives, the header archive and the graph are untouched by this defect.
Rebuilding the archive is the scan (see the cost table in the README); the
derivations that follow are hours, not days.

### Documentation

The rule and what it cost are stated where the extraction is written, and the
two roads now read a witness through one function: the same loop written twice
in two files is how the cross-check came to share the defect instead of
catching it.

## 2.1.0 — the key under its faces, three readers that seek less, and a scan that reaches the end

The release 2.0.0 should have been: it carries the fix without which a scan
of the chain does not finish. **2.0.0 stops at mainnet block 434,499** and
cannot get past it.

2.0.0 added a check that a block carrying a witness commitment must carry the
witness data the commitment covers, because stripping the witnesses leaves
every txid, the Merkle root and the block hash intact, and the four integrity
checks passed such a block with every witness-borne key silently gone. The
check demanded the coinbase's reserved value wherever it saw a commitment.
Mining software, however, emitted the template's commitment long before the
rules that give it meaning: block 434,499 (October 2016) has 2,712
transactions, not one of them SegWit-serialized, no witness byte anywhere,
and a commitment in its coinbase. It is a legal block, 1.x archived it, and
2.0.0 refuses it.

The commitment now decides, instead of its mere presence. Where a block
carries a commitment and no witness byte at all, the commitment is verified
against the canonical reserved value of 32 zero bytes: a pre-activation
block's commitment covers exactly the all-legacy wtxids under that value and
verifies, while a block whose witnesses were stripped in transit carries a
commitment over wtxids the delivered bytes no longer hold, and cannot. No
height and no activation rule enter the parser, and the protection 2.0.0
added is unchanged — the test that strips a real SegWit block still refuses
it.

### Command line

- **`nonces address` asks the question of the key, not of the one lock the
  address names.** A `1…` or `bc1q…` address carries a hash160, and the same
  twenty bytes stand behind three locks: all three are read, one "signed N
  times / never signed" line each, every block fetched once, and the nonce
  points compared across them, so a point repeated between two faces is
  reported as the key repeating its nonce. A script hash or a taproot
  program stays one lock, its own.
- **`nonces address --key <hex>`**, new: a serialized public key or a
  hash160 instead of an address, asked under every address form the point
  can stand behind, the 65-byte face named from the 33-byte one by a single
  square root mod p and said so wherever it was used.
- **Three readers seek less, same bytes out.** `derived history` keeps only
  the events it will print (the last `--limit` by height and ordinal) while
  the rows stream, names those alone, and takes the balance from the same
  pass instead of a second scan. `derived supply` walks the coinbases with
  a forward cursor over three files (one read per chunk, not three seeks
  per block); its CSV is unchanged. `check`'s payment-arc walk stops at the
  same cap as the co-spend walk, and the report's `payment_arc` block
  carries `bounded_by.arc_caps_hit`, so a list of arcs that is a floor
  says so — the shape the CheckReport-v3 page already declared.

### Formats

Nothing changed. `reveal-archive-v3` and every other tag are the 2.0.0 ones.

### Do your artifacts still work?

**Superseded by 2.1.2, which you should read instead if you hold an archive
built by this release: it must be rebuilt.** What follows was true of what
2.1.0 itself changed, and false as a conclusion about the release, because the
defect 2.1.2 names was already in 2.0.0 and nobody had found it yet.

Yes, and nothing here needs rebuilding. The fix changes which blocks a scan
accepts, never what it extracts from a block it accepted, so an archive
interrupted by that refusal resumes from its checkpoint with no loss and an
artifact built by 2.0.0 below height 434,499 is byte-identical to what this
release writes. The rest of the release reads artifacts; it does not write
them.

### Documentation

The parser's docstring names block 434,499 and states the rule. The second
road (`reuse scan` and the cross-check) is described on its real terms: the
maintainer's audit of the archive's road, run at every release that changes
the extraction and published beside the figures, sharing the archive's
classifier of revelations since 2.0.0, taking no new features. The
`LinkageBackend` contract carries the arc walk's cap, and `nonce-check.md`
asks its question at the key's level.

## 2.0.0 — one format per artifact, and the point as the identity of a key

The first major after the repository went public, and the one that trades
continuity for correctness and efficiency: every artifact that moves moves in
one release, the tool reads only what it writes, and the reproducibility
promise stays whole — the same chain and the same tag give the same bytes.
The v2 fingerprints published under 1.x stay historical numbers, reproducible
with `v1.9.0`.

### Command line

- **`nodsig manifest reseal <dir> [--parent <dir>]`**, new: a manifest
  re-sealed under this release's statement, the artifact's bytes and
  fingerprint untouched (the previous manifest is kept beside it). This is
  what the artifacts 2.0.0 does not rebuild need, once.
- **`nonces resolve --index <index>`**: the index is required, and has to
  cover the census (refused otherwise): it ties a key beside a signature to
  the lock the input spends, and names the key of a pay-to-pubkey or taproot
  key-path spend. `witness-verify` gains `--keys-csv`; its `--csv` is per
  scalar, not per census prefix.
- **`nonces address`** attributes each signature by the road the witness
  table uses (a key beside the signature that links to the lock, a position
  in an m-of-m script or a tapscript template, the spent output) instead of
  by kind of address; an m-of-m multisig and a P2SH-P2WPKH input now get a
  conclusion.
- **`check --key`** asks about the point: both serializations, each behind
  its address forms, one entry per key with the faces under it, and the one
  square root the project takes named beside every derived face. The report
  is `check-report-v3`.
- **`reuse prepare --height <S> | --headers <dir>`**: one of the two is
  required; **`reuse verify --locks`**, new. **`archive derive
  --checkpoint <dir>`** writes the bitmaps `reuse stats` reads, from the
  first road; **`archive crosscheck --curve <curve.csv>`** compares the
  scan's curve with one replayed from the archive. The scan checkpoints on
  the grid exactly, block by block.
- **`derived timeline-verify`**, new; `derived timeline --price` writes a
  third CSV outside the identity instead of two extra columns. The `supply`
  banner says what coinbase, unspent and unclaimed contain.
- **`blockstats verify`**, new; `blockstats build` counts the outputs no key
  can spend.
- **`price import --observation-kind --observation-stamp`**: required, unless
  the preset pins them; every fiat figure prints the look-ahead that follows.
- **`curve deltas`** names a hole in the grid instead of folding it into the
  next interval, and reads its sidecar when there is one; its rankings are
  worded as what they are (locks and value still unspent at the snapshot, by
  era of their revelation).
- Removed: `graph fingerprint --reseal`, and every reader of an earlier
  format (below).

### Formats

| artifact | 1.9.0 | 2.0.0 | why |
|---|---|---|---|
| revelation archive | `reveal-archive-v2` | `reveal-archive-v3` | one identity per point (the compressed form's digest), the key seen in an output, the other serialization, the x-only keys of a taproot script path, the hybrid forms, and candidate scripts filtered by shape with the exception counted; `v1-digests` gone |
| first-reveal table | `firstreveal-v1` | `firstreveal-v2` | positional: `keys.bin` plus `first_off.bin`, no ladder, an append that is an append of files |
| nonce witness table | `nonces-witness-v1` | `nonces-witness-v2` | 124-byte rows keyed by the point (`x`) and an attribution class earned by consensus; the resolution per full scalar; Schnorr `s` as published; the index declared beside the parent; no append |
| lock set | `locks-v1` | `locks-v2` | sealed with the snapshot's height |
| reuse checkpoint, burnt set, stats | `reuse-scan-v1`, `reuse-hits-v1`, (none) | `reuse-scan-v2`, `reuse-hits-v2`, `reuse-stats-v2` | the identity of a burnt set names the locks, the height and the perimeter |
| the curves | bare CSV | `reuse-curve-v2`, `archive-curve-v2` sidecars | a sealed meta beside each CSV; `revelations.csv` counts points, not serializations |
| timeline | `derived-timeline-v1` | `derived-timeline-v2` | the price outside the identity, the conventions in the meta |
| block stats | `block-stats-v2` | `block-stats-v3` | `n_unspendable`, `unspendable_sats` |
| price series, block price | `price-series-v1`, `blockprice-v1` | `price-series-v2`, `blockprice-v2` | the observation's kind and stamp, and the look-ahead that follows |
| check report | `check-report-v2` | `check-report-v3` | the `keys` block, the linkage fields made explicit |
| statement | `nodsig-statement-v1` | `nodsig-statement-v2` | binds the declared parent's coverage |

**Unchanged, bytes and fingerprints alike:** `graph-v2`, `headers-v2`,
`nonces-v3`, `outpoint-index-v3`, `outpoint-derived-v3`, `firstspend-v1`,
`address-book-v2`. Their manifests are re-sealed with `nodsig manifest
reseal` so the statement carries the parent's coverage; nothing else moves.

**No reader of an earlier format remains.** `nonces-v2`,
`outpoint-index-v2`, `outpoint-derived-v2` and the `graph-v1` seal are
refused by name, with this sentence: an artifact of an earlier format is read
with the release that wrote it, `v1.9.0`.

### Do your artifacts still work?

The 1.x artifacts keep every number they were published with, under
`v1.9.0`. Under 2.0.0, in real hours on the machine the 1.x figures were
measured on:

| step | what to run | cost |
|---|---|---|
| the revelation archive | `archive scan --headers --graph-digest` from zero, then `archive merge` | the whole chain: ~25 h of scan (the graph is not rewritten; `--graph-digest` confirms it), ~5 h of merge |
| the first-reveal table | `firstreveal build` from the merged archive | ~1 h |
| the nonce census | nothing: `nonces-v3` does not change | 0 |
| the witness table | `nonces resolve --index` | ~1.5 h of node reads, plus one index lookup per witness and one block read per spent output it has to see |
| the lock set and the reuse figures | `reuse prepare --height`, then `archive derive --curve --checkpoint` (and, for the cross-check, a `reuse scan`: a full pass, never measured with a local node, 25–35 h estimated) | 20 min, ~5 h, and the optional pass |
| the timeline | `derived timeline` | one pass over `history.bin`, ~4 h |
| block stats | `blockstats build` | one pass over the graph, hours |
| the price tables | `price import` (with the observation), `price build` | seconds |
| the index, the derivatives, the first-spend table, the headers, the graph | `nodsig manifest reseal` on each | seconds |

### Documentation

One page per emitted format under `docs/formats/`, each ending with the
constants a porter needs and a test that reads them back; the previous
pages are gone and the previous tags live here. `ARTIFACTS.md` reads one
format per major; the reuse curve is described everywhere as what it is, a
survivorship series over one snapshot; the archive is said to date every
revelation; the doctrine reads "no point arithmetic; one field square root,
in `check --key`". `docs/contracts/Artifact.md` carries the second statement
and the re-seal; `NonceExposureBackend.md` the v2 join.

## 1.9.0 — the timeline: the scan history.bin was laid out for

### Command line

- **`nodsig derived timeline`**: the statistical scan `history.bin` was
  laid out for, delivered as one command. One sequential pass over every
  row folds the file into two small CSVs of aggregates: balance bands
  per checkpoint (every `--grid` heights, default 10,000, plus the tip;
  one row per balance decade with lock count and satoshis) and the
  (creation window, spend window | unspent) table with output count,
  satoshis and the two weights Σ value·create_height and
  Σ value·spend_height — the primitives that coin-age destroyed,
  dormancy waves and the mean age of the unspent are formulas over
  (the formulas are in `build-and-query.md`). `--price <blockprice>`
  adds the satoshis priced at creation and the at-creation cost per
  cell, with the table's digest declared in the meta (an external
  input, as everywhere). The meta beside the CSVs is sealed as
  `derived-timeline-v1` and declares the parent derivatives
  fingerprint; the pass re-meets the manifest's identities (row count,
  spent satoshis, distinct locks) and the two tables must agree on the
  unspent satoshis at the tip before anything is written.

  **What it costs**: a full read of `history.bin` — the collection's
  largest file, 141 GB at height 957,301 — CPU-bound in pure Python;
  profiled on a real slice at 0.3–0.5M rows/s, so plan for the same
  hours class as a `blockstats build`. It writes nothing into any
  artifact; the output is two CSVs of at most a few MB.

- **`report` gains a seat for every artifact the collection has**: three
  new directory flags — `--witness`, `--firstspend`, `--firstreveal` —
  beside the six it started with. The page reads every role the same
  generic way (a sealed manifest, the bytes under the directory) and the
  ancestry section matches parents by fingerprint, so the whole change
  is the role list; a firstspend table reported beside its derivatives
  now shows its link as confirmed.

### Formats

- **New: `derived-timeline-v1`** — not a record file but a sealed meta
  over the two CSVs `derived timeline` writes, the same shape
  `block-stats-v2` uses: the identity holds the CSVs' digests, the
  build block declares the parent derivatives fingerprint and, when a
  price table was given, its digest. No existing format, tag or
  fingerprint moves.

### Do your artifacts still work?

- Yes, untouched: this release only adds a reader. Nothing is rebuilt,
  no fingerprint changes, and the new command's output is reproducible
  from any sealed derivatives + index pair you already hold.

### Documentation

- A sweep after 1.8.0 seated the two follower tables everywhere the
  page's own checklists enumerate: the audit list in *Check what you
  built* (`firstspend verify` had been missing since 1.5.0), the growing
  sequence (re-running the builds realigns the tables, and a re-run
  against an unchanged seal costs nothing), the rewind list
  (`firstspend rewind` was absent; firstreveal is named as following the
  archive's no-rewind exception), the glossary, the keep-what-you-need
  table, and a cross-reference from the ExposureLookup contract to the
  time-ordered restatement of its first-reveal claim.

## 1.8.0 — a sixth artifact: when each key was first revealed

### Command line

- **`nodsig firstreveal`**, a new artifact and command group: the first
  revelation of every public key, ordered by that moment. The archive
  answers "was this key ever revealed, and when" one digest at a time;
  nothing enumerated "which keys were first revealed between H1 and H2",
  because its records are ordered by digest, not by time. `firstreveal
  build` materialises that order from the sealed, merged archive alone
  (no node, no graph, no index), and `firstreveal between --from H1 --to
  H2` reads a height window as a contiguous scan — no other artifact in
  the loop, since the rows are keyed by the height itself. Also `stats`
  and `verify` (the shared audit plus two second roads: the 1:1 row
  count against the parent's keys records, and a sampled confrontation
  with the archive's own lookup). No `rewind`, because the parent has
  none. The perimeter is the archive's keys partition: serialized keys
  (33/65 B, two forms of one point are two digests), scripts and taproot
  out. Optional; ~37 GB at height 957,301 (1.61 G revealed keys at 23
  bytes each).
- **`check --key`**: a public key (33/65-byte hex, or its bare hash160)
  checked as its three standard address forms — P2PKH, P2SH-P2WPKH,
  native P2WPKH — expanded into their canonical texts and sent through
  the same per-address pipeline; the report notes the expansion. An
  expansion, not a fourth answering road: no reader changed, and the
  three forms keep their per-category semantics (the key-hash forms ask
  the keys partition, the wrapper form asks `scripts20`).

### Formats

- **New: `firstreveal-v1`.** A 23-byte record, `first_height | key`,
  sorted by (height, key), a 1:1 restatement of the archive's keys
  partition with the flags deliberately left in the archive (they can
  gain bits on an append; the first height cannot move). No existing
  format, tag or fingerprint moves.

### Fixed

- **`firstspend build` on a grown parent no longer duplicates rows.**
  The append path re-reads the whole history and re-emits every row the
  previous generation already holds, relying on the fusion to collapse
  the exact duplicates — but it passed the fusion a mode that counts
  equal keys without collapsing them, so an append would have sealed
  every pre-existing row twice (and `verify` would then have refused the
  file as out of order). Found by the new artifact's differential append
  test, mirrored onto firstspend; both builders now collapse exact
  duplicates, and both suites pin append ≡ rebuild byte for byte. No
  sealed artifact is affected: every published firstspend table was
  built in one shot, and a fresh build has no duplicates to collapse, so
  its bytes and fingerprint are unchanged.

### Documentation

- The README no longer opens with a link labeled a manual. The
  walkthrough at liberlume.com is presented beside *Stability* as what
  it is: a worked application of release 1.0.0, pinned at height
  957,301, that does not track this repository; the same link, without
  the expectation that it follows the latest release. The price bullet
  now points at the gallery's price section, and the *License* section
  states the exception the price figures already lived under: they are
  derived from a publisher's series and carry that publisher's terms,
  not MIT. The gallery's closing credit is scoped the same way: four
  figures are reproduced from the July 2026 write-up, and the two price
  figures were drawn for the page itself.

### Do your artifacts still work?

Yes, all of them, with zero rebuild hours. No existing format, tag or
fingerprint moves: `firstreveal-v1` is a new, optional artifact (a one-hour
read of the merged archive whenever you want it — no node, no graph), and
`check --key` is a query-time expansion. The firstspend fix changes no
sealed bytes either: it repairs the append path, which no published table
had ever taken — a table built in one shot has no duplicates to collapse,
so its bytes and fingerprint are exactly what they were. If you had grown
a firstspend table over a grown derivatives directory with an earlier
1.x, its `verify` would already have refused the file; rebuild it once
with this version and the audit holds.

## 1.7.0 — the coinbase's fate, four columns per block

### Command line

- `derived supply --csv` gains four columns, appended after `subsidy_sats`
  and before the price columns: `n_out`, `cb_n_out`, `cb_first_spend_ord`
  (the lowest ordinal among the transactions that spent an output of the
  coinbase; 0 when none has) and `cb_spent_sats`. All four are positional
  reads off the index, one coinbase per block; the rule that decides what
  belongs in that CSV is now written in the command's docstring. Readers
  of the price columns by position must move two columns to the right;
  readers by header are unaffected.

### Documentation

- `docs/gallery.md` gains a section on the price layer, read from the v3
  artifacts at height 957,301: the `derived supply --price` transcript,
  the price of a block over the whole chain against height, the fees of
  each halving epoch in BTC and in USD, and the measurement behind the
  table (a total taken through an epoch's mean price is off by up to 42%
  against the block-by-block sum). Drawn by `tools/plot_price.py` from
  the command's CSV; the series, its license and the digests are named
  beside the figures, which are published under the publisher's terms.
  The section was first shot on an hourly-plus-daily pair of series and
  then re-shot on the CoinMetrics community daily series alone, so every
  USD number stands on one publisher and one stated license. What that
  moved, both ways: per-epoch USD totals shift by at most 1.2% (+0.03%
  over the whole chain), and 6,255 blocks at the tip lose their price
  because the daily copy ends earlier than the hourly one did; the
  first figure now shades the unpriced era at both edges instead of one.

### Do your artifacts still work?

Yes, all of them, with zero rebuild hours. No format moved and no
fingerprint changes: the four columns are positional reads off the index
at query time, the CSV is an output rather than an artifact, and the
figures are documentation. The one thing to check is downstream of you,
not of the artifacts: a script that reads the supply CSV's price columns
by position must move two columns to the right.

## 1.6.0 — a price per block, as an external input

### Command line

- **`nodsig derived supply`**: the issuance identity, coinbase <= subsidy
  + fees, checked on every block, with fees, subsidy, coinbase and the
  unclaimed remainder per halving epoch (or any `--epoch`), and `--csv`
  for the per-block series. It confronts three things no other command
  confronts: the coinbase values in the index, the fees in the
  derivatives, the subsidy schedule. A coinbase above its allowance is
  an error exit.
- `Index.outputs_of_tx(tx_ord)`: a transaction's outputs in vout order,
  the reader the coinbase of a height needed.
- **`nodsig price`**, a new command group for the one thing the chain
  does not hold: a price. `price import` converts a publisher's CSV or
  JSON (a `--preset` for the CoinMetrics community file, or any field
  mapping) into a canonical series identified by a digest; `price build`
  derives **one price per block** from a sealed index's header times and
  the series in order; `price at`, `price daily` (the per-day
  aggregation, each row with its kind: measured, carried, none),
  `price stats`, `price verify` (with the parents, the table is
  recomputed byte for byte) and `price series-verify`. The toolkit
  fetches nothing: you bring the file, under the publisher's terms.
- **`derived supply --price <blockprice>`**: the fees of each epoch in
  the series' currency, computed block by block (fee times the price of
  the block) and never through a day price; blocks without a price are
  counted apart, and the digests the figures rest on are printed under
  the table.

### Formats

- Two new formats, both **external inputs and not artifacts**:
  `price-series-v1` and `blockprice-v1`. They carry a digest, never a
  fingerprint, because nobody can rebuild them from the chain; what that
  means is in `docs/external-inputs.md`. No existing format moved. No
  artifact needs rebuilding, and no fingerprint changes whether or not a
  series is present.

### Cost

- `derived supply` reads `fees.bin` once and one coinbase per block:
  minutes on a local disk, up to an hour on a slow mount.
- `price build` reads the index's block table and the series: seconds,
  and 9 bytes per block on disk (about 8 MB at today's height).

### Do your artifacts still work?

Yes, all of them, with zero rebuild hours. Nothing here touches an
artifact: the price layer reads the index's block table and writes its
own files beside it, and no fingerprint moves whether or not a series
is present. What you cannot inherit from anyone is the series itself:
fetch it under the publisher's terms, import it, and the digest names
exactly what you used.

## 1.5.0 — a fifth artifact: when each lock was first spent

### Command line

- **`nodsig firstspend`**, a new artifact and command group: the first
  spend of every lock, ordered by that moment. The derivatives answer
  "when was this lock first spent" one lock at a time; nothing enumerated
  "which locks were first spent between H1 and H2", because `history.bin`
  is ordered by lock, not by time. `firstspend build` materialises that
  order from the sealed derivatives alone (no node, no graph), and
  `firstspend between --from H1 --to H2` reads a height window as a
  contiguous scan. Also `stats`, `verify` (a shared audit plus a sampled
  second road that re-derives each first spend from the parent's history),
  and `rewind` (follows the derivatives back, dropping rows never
  rewriting them). Its perimeter is history's: first **spent from**, not
  first exposed. Optional; ~37 GB at height 957,301 (the 95.2% of locks
  ever spent from, at 25 bytes each).

### Formats

- **New: `firstspend-v1`.** A 25-byte record, `spender_tx | lock`, sorted
  by the ordinal. No existing format, tag or fingerprint moves; the six
  earlier artifacts verify unchanged.

### Documentation

- The scan's bottleneck is now stated as the slower of two walls, the
  wire to the node or single-core block parsing (~25-30 MB/s, measured),
  with the crossover: a local node is single-core-bound, not
  network-bound. The old line named one regime as the rule.

### Do your artifacts still work?

Yes, all of them, with zero rebuild hours. `firstspend` is purely
additive: a new optional artifact built from derivatives you already
have. Nothing you hold changes, and no fingerprint moves.

## 1.4.0 — the manifest learns to say when

### Command line

- **`archive derive` refuses locks photographed at another block.** The
  reuse table is defined by two moments: the archive's coverage and the
  block the snapshot's locks were taken at. The locks manifest names its
  block by hash and the archive checkpoints the hash at its watermark,
  so the two are confronted offline and exactly; when they differ the
  command now stops instead of printing a table that silently mixes two
  moments of the chain and cannot be told from a right one. The new
  `--allow-base-mismatch` flag crosses the two moments on purpose, and
  the header prints both hashes either way. A derive that used to pass
  on misaligned inputs was reporting a number nobody had defined.
- Progress lines of the three scans print two named rates (the last
  checkpoint interval and the stretch average) instead of one
  ambiguous `blk/s`, and the ETA now extrapolates from the interval
  rate, tagged with the model it assumes.

### Manifests

- **`build.wall`: when, beside how long.** Every seal now records, next
  to `build.seconds`, one `[start, end]` pair of UTC timestamps per
  process stretch that worked on the verb. Durations still come only
  from the monotonic clock; the stamps exist because monotonic can
  drift on virtualized hosts, and confronting the two is what makes
  that drift visible without an externally dated log. `build` stays
  outside the identity, so no fingerprint moves; manifests sealed
  earlier simply lack the field.

### Formats

- Nothing moves. Every format tag reads and writes exactly as in 1.3.0.

### Do your artifacts still work?

Yes, all of them, with zero rebuild hours. No fingerprint changes, no
record moves, and nothing new refuses an old artifact: the one new
refusal (`derive`) is about mismatched INPUTS, not about age, and the
only inputs it stops are pairs that never belonged together. Resuming,
growing or resealing an artifact built by 1.3.0 adds the `build.wall`
field to its manifest and changes nothing else.

## 1.3.0 — a pass that measures itself

### Under the hood

- **The scan now records its own seconds.** `build.seconds` already specified
  what a `scan` entry would mean — including the warning that the four
  co-emitted artifacts each record the *same* seconds and must never be summed
  — but no scan was writing one, so the longest phase of the whole pipeline
  was the one with no measured cost attached to it. It is wired now, in all
  four writers, and the figure accumulates across resumes because the total
  lives in each artifact's state.

  Why that last property is the point: a chain-scale run is not something most
  people can leave running for days without interruption. A scan stopped at
  height 400,000 and resumed reports what it really cost, not what its last
  stretch cost. What is lost is the interval between the last checkpoint and
  the interruption, so the figure is a **floor** — the contract said so
  already, and it still does.

  Nothing about how commands are invoked changes: no flag, no wrapper, no
  special mode.

- **`report` now gives the total, not just the rows.** It already refused to
  add the durations up, because a `scan` co-emits and those rows are one pass
  seen several times. That refusal was right and incomplete: a reader left
  with a table and no total composes one by hand, and the hand-composed one is
  exactly the wrong sum the note warns against. The total is now printed, with
  the co-emitted pass counted once and the sequential phases added — and it
  says which it did.

- **`build-and-query.md` says how to run a pass unattended.** Three things
  that decide whether a chain-scale run is something you can leave: an
  unbuffered durable log (without `-u` an interruption takes the progress
  lines with it, and you know that it stopped but not where), what a kill
  costs and how `--checkpoint-every` moves that trade-off in both directions,
  and where to read the cost afterwards.

### Do your artifacts still work?

**Yes, unchanged.** No format moved, no record width, no fingerprint. An
artifact sealed before this simply carries no `scan` entry, which is the same
"absent where nothing recorded it" the contract already described.

One limit of the field worth stating, since this release is the one that makes
it matter: **a run split across sessions carries the version of the last
process that sealed it**, not of every process that built it. `build.producer`
records one version and one commit — the ones the sealing process ran under.
If a long build spans releases, the manifest names the last, and the honest
way to use that is to keep a durable log beside it. The alternative would be a
list of every revision that touched the artifact, which nothing can verify
after the fact and which would therefore be a field that guesses.

## 1.2.1 — a v2 pair can confirm its own ancestry again

### Fixed

- **`derived verify --index` refused a v2 index.** The parent's manifest was
  loaded with the strict reader, so confronting `outpoint-derived-v2` with the
  `outpoint-index-v2` it declares failed instantly with "unknown index manifest
  format", while every other v2 path worked. Reading a parent to confirm
  ancestry is a read, and now uses the widened set like the rest of them.

  Found by running the audit against the real published artifacts rather than
  against fixtures: the suite covered `derived verify` on a v2 pair, but not
  with `--index`, which is the form that actually confirms anything. The test
  now passes the parent, and fails without the fix.

### Do your artifacts still work?

**Yes, and one more command works on them than did yesterday.** Nothing about
what this version *writes* changed — no format, no record width, no
fingerprint, and an artifact built by 1.2.0 is byte-identical to one built by
1.2.1. Nothing needs rebuilding for this.

## 1.2.0 — the spend side, in one slot per output

### Formats

- **`address-book-v1` → `address-book-v2`** (input, not an artifact). Three
  renames, no value changed meaning:

  | v1 | v2 | why |
  |---|---|---|
  | group key `provenance` | `origin` | `provenance` already names the bits recording where a key was seen inside an input. One word, one job |
  | inner key `source` | `method` | `source` already names who answered a question, in the report's `sources` block |
  | claim `"mine"` | `"separate"` | the value never described ownership, only whether the group takes part in the separation sentences. nodsig cannot know who controls an address, and a value name should not imply it did |

- **`check-report-v1` → `check-report-v2`** (output, not an artifact). Follows
  the input: in `coverage.groups`, `provenance` → `origin` and
  `provenance_attributed_to` → `origin_attributed_to`, and `claim` carries
  `separate` where it carried `mine`.
- **`nonces-v2` → `nonces-v3`.** The census refuses two values ECDSA cannot
  produce, `r == 0` and `r >= n`, so what is collected changes. Reading is
  widened rather than moved: `groups`, `lookup`, `verify`, `resolve` and
  `check` all work on a v2 census, so a census downloaded under 1.0.0 or 1.1.0
  keeps its value. **A v2 census cannot be grown or rewound**, and the tool
  says so: extending it would fuse records the current rules refuse, producing
  a file no rebuild reproduces.
- **`outpoint-index-v2` → `outpoint-index-v3`.** The spend side changes shape.
  `spends.bin` (10 B per edge, sorted by spent output) becomes
  `spender_of.bin`, one **5-byte slot per output** holding the transaction
  that spent it, plus `spend_extra.bin`, which is **empty on a
  consensus-valid chain**. The index loses **15.1 GB** (34.2 → 19.1 for that
  side, ~240 → ~225 GB in total) and one ladder, `spenders()` becomes a
  5-byte positional read instead of a ~40 KB bucket scan, and an append's
  spend fusion moves about **44% less I/O**.

  A slot has **three** states, and the third is the point: `0` unspent,
  `2^40-1` **more than one spender** (the answer is in `spend_extra.bin`),
  anything else the spender's ordinal. A dense array cannot hold two spenders
  in one slot, and refusing to build would have been the easy way out — but
  INVARIANTS names duplicate spends among the anomalies that are *counted and
  reported, never hidden*, and a format that cannot represent an anomaly does
  not declare an assumption, it enforces one. The marker also means the array
  never silently answers wrong: what a reader meets is not an ordinal.

  Reading is widened rather than moved: `lookup`, `verify`, `stats` and the
  whole reader surface work on a **v2 index**, so one downloaded under 1.0.0
  or 1.1.0 keeps its value — there is a test that builds a genuine v2
  artifact and reads it. **A v2 index cannot be extended, rewound, or used to
  build derivatives**, and each of the three refuses by name: mixing the two
  layouts would produce bytes no rebuild reproduces.
- **`outpoint-derived-v2` → `outpoint-derived-v3`**, and the index's
  `outputs.bin` with it: **satoshi fields become `u56`**, 7 bytes instead of 8.
  The whole supply is 2.1e15 satoshis against 2^56 = 7.2e16, so every amount
  that can exist fits with 34× of room. Records go 28 → 27 (`outputs`),
  38 → 37 (`history`), 8 → 7 (`fees`), for about **9 GB** across the two
  artifacts.

  The bound is a consensus fact carrying a layout, not an arithmetic
  impossibility, so it is written into the format text and **every write site
  refuses loudly** instead of truncating: a value past the maximum means the
  source is not consensus data, and the build stops. Big-endian is kept, so
  `memcmp` still sorts and no search changes.

  Reading is widened again: a **v2 derived artifact** still answers `history`,
  `fee`, `cospends`, `verify` and `check` when paired with the v2 index it was
  built from, and a test builds that genuine pair and reads it back. It
  **cannot be extended or rewound** — fusing 38-byte rows into a 37-byte file
  is not a format question but a corruption — and the build says so.
- **unchanged:** `reveal-archive-v2`, `nonces-witness-v1`, `graph-v2`,
  `headers-v2`.

### Do your artifacts still work?

**Every artifact still verifies and still answers questions. What none of the
touched ones can do any more is GROW.** That is the whole shape of this
release: reading was widened everywhere, writing was not, and the two are
different promises.

| you hold | still reads & verifies | can be extended / rewound |
|---|---|---|
| a `nonces-v2` census | yes | **no** — needs a fresh scan |
| an `outpoint-index-v2` | yes | **no** — needs a rebuild |
| `outpoint-derived-v2`, paired with its v2 index | yes | **no** — the build refuses both |
| archive, headers, graph | yes | yes, untouched |

Rebuilding the census means a full chain scan, because it is co-emitted by the
pass that builds the reveal archive: on the last measured run that pass took
**58 h 47**, and it re-emits the archive and the headers with it. The index
then rebuilds from the graph in **24 h 51**, and the derivatives from the
index in **14 h 30**. These are sequential; the honest total for going all the
way to v3 is around **98 hours**, not the sum of the parts you were hoping to
skip.

What the rebuild buys, stated plainly so nobody hurries for the wrong reason:
the nonce rules remove **at most 79 records out of 3,727,721,550** — worth
having for correctness, not for space. The spend side is worth **15.1 GB** and
a faster lookup, `u56` about **9 GB** more: roughly **24 GB off ~596**, which
is 4%. None of it is a reason to rebuild by itself. **The
reason to rebuild is that you want the chain re-scanned anyway**; if you only
query what you already have, this release costs you nothing and you can stay
where you are.

One consequence that is not a byte count: rebuilding **retires the published
fingerprints**. Anyone who cited the current index and derived fingerprints
will need to cite the new ones.

### Under the hood

- **`blockparse` is 1.46× faster**, measured on 200 real blocks from five eras
  of the chain (7.73 → 5.29 microseconds per input), with the parsed
  structures compared field by field and identical. It changes no format and
  no fingerprint; it makes every scan shorter. Roughly 3.6 hours of the 58 h
  47 above.

## 1.1.0 — the check reads a whole wallet

### Command line

- `nodsig check --address-book PATH` — a list of addresses in named groups,
  each claimed `mine` or `watching`
  ([`AddressBook-v1`](docs/formats/AddressBook-v1.md)).
- `nodsig check --json [PATH]` — the complete report, default
  `check-results.json` ([`CheckReport-v1`](docs/formats/CheckReport-v1.md)).
  The text stays for a person, the CSV stays a lossy one-row-per-address
  projection.
- `nodsig check --witness DIR` — the `nonce-exposure` capability, read from a
  `nonces-witness-v1` table: 1 MB read once, offline, for the whole list.
- `nodsig check --linkage-depth N` — how many hops the link search takes.
  Default 1.
- **The text report gained an overview, a links section, and one more caveat.**
  Every capability now appears in the source header lines, configured or not:
  before this, `exposure` and `balance` simply vanished when their flag was
  absent, and a missing line reads as "not relevant here" instead of "nobody
  asked it".
- **The CSV gained a `nonce_exposure` column**, and its columns are now derived
  from the same list the text renders. A tool that pinned column *positions*
  should pin the header names instead.

### Formats

- **new:** `address-book-v1` (input, not an artifact), `check-report-v1`
  (output, not an artifact). Neither is sealed and no nodsig command reads them
  back; they are documented because somebody else's tool will produce or parse
  them.
- **unchanged:** every artifact format. `reveal-archive-v2`,
  `outpoint-index-v2`, `outpoint-derived-v2`, `nonces-v2`, `nonces-witness-v1`,
  `graph-v2`, `headers-v2` are all exactly as 1.0.0 wrote them.

### Do your artifacts still work?

**Yes, all of them, with nothing to rebuild.** No fingerprint moves, no scan is
needed, and every number published for 1.0.0 stands. This release only adds
ways to ask.

### Notes

- `docs/contracts/CoSpendBackend.md` did not change and did not need to: the
  capability already promised the co-spent locks, and it was the *tool* that
  threw them away with a `len()`. The linkage work asks it for membership
  instead — "is any of MY locks among them?" — so a neighbourhood of tens of
  thousands of strangers' locks is never carried around, let alone printed.
- The report has no timestamp, deliberately: two runs over the same artifacts
  with the same input produce a byte-identical file, so yesterday's report can
  be diffed against today's to show only what moved on the chain.

## 1.0.0 — first public release

The four artifacts, their formats, and the commands that build, verify and
query them, with every published number reproducible from the same chain.
Fingerprints and durations are in [`docs/gallery.md`](docs/gallery.md); the
public history begins at the squashed root that carries this release.
