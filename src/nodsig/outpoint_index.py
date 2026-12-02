#!/usr/bin/env python3
"""
outpoint_index.py — the OUTPOINT INDEX: the one expensive derivative
that resolves any input reference (txid, vout) to the output it spends,
and with it unlocks the address history, the fees and the co-spend
questions — built from a graph-v2 archive in ONE pass.

Why build this from scratch instead of pointing an existing indexer at
the node: the ready-made indexes (Electrum-style servers) answer an
ONLINE query model — one scripthash, one list of txids, a server that
must stay up. Our questions are OFFLINE and analytical: streaming
joins over the whole chain, numbers that must be replicable byte for
byte by a stranger (the contract of replica), artifacts that live on a
NAS and are read by tools, not sockets. Optimizing for that model is
exactly why writing it ourselves is worth it: we get to choose the
coordinates.

THE DESIGN IN ONE IDEA: ORDINAL COORDINATES
===========================================
A naive outpoint index repeats the (txid, vout) key — 36 bytes — in
every record of every file: measured against the 2026 chain (~1.3G
transactions, ~3.5G inputs, ~3.7G outputs) that is ~500 GB for the
index plus its spend side. Instead, this format numbers the chain ONCE:

    tx ordinal      = position of the transaction in chain order
                      (block by block, tx by tx), starting at 0 with
                      the first transaction of block 1;
    output ordinal  = position of the output in chain order (block,
                      tx, vout), same origin.

Ordinals are dense, so a file whose records are IN ordinal order needs
no key at all: record i lives at byte offset i × width, and reading it
is one seek — no search. The order is the first index, taken to its
conclusion: here the order IS the address. Everything that can be
positional is positional; the only sorted (searchable) files are the
two that answer by-key questions. Every future
derivative that references an output spends 5 bytes on it, not 36 —
efficiency paid once, repaid every time a new question grafts on.

The genesis block is excluded, like in graph-v2 (its coinbase is
unspendable by consensus): ordinals start counting at block height 1.

FROZEN FORMAT — outpoint-index-v3
=================================
An index is a directory of fixed-width record files. ALL integers are
big-endian — the opposite of graph-v2, and on purpose: graph-v2 echoes
Bitcoin's little-endian serialization because its job is fidelity to
the block; this format's job is to BE sorted and searched, and with
big-endian fields the lexicographic byte order IS the numeric order,
so sorting, merging and binary search run on raw memcmp and never
decode a field. (That is also the honest answer to "use bit tricks":
the fastest bit-level comparison available to us is the one the C
runtime already does on aligned bytes. Sub-byte packing was evaluated
and rejected: <8% space for broken slab arithmetic; likewise varints:
they would break the fixed width that makes records addressable, and
txid truncation: a 2^64 birthday grind could forge a collision.)

Ordinals are 40-bit (5 bytes): the chain has ~3.7G outputs and grows
by ~0.2G/year, so 32 bits would overflow within a few years while 2^40
≈ 1.1e12 lasts generations. Output counts per tx are 24-bit (the
consensus block size caps them far below that).

Positional files (record i = ordinal i; no keys stored):

    blocks.bin        14 B/block: first_tx u40 | first_out u40 | time u32
                      (record 0 = height 1; ~13 MB, loaded to RAM)
    txids.bin         32 B/tx: the txid, serialized order
    tx_first_out.bin   5 B/tx: first output ordinal (strictly
                      increasing — every tx has ≥1 output — so it can
                      also be binary-searched by VALUE to answer
                      "which tx created output ordinal k?")
    outputs.bin       27 B/output: value u56 | lock hash160 20 B
                      (the lock fingerprint is hash160 of the FULL
                      scriptPubKey — "address" here means identical
                      lock, the honest boundary: not a wallet, not
                      a key under its other faces)

Sorted files (searchable by key, deduplicated where stated):

    txid_index.bin    40 B: txid 32 | first_out u40 | n_out u24,
                      sorted by txid — the RESOLVER: (txid, vout) →
                      output ordinal = first_out + vout, refusing
                      vout ≥ n_out loudly. A tx's own ordinal is NOT
                      stored: it is recoverable by binary-searching
                      tx_first_out.bin for first_out (stored once,
                      not repeated — the positional twin answers it).
    spender_of.bin    5 B, POSITIONAL by output ordinal: the tx that
                      spent it, with 0 = unspent and 2^40-1 = MORE
                      THAN ONE (see below). Spend height = the
                      spender's block (blocks.bin); spender txid =
                      txids.bin[spender].
    spend_extra.bin   10 B: spent_out u40 | spender_tx u40, sorted —
                      EVERY spender of each marked output. Empty on
                      any consensus-valid chain, and read resident.

Sidecar caches (deterministic, rebuilt with their file, NOT part of
the canonical fingerprint): for each searchable file a LADDER `.lad` —
every K-th key, sampled while the file is written. A lookup loads the
ladder once (a few tens of MB, RAM), bisects it in memory, and reads
ONE K-record bucket (~40 KB) from disk: on a network mount that is a
single round-trip where a blind on-disk binary search would pay ~35.
tx_first_out.bin gets the same treatment at seal time. This is the
whole cache story: small resident summaries, one targeted read,
sequential consumers use large shared-budget slabs (recio's).

Size, measured against the 2026 chain (1.39e9 tx, 3.82e9 outputs,
3.42e9 spends): blocks 13 MB + txids 42 GB + tx_first_out 6.5 GB +
txid_index 52 GB + outputs 104 GB + spender_of 19.1 GB ≈ 225 GB —
half the naive keyed layout, with faster reads.

The spend side is 15.1 GB smaller than the v2 sorted pair file it
replaces (34.2 GB), and the ratio is not a constant: a dense array of
n_out slots beats a sorted file of n_spends pairs exactly while more
than HALF of all outputs have been spent. On the 2026 chain that
fraction is 89.49%, so the margin is wide — but it is an assumption
about the real data, and it belongs in the format text rather than in
somebody's head.

DUPLICATE TXIDS (BIP30) — the one dedup decision
================================================
Bitcoin's early history contains two duplicated coinbase txids (block
91842 repeats 91812's, 91880 repeats 91722's; BIP34 made this
impossible later). The duplicate OVERWROTE the earlier output in the
UTXO set, so the resolver keeps, for a duplicated txid, the LATEST
instance (highest first_out — exactly the record that sorts last, so
"keep the last of an equal-key run" implements consensus). The
positional files keep BOTH instances honestly: they existed. The
dropped-duplicate count is recorded and its expected value on the full
chain is exactly 2 — a built-in historical cross-check. Equal keys in
the spend side (one output spent twice) cannot happen under
consensus; they are counted, kept, and expected to be 0. The dense
array cannot hold two spenders in one slot, so it carries a third
state instead of refusing: the marker says "the answer is not here"
and spend_extra.bin holds them all. A format that cannot REPRESENT an
anomaly does not declare an assumption, it enforces one — and
invariant 3 names duplicate spends among the things that are counted
and reported, never hidden. The marker also means no tie-break: with
no spender kept in the slot, nobody has to pick which one wins.

BUILD = ONE GRAPH PASS + TWO SORTS, in five resumable phases
============================================================
    scan          read graph-v2 once (verified stream). The four
                  positional files are APPENDED in ordinal order —
                  born sorted, no sort needed. Resolver records and
                  raw spend records (prev_txid 32 | vout u32 |
                  spender u40 = 41 B) are buffered, sorted in memory,
                  and flushed as run files that tile the chain by
                  height — checkpoint/resume exactly like the scans.
    merge-txids   fuse resolver runs (and, on an append, the previous
                  txid_index) into the new txid_index + ladder.
    resolve       merge the raw spend runs (one stream sorted by
                  prevout) against txid_index (sorted by txid): a
                  streaming MERGE-JOIN — "sort in pieces, then fuse"
                  applied to the join, linear, no random access.
                  Rewrites each edge to 10 bytes; sorted 10-B runs out.
    merge-spends  one streaming pass over the output ordinals: the
                  previous generation of both spend files plus the
                  sorted runs → spender_of.bin + spend_extra.bin.
                  Not genstore.fuse: one source has an IMPLICIT key
                  and the gaps must be INVENTED, which a sift cannot
                  do. Copied by slabs: only the slots an edge names,
                  the markers and, on a rewind, the slots that may be
                  above the cut are settled one by one.
    seal          stream every file once more: sha256 each, check the
                  arithmetic invariants, write manifest.json with the
                  canonical fingerprint. Doubles as the integrity
                  audit, like graphemit's fingerprint pass.

`build` drives the phases from state.json and is safe to re-run: it
continues where it stopped (crash, Ctrl-C) and, called again after the
graph has grown, APPENDS — new blocks extend the positional files and
add runs, the merges fuse old + new: by construction (merging sorted
sources is associative) the appended index is byte-identical to a
rebuild from zero. Merged files carry a generation number in their
name (txid_index_g0001.bin): a fusion writes generation N+1, commits
it in the state, then deletes N — so no crash window can leave the
state describing bytes that were already replaced. What the state does
not name is deleted on load; the logical names (without generation)
are what the canonical fingerprint covers.

Canonical fingerprint: the shared identity recipe of artifact.py
(nodsig-identity-v3: the format tag, the coverage, then each logical
file name and its content sha256, in the fixed order). Same graph +
same end height ⇒ same fingerprint on anyone's machine — the index's
twin of the graph's and the archive's.

An input whose prevout is not in the resolver means a graph that does
not contain the whole history below the end height: with real chain
data that is corruption, and the join fails LOUDLY. --tolerate-
unresolved downgrades it to a counted statistic, for synthetic or
deliberately partial graphs — never for numbers meant to be published.

Subcommands:
    build    drive the five phases (resumable, appendable)
    rewind   back to a height already covered, into the same bytes a
             build that stopped there would have written
    stats    watermark, phase, per-file records and sizes (instant)
    verify   re-read everything against the manifest (full audit)
    lookup   the didactic window: TXID:VOUT → its whole story
             (created where, worth what, under which lock, spent by
             whom or still unspent)

Standard library only. graphemit is imported for its verified reader,
reuse_scan for hash160, reveal_archive for the shared slab budget —
one implementation of each in the project. The append-and-fuse
bookkeeping (sorted runs, merged generations, the crash-safe commit
order) is not this format's invention and does not live here: it is
genstore's, and this module is one of its two users.
"""

import argparse
import bisect
import hashlib
import heapq
import json
import os
import struct
import sys
import time
from array import array
from datetime import datetime, timezone

from nodsig import graphemit as ge
from nodsig import home
from nodsig.progress import Pace
from nodsig.artifact import (WallClock, declared_parent,
                             identity_fingerprint, make_identity, producer,
                             seal_manifest, sha_and_ladder, verify_sealed)
from nodsig.hashing import hash160, warn_if_slow_ripemd160
from nodsig.genstore import GenStore, new_state_fields
from nodsig.columns import (AtOrAbove, adjacent_differ, all_ff_rows,
                            field_values, flags_or, positions)
from nodsig.recio import (IO_CHUNK, atomic_json, budgeted_slab, checked_name,
                          read_json,
                          durable_replace, read_checked_slabs, read_fixed,
                          sha_file)
from nodsig.recsort import SortedFile, bisect_blob
from nodsig.reuse_scan import SAT

FORMAT_TAG = "outpoint-index-v3"

# Sealed indexes this code can READ. The BUILDERS stay strict on
# FORMAT_TAG: appending v3 files onto a v2 base, or rewinding one, would
# write bytes no rebuild reproduces, and `append ≡ rebuild` is
# contractual. Only the read paths widen, and the reason is the promise
# this project makes to a stranger — the published v2 artifacts must stay
# readable with a newer tool. `_load_state` is therefore strict unless a
# caller asks otherwise, and only readers ask.
# One format per major, read and written: an index of an earlier format
# is read with the release that wrote it (the CHANGELOG names it). The
# tuple stays so every read path says, at its call site, that it reads.
READ_TAGS = (FORMAT_TAG,)

STATE_NAME = "state.json"
MANIFEST_NAME = "manifest.json"
RUNS_DIR = "runs"

# Record widths, from the format above. ORD is the 40-bit ordinal.
ORD = 5
BLOCK_REC = ORD + ORD + 4            # blocks.bin
TXID_REC = 32                        # txids.bin
TFO_REC = ORD                        # tx_first_out.bin
# Satoshi fields are u56, not u64. The whole supply is 2.1e15 satoshis
# and 2^56 is 7.2e16, so every value ever minted fits with 34x of room
# — but that is a CONSENSUS fact carrying a layout, not an arithmetic
# impossibility like the curve order, and this project's rule for those
# is: declare it, and refuse loudly rather than truncate quietly. Every
# write site checks MAX_VALUE. Big-endian is preserved, so memcmp still
# sorts and no key contains a value anyway.
VALUE_REC = 7
MAX_VALUE = (1 << (8 * VALUE_REC)) - 1

OUT_REC = VALUE_REC + 20             # outputs.bin

RESOLVER_REC = 32 + ORD + 3          # txid_index.bin (and its runs)
RAWSPEND_REC = 32 + 4 + ORD          # scan-phase spend runs
SPEND_REC = ORD + ORD                # the sorted spend runs (v2: spends.bin)
SPENDER_REC = ORD                    # spender_of.bin: one slot per OUTPUT
EXTRA_REC = ORD + ORD                # spend_extra.bin: spent_out | spender_tx

# The three states of a spender_of slot. The sentinel 0 is free without
# a convention: transaction ordinal 0 is the genesis coinbase, and a
# coinbase spends nothing, so no real spender ever carries it. The
# MANY marker is a single RESERVED VALUE and not a threshold — a value
# is compared and verified, a threshold invites interpretation — and it
# sits 789x above the highest real ordinal (2^40-1 against 1.39e9
# transactions), with outputs exhausting 2^40 long before transactions.
SLOT_UNSPENT = bytes(ORD)
SLOT_MANY = b"\xff" * ORD

# spend_extra.bin is read RESIDENT, so an untrusted artifact must not be
# able to blow the reader's memory: above this it is refused loudly. The
# cap is deliberately low — past a handful of records that index is to
# be thrown away, not read.
EXTRA_MAX_RECORDS = 1024

# Positional files: logical name → record width. Their bytes are
# defined by chain order alone, so they are append-only and never
# rewritten; their sha256 is computed at seal.
POSITIONAL = {"blocks": BLOCK_REC, "txids": TXID_REC,
              "tx_first_out": TFO_REC, "outputs": OUT_REC}

# Merged (searchable) files: logical name → (record width, key width,
# ladder sampling step). Key width is the sorted prefix a search
# compares; the step is chosen so one bucket is ~40 KB — one network
# round-trip on a NAS-mounted index.
MERGED = {"txid_index": (RESOLVER_REC, 32, 1024)}
# resolve looks for the next txid spent this far past the last one found,
# before it bisects the rest of the slab.
RESOLVE_WINDOW = 64 * RESOLVER_REC

# The THIRD category, which the two above cannot express. These are
# generation-committed like a merged file (written whole at every fusion
# and rewind, named in the state, old generation deleted only after the
# commit) but carry no ladder, because one is addressed positionally and
# the other is resident.
#
# spender_of is why the category has to exist: it is positional in its
# ADDRESSING but MUTATED IN THE MIDDLE — an old output gains a spender
# when a new block spends it. POSITIONAL's healing rule is "truncate the
# tail", which on a file mutated in the middle is a silent corruption,
# so it must live in state["files"] and never in state["sizes"].
GENERATED = {"spender_of": SPENDER_REC, "spend_extra": EXTRA_REC}

# tx_first_out is positional but ALSO binary-searched by value (output
# ordinal → its tx), so it gets a ladder too, sampled at seal. Its
# samples are whole records: the value searched IS the record.
TFO_LADDER_EVERY = 8192

# Every ladder this artifact carries, as the same triple: what `verify`
# needs to rebuild each one from the file it indexes instead of taking
# the seal's word for it.
LADDERS = dict(MERGED, tx_first_out=(TFO_REC, TFO_REC, TFO_LADDER_EVERY))

# The canonical fingerprint covers the logical data files in this
# fixed order. Ladders are caches: rebuilt with their file, excluded.
#
# spender_of and spend_extra take the place "spends" held, IN ITS
# POSITION: the order is part of the identity recipe, so substituting in
# place leaves every other file's contribution where it was. Both are
# covered, and the second is not optional — without it two indexes that
# differ only in a recorded anomaly would share a fingerprint, a hole in
# "an artifact is named by what it holds".
FP_ORDER = ("blocks", "txids", "tx_first_out", "txid_index",
            "outputs", "spender_of", "spend_extra")

# What a sealed v2 index is made of, kept so `verify` can audit one.
PHASES = ("scan", "merge-txids", "resolve", "merge-spends", "seal",
          "sealed")


class OutpointError(RuntimeError):
    """Corruption, a mismatch, or a join that cannot be trusted must
    stop the build — never leak into data that could be published."""


# ---------------------------------------------------------------------------
# Small shared pieces: fixed-record streaming, runs, ladders
# ---------------------------------------------------------------------------

def _read_fixed(path, rec, expect_sha=None, slab_bytes=IO_CHUNK,
                start_record=0):
    """Stream whole `rec`-byte records from a file (recio.read_fixed),
    raising the index's own OutpointError on a truncated file or a sha
    mismatch. Kept as a named wrapper so the many call sites read the same
    and the error type stays the index's."""
    yield from read_fixed(path, rec, expect_sha=expect_sha,
                          slab_bytes=slab_bytes, start_record=start_record,
                          error=OutpointError)


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def _new_state():
    return {
        "format": FORMAT_TAG,
        "phase": "scan",
        "last_height": 0,          # watermark: heights fully scanned
        "last_block_hash": None,   # display hex, for resume alignment
        "n_tx": 0,                 # next tx ordinal
        "n_out": 0,                # next output ordinal
        "n_spends": 0,             # raw spend records emitted by scan
        "sizes": {name: 0 for name in POSITIONAL},   # committed bytes
        # runs / files / caches / generation: the store's four keys.
        **new_state_fields(),
        "totals": {"overwritten_txids": 0, "duplicate_spends": 0,
                   "unresolved_spends": 0},
    }


def _store(index_dir, state, clock=None):
    """This index's append-and-fuse store. The projections it fuses are
    MERGED (record width, key length, ladder step) — declared once at
    the top of this file, handed to the store at each fusion."""
    return GenStore(index_dir, state, label="index",
                    error=OutpointError, runs_dir=RUNS_DIR,
                    state_name=STATE_NAME, clock=clock)


def _load_state(index_dir, required=True, accept=(FORMAT_TAG,)):
    """The state file, refused unless its format is one of `accept`.

    The default is the strict one, so a builder that forgets to think
    about it gets the safe rule; read-only commands pass `READ_TAGS`
    and say so at the call site. The comment on READ_TAGS says why."""
    path = os.path.join(index_dir, STATE_NAME)
    if not os.path.exists(path):
        if required:
            raise OutpointError(f"no {STATE_NAME} in {index_dir}: "
                                "run `build` first")
        return None
    state = read_json(path, OutpointError)
    found = state.get("format")
    if found not in accept:
        raise OutpointError(
            f"this index is {found!r} and this release reads {FORMAT_TAG!r} "
            "only: an index of an earlier format is read with the release "
            "that wrote it, or rebuilt with `index build`")
    return state


def _positional_path(index_dir, name):
    return os.path.join(index_dir, f"{name}.bin")


# The top-level inventory the orphan sweep must not touch: everything
# this format owns beside the merged generations and their ladders.
KEEP_TOP = (set(POSITIONAL) | {f"{n}.bin" for n in POSITIONAL}
            | {"tx_first_out.lad", STATE_NAME, MANIFEST_NAME, RUNS_DIR})


# ---------------------------------------------------------------------------
# Phase 1: scan — one pass over the graph
# ---------------------------------------------------------------------------

def _verify_resume_point(graph_dir, state):
    """The index must keep growing from the SAME chain: the graph's
    block at our watermark must be the block we checkpointed. One
    record is read back to prove it."""
    w = state["last_height"]
    if w == 0:
        return
    for rec in ge.iter_blocks(graph_dir, from_height=w, to_height=w):
        got = rec["hash"][::-1].hex()
        if got != state["last_block_hash"]:
            raise OutpointError(
                f"graph block at height {w} is {got}, but this index "
                f"was built through {state['last_block_hash']}: not the "
                "same chain — use a fresh directory")
        return
    raise OutpointError(f"graph does not contain height {w}, the "
                        "index watermark: wrong or truncated graph")


def _phase_scan(graph_dir, store, end_height, flush_records,
                checkpoint_every):
    index_dir, state = store.dir, store.state
    graph_state = ge._load_state(graph_dir)
    if end_height is None:
        end_height = graph_state["last_height"]
    if end_height > graph_state["last_height"]:
        raise OutpointError(
            f"--end {end_height} is past the graph's watermark "
            f"{graph_state['last_height']}")
    # Before anything else, including the no-op path: an index that has
    # nothing new to read still has to be reading the SAME chain, or
    # "nothing to do" would be a lie told about a different history.
    _verify_resume_point(graph_dir, state)
    start = state["last_height"] + 1
    if start > end_height:
        return end_height                    # nothing new to scan

    store.make_runs_dir()

    n_tx, n_out = state["n_tx"], state["n_out"]
    pos_buf = {name: bytearray() for name in POSITIONAL}
    resolver_buf = []
    spend_buf = []
    seg_start = start
    last_hash = None

    def flush_positional():
        # Safe at ANY moment, not only at checkpoints: bytes past the
        # state's committed sizes are truncated away on resume, so an
        # early flush risks nothing and keeps the buffers bounded (a
        # mainnet checkpoint interval alone would buffer ~1 GB).
        for name, buf in pos_buf.items():
            if buf:
                with open(_positional_path(index_dir, name), "ab") as f:
                    f.write(buf)
                    os.fsync(f.fileno())
                state["sizes"][name] += len(buf)
                buf.clear()

    def flush_runs(through):
        nonlocal seg_start
        for cat, buf, in (("txids", resolver_buf),
                          ("rawspends", spend_buf)):
            if not buf:
                continue
            name = f"run_{seg_start:08d}-{through:08d}_{cat}.bin"
            store.write_run(name, cat, buf)
            buf.clear()
        seg_start = through + 1

    def checkpoint(height):
        # Order matters: runs and positional bytes reach the disk
        # BEFORE the state that names them; a crash in between leaves
        # extras that the next load truncates or deletes.
        flush_runs(height)
        flush_positional()
        state["last_height"] = height
        state["last_block_hash"] = last_hash
        state["n_tx"], state["n_out"] = n_tx, n_out
        store.write_state()

    pace = Pace(end_height)
    for rec in ge.iter_blocks(graph_dir, from_height=start,
                              to_height=end_height):
        h = rec["height"]
        last_hash = rec["hash"][::-1].hex()
        pos_buf["blocks"] += (n_tx.to_bytes(ORD, "big")
                              + n_out.to_bytes(ORD, "big")
                              + rec["time"].to_bytes(4, "big"))
        for tx in rec["txs"]:
            txid = tx["txid"]
            outs = tx["outputs"]
            if len(outs) >= 1 << 24:
                raise OutpointError(f"height {h}: a tx with "
                                    f"{len(outs)} outputs cannot be "
                                    "real — corrupt graph")
            first_out5 = n_out.to_bytes(ORD, "big")
            pos_buf["txids"] += txid
            pos_buf["tx_first_out"] += first_out5
            resolver_buf.append(txid + first_out5
                                + len(outs).to_bytes(3, "big"))
            for value, script in outs:
                if value > MAX_VALUE:
                    raise OutpointError(
                        f"an output at height {h} is worth "
                        f"{value} satoshis, past the {MAX_VALUE} a u56 "
                        "field holds. That is more than the whole "
                        "supply, so the block is not one consensus "
                        "produced: refusing rather than truncating")
                pos_buf["outputs"] += (value.to_bytes(VALUE_REC, "big")
                                       + hash160(script))
            spender5 = n_tx.to_bytes(ORD, "big")
            for prev_txid, prev_vout in tx["inputs"]:
                spend_buf.append(prev_txid
                                 + prev_vout.to_bytes(4, "big")
                                 + spender5)
            n_tx += 1
            n_out += len(outs)
        state["n_spends"] += sum(len(t["inputs"]) for t in rec["txs"])

        if len(resolver_buf) + len(spend_buf) >= flush_records:
            flush_runs(h)
        if sum(map(len, pos_buf.values())) >= 64 * 2**20:
            flush_positional()
        pace.add()
        if h % checkpoint_every == 0 or h == end_height:
            checkpoint(h)
            print(f"scan @ {h:>9,}: {n_tx:,} tx, {n_out:,} outputs "
                  f"| {pace.text(h)}", file=sys.stderr)
    return end_height


# ---------------------------------------------------------------------------
# Phase 3: resolve — the streaming merge-join
# ---------------------------------------------------------------------------

class _SlabTxids:
    """The txids of a slab of resolver records as a sequence, for
    bisect: no list of a million keys is made, a probe slices one."""

    def __init__(self, slab):
        self.slab = slab
        self.n = len(slab) // RESOLVER_REC

    def __len__(self):
        return self.n

    def __getitem__(self, i):
        o = i * RESOLVER_REC
        return self.slab[o:o + 32]


def resolve_join(spends, resolver, tolerate_unresolved, totals):
    """The join that unlocks the three questions, as a pure generator:
    two streams sorted on the same key — raw spends by (prev_txid,
    vout), the resolver by txid — fused by walking both forward.
    Linear, no random access to the files: this is "sort in pieces,
    then fuse" applied to a join.

    `resolver` yields SLABS of whole resolver records (a single record
    is a slab). The join does not step over the resolver a record at a
    time: a spend's txid is looked for in a short window past the last
    one found (`RESOLVE_WINDOW`: on a first build the next txid spent is
    a few records on), and by bisection in the rest of the slab when
    the window does not hold it (on an append the spends are a
    handful against the whole resolver, and nearly every slab is
    stepped over whole). What is yielded, counted and refused is what
    the per-record join yielded, counted and refused, which the suite
    pins, for the inputs a build gives it: both streams SORTED. On
    streams out of order the two joins do not answer alike, and neither
    answer means anything.

    Yields 10-byte spend records (spent ordinal, spender ordinal), in
    prevout order — the caller re-sorts them by spent ordinal, which
    is the second and last sort of the whole build.

    A prevout with no resolver entry, or a vout past the tx's output
    count, cannot happen in a complete honest graph: both stop the
    build unless explicitly tolerated (and even then the vout
    overflow, which can only be corruption, still stops it)."""
    def unknown(ptxid):
        totals["unresolved_spends"] += 1
        if not tolerate_unresolved:
            raise OutpointError(
                f"input spends unknown txid "
                f"{bytes(ptxid)[::-1].hex()} — the graph does not "
                "contain the whole history below this height "
                "(corrupt or partial graph); --tolerate-"
                "unresolved only for deliberately partial data")

    spends = iter(spends)
    s = next(spends, None)
    cached_txid = None
    first_out = n_out = 0
    # The resolver's digest is checked by its reader only past the last
    # slab; the last spend rarely names the last txid, so the walk goes
    # on to the end of the resolver even when no spend is left.
    for slab in resolver:
        if s is None or not slab:
            continue
        size = len(slab)
        last = slab[size - RESOLVER_REC:size - RESOLVER_REC + 32]
        txids = None
        pos = 0                         # byte offset: nothing wanted before
        while s is not None:
            ptxid = s[:32]
            if ptxid != cached_txid:
                if ptxid > last:
                    break               # a later slab holds it, or none
                # Every record before `pos` is below this txid. The two
                # records there settle most spends by themselves: on a
                # first build the txid is one of them, and a txid the
                # resolver does not hold is seen as soon as one of them
                # is above it.
                here = slab[pos:pos + 32]
                if here >= ptxid:
                    o = pos if here == ptxid else -2
                else:
                    o = pos + RESOLVER_REC
                    here = slab[o:o + 32]
                    if here != ptxid:
                        o = -2 if here > ptxid else -1
                if o == -2:
                    unknown(ptxid)
                    s = next(spends, None)
                    continue
                if o == -1:
                    # In the window, a match that does not begin a record
                    # is the tail of one txid and the head of the next
                    # fields.
                    o = slab.find(ptxid, pos, pos + RESOLVE_WINDOW)
                    while o >= 0 and o % RESOLVER_REC:
                        o = slab.find(ptxid, o + 1, pos + RESOLVE_WINDOW)
                if o < 0:
                    # Not in the window: bisect, but only as far as the
                    # txid can be. The reach doubles until a record at
                    # or past it is met, so a txid a few records on (or
                    # one the resolver does not hold, between two that
                    # are near) costs a few probes and not the slab's
                    # logarithm.
                    if txids is None:
                        txids = _SlabTxids(slab)
                    lo = pos // RESOLVER_REC
                    hi, step = lo + 1, 1
                    while hi < txids.n and txids[hi - 1] < ptxid:
                        lo = hi
                        step += step
                        hi += step
                    o = bisect.bisect_left(
                        txids, ptxid, lo, min(hi, txids.n)) * RESOLVER_REC
                    pos = o
                    if o == size or slab[o:o + 32] != ptxid:
                        unknown(ptxid)
                        s = next(spends, None)
                        continue
                pos = o
                cached_txid = ptxid
                first_out = int.from_bytes(slab[o + 32:o + 37], "big")
                n_out = int.from_bytes(slab[o + 37:o + 40], "big")
            vout = int.from_bytes(s[32:36], "big")
            if vout >= n_out:
                raise OutpointError(
                    f"input spends {bytes(ptxid)[::-1].hex()}:{vout} but "
                    f"that tx has {n_out} outputs — corrupt graph")
            yield (first_out + vout).to_bytes(ORD, "big") + s[36:41]
            s = next(spends, None)
    # Spends left when the resolver is over name txids past its last
    # (one equal to the last txid found was settled in the loop).
    while s is not None:
        unknown(s[:32])
        s = next(spends, None)


def _phase_resolve(store, flush_records, tolerate_unresolved):
    state = store.state
    entry = state["files"]["txid_index"]
    raw = store.run_sources("rawspends")
    slab = budgeted_slab(len(raw) + 1)
    spends = heapq.merge(*[store.read(p, RAWSPEND_REC, sha, slab)
                           for p, sha in raw])
    resolver = read_checked_slabs(store.path(entry["file"]), RESOLVER_REC,
                                  entry["sha256"], slab,
                                  error=OutpointError)

    totals = {"unresolved_spends": 0}
    new_runs = []
    buf = []
    seq = 0

    def flush():
        nonlocal seq
        if not buf:
            return
        name = f"sort_{seq:05d}_spends.bin"
        # `into` holds the new runs OUT of the state until the whole
        # rawspends category is swapped: a spends run named before the
        # swap would be fused twice.
        store.write_run(name, "spends", buf, into=new_runs)
        buf.clear()
        seq += 1

    for rec in resolve_join(spends, resolver, tolerate_unresolved,
                            totals):
        buf.append(rec)
        if len(buf) >= flush_records:
            flush()
    flush()

    delete = store.drop_runs("rawspends")
    state["runs"] += new_runs
    state["totals"]["unresolved_spends"] += totals["unresolved_spends"]
    if totals["unresolved_spends"]:
        print(f"  resolve: {totals['unresolved_spends']:,} unresolved "
              "spends TOLERATED — this index is not for publication",
              file=sys.stderr)
    return delete


# ---------------------------------------------------------------------------
# Phase 4: merge-spends — the dense spender array and its overflow
# ---------------------------------------------------------------------------

def _count_slots(path, n_out, chunk_records=8 << 20):
    """(single-spender slots, marked slots), counted from the bytes.

    The seal needs this independently of whatever wrote the file, so it
    cannot reuse the fusion's tally: that would be one road walked
    twice. A per-record loop over billions of slots is minutes of pure
    Python, so the count runs on COLUMNS instead, and stays stdlib:

      slab[k::5] for k in 0..4 are the five byte columns of the slab;
      the OR of the five, as one big integer, has a 0x00 byte exactly
      where all five were zero (an unspent slot), and their AND has a
      0xFF byte exactly where all five were 0xFF (a marked one).

    Measured on 3.82e9 slots: 80 s for both, against 7.3 min for the
    obvious loop. `seal` already re-reads hundreds of GB, so this is
    not a reason to skip the check."""
    real = marked = 0
    with open(path, "rb") as f:
        seen = 0
        while True:
            slab = f.read(chunk_records * SPENDER_REC)
            if not slab:
                break
            n = len(slab) // SPENDER_REC
            if n * SPENDER_REC != len(slab):
                raise OutpointError(f"{path}: not a whole number of "
                                    "slots — truncated file")
            acc_or, acc_and = 0, (1 << (8 * n)) - 1
            for k in range(SPENDER_REC):
                col = int.from_bytes(slab[k::SPENDER_REC], "big")
                acc_or |= col
                acc_and &= col
            zero = acc_or.to_bytes(n, "big").count(0)
            many = acc_and.to_bytes(n, "big").count(255)
            real += n - zero - many
            marked += many
            seen += n
    if seen != n_out:
        raise OutpointError(f"{path} holds {seen} slots but the index "
                            f"has {n_out} outputs")
    return real, marked


def _read_extra(store, entry):
    """The whole of a spend_extra generation, as {out_ord: [spender…]}.

    Resident by design (it is expected empty), so an untrusted artifact
    gets the cap: past EXTRA_MAX_RECORDS this index is to be thrown
    away, not read into memory."""
    if entry is None:
        return {}
    if entry["records"] > EXTRA_MAX_RECORDS:
        raise OutpointError(
            f"{entry['file']} holds {entry['records']:,} duplicate-spend "
            f"records, over the {EXTRA_MAX_RECORDS:,} this reader will "
            "hold resident. An index with that many is corrupt, not "
            "merely anomalous: rebuild it")
    out = {}
    for rec in store.read(store.path(entry["file"]), EXTRA_REC,
                          entry["sha256"]):
        out.setdefault(rec[:ORD], []).append(rec[ORD:])
    return out


def _fuse_spender_of(store, n_out, cut_tx=None, slab_bytes=None):
    """Generation N+1 of spender_of.bin and spend_extra.bin, in ONE
    streaming pass over the output ordinals.

    `genstore.fuse` cannot do this and must not be bent into it: it
    merges homogeneous streams of records sorted by key, while here one
    source has an IMPLICIT key (the slot's position) and the gaps —
    outputs nobody spent — have to be INVENTED. A `sift` cannot invent a
    record; its contract says so.

    The sources are the previous generation of both files (read in
    ordinal order, so the pass stays one) plus this category's sorted
    runs, which `resolve` already emitted ordered by SPENT OUTPUT: the
    same order this walk needs, so nothing is sorted again.

    `cut_tx` makes it a REWIND: the runs are not consumed (the current
    generation is its own only source) and every spender at or above the
    cut is dropped. See the marker trap in the rewind, below.

    THE WALK IS BY SLABS, NOT BY SLOT. An append changes about a million
    slots out of billions, and a loop that visited every slot to copy it
    was most of the cost of the phase (725 s of a one-day append on the
    2026 chain; 36 s for a prototype of this road, measured on the same
    files). So each slab of
    the previous generation is copied whole, and only the slots that can
    change are settled one by one: those an edge of the runs names, those
    holding the marker (their spenders live in spend_extra), and on a
    rewind those whose spender MAY be at or above the cut, found by
    columns (`columns.AtOrAbove`). Every other slot keeps its bytes,
    which is what the per-slot loop wrote for it too: one spender stays
    itself, no spender stays UNSPENT. The settling rule is the old one,
    word for word, and the suite pins the two roads to the same bytes on
    random slots, markers and cuts, with slabs small enough to split
    every case across a boundary. `slab_bytes` is there for those tests.

    append ≡ rebuild holds by construction — a rebuild has no previous
    generation, every edge arrives in the runs, the gaps fill with zero,
    and `noti` is SORTED before it is written, so both roads emit the
    overflow in one order. That last detail is load-bearing and is why
    the sort is not an accident of style."""
    state = store.state
    old_slots = state["files"].get("spender_of")
    old_extra = state["files"].get("spend_extra")

    todo = [] if cut_tx is not None else store.run_sources("spends")
    slab = budgeted_slab(len(todo) + 1)
    if slab_bytes is not None:
        slab = slab_bytes
    piece_slots = max(1, slab // SPENDER_REC)
    edges = heapq.merge(*[store.read(p, SPEND_REC, sha, slab)
                          for p, sha in todo])

    n_old = old_slots["records"] if old_slots is not None else 0
    old_slabs = (read_checked_slabs(store.path(old_slots["file"]),
                                    SPENDER_REC,
                                    old_slots["sha256"],
                                    piece_slots * SPENDER_REC,
                                    error=OutpointError)
                 if old_slots is not None else iter(()))
    extra = _read_extra(store, old_extra)

    gen = state["generation"] + 1
    slot_name = f"spender_of_g{gen:04d}.bin"
    extra_name = f"spend_extra_g{gen:04d}.bin"
    cut5 = None if cut_tx is None else cut_tx.to_bytes(ORD, "big")
    above = None if cut5 is None else AtOrAbove(cut5)

    def pieces():
        """(first ordinal, slots) for [0, n_out): the previous
        generation's slabs, cut at n_out, then zeros for the outputs it
        never had.

        The previous generation is walked to its END even on a rewind,
        where the tail is the part being cut, read and discarded: its
        digest is settled only when the reader runs past the last slab,
        and a walk that stopped at n_out would let a flipped byte ride
        into the new generation and be sealed there, the old file gone.
        A digest is a promise about the whole file or nothing."""
        base = 0
        for chunk in old_slabs:
            k = len(chunk) // SPENDER_REC
            if base < n_out:
                take = min(k, n_out - base)
                yield base, bytearray(chunk[:take * SPENDER_REC])
            base += k
        if base != n_old:
            raise OutpointError(
                f"{slot_name}: the previous generation holds {base:,} "
                f"slots, the state says {n_old:,} — corrupt state")
        while base < n_out:
            n = min(piece_slots, n_out - base)
            yield base, bytearray(n * SPENDER_REC)
            base += n

    iter_edges = struct.Struct(f"{ORD}s{ORD}s").iter_unpack
    head = next(edges, None)
    marked = n_extra = 0
    slot_sha, extra_sha = hashlib.sha256(), hashlib.sha256()
    with open(store.path(slot_name), "wb") as sf, \
            open(store.path(extra_name), "wb") as ef:
        ebuf = bytearray()
        for base, buf in pieces():
            n = len(buf) // SPENDER_REC

            def raise_out_of_order(ordinal):
                # The per-slot walk could never meet an edge below its
                # position and refused it at the end; written by position
                # it would land on a slot already settled. Refused here.
                raise OutpointError(
                    f"the spend runs name output ordinal {ordinal:,} "
                    "out of order — corrupt runs")

            def settle(i, new):
                """The old per-slot rule, for slot `i` of this piece."""
                nonlocal marked, n_extra
                o = i * SPENDER_REC
                v = bytes(buf[o:o + SPENDER_REC])
                o5 = (base + i).to_bytes(ORD, "big")
                if v == SLOT_MANY:
                    known = list(extra.get(o5, ()))
                elif v != SLOT_UNSPENT:
                    known = [v]
                else:
                    known = []
                known += new
                if cut5 is not None:
                    known = [s for s in known if s < cut5]
                known.sort()
                if not known:
                    buf[o:o + SPENDER_REC] = SLOT_UNSPENT
                elif len(known) == 1:
                    buf[o:o + SPENDER_REC] = known[0]
                else:
                    buf[o:o + SPENDER_REC] = SLOT_MANY
                    marked += 1
                    for s in known:
                        ebuf.extend(o5 + s)
                        n_extra += 1

            # The slots no edge names but that may still change: the
            # markers, and on a rewind every candidate at or above the
            # cut (a superset: settling one that stays is harmless).
            flags = all_ff_rows(buf, 0, SPENDER_REC, SPENDER_REC, n)
            if above is not None:
                flags = flags_or(flags, above.flags(buf, 0, SPENDER_REC, n))
            special = list(positions(flags))
            si, ns = 0, len(special)

            # This piece's edges, gathered first: one comparison and one
            # append each. (`head < end5` is `head[:ORD] < end5` without
            # the slice: a 10-byte record that starts with end5 is
            # greater than end5, and one that starts lower is lower.)
            # (A `for` over the stream with a record carried to the next
            # piece, not a `next()` per edge: on a rebuild there are
            # billions of edges, and the call was most of their cost.)
            end5 = (base + n).to_bytes(ORD, "big")
            batch = []
            if head is not None and head < end5:
                gather = batch.append
                gather(head)
                head = None
                for rec in edges:
                    if rec < end5:
                        gather(rec)
                    else:
                        head = rec
                        break
            m = len(batch)
            blob = b"".join(batch) if m else b""

            if m and not ns and adjacent_differ(
                    blob, 0, ORD, SPEND_REC, m) == m - 1:
                # The common case, and on a rebuild nearly every slot:
                # no marker, no cut, one edge per output. The rule's
                # answer for an unspent slot is its edge, written here
                # without the general walk; a slot already spent goes
                # through the rule (it becomes a marker).
                last = -1
                if base >= n_old:
                    # A piece the previous generation never had (all of
                    # them on a rebuild): every slot is unspent, so each
                    # edge IS its slot. Placed in a list and joined once,
                    # which is half the cost of writing into the slab.
                    slots = [SLOT_UNSPENT] * n
                    for o5, sp in iter_edges(blob):
                        i = int.from_bytes(o5, "big") - base
                        if i <= last:
                            raise_out_of_order(base + i)
                        last = i
                        slots[i] = sp
                    buf = b"".join(slots)     # only hashed and written
                    del slots
                else:
                    for o5, sp in iter_edges(blob):
                        i = int.from_bytes(o5, "big") - base
                        if i <= last:
                            raise_out_of_order(base + i)
                        last = i
                        o = i * SPENDER_REC
                        if buf[o:o + SPENDER_REC] == SLOT_UNSPENT:
                            buf[o:o + SPENDER_REC] = sp
                        else:
                            settle(i, [sp])
            else:
                k, floor = 0, 0
                while k < m:
                    o5 = batch[k][:ORD]
                    i = int.from_bytes(o5, "big") - base
                    if i < floor:
                        raise_out_of_order(base + i)
                    floor = i + 1
                    new = [batch[k][ORD:]]
                    k += 1
                    while k < m and batch[k][:ORD] == o5:
                        new.append(batch[k][ORD:])
                        k += 1
                    while si < ns and special[si] < i:
                        settle(special[si], [])
                        si += 1
                    if si < ns and special[si] == i:
                        si += 1
                    settle(i, new)
            while si < ns:
                settle(special[si], [])
                si += 1

            slot_sha.update(buf)
            sf.write(buf)
            if len(ebuf) >= IO_CHUNK:
                extra_sha.update(ebuf)
                ef.write(ebuf)
                ebuf.clear()
        extra_sha.update(ebuf)
        ef.write(ebuf)

    # An edge naming an output the index does not have is corruption,
    # not an anomaly to record: it would be a spend of something that
    # was never created.
    if head is not None:
        raise OutpointError(
            f"a spend names output ordinal "
            f"{int.from_bytes(head[:ORD], 'big'):,}, past the "
            f"{n_out:,} this index holds — corrupt runs")

    delete = []
    for logical, name in (("spender_of", slot_name),
                          ("spend_extra", extra_name)):
        old = state["files"].get(logical)
        if old is not None:
            delete.append(store.path(old["file"]))
    delete += [] if cut_tx is not None else store.run_paths("spends")

    state["files"]["spender_of"] = {
        "file": slot_name, "records": n_out,
        "sha256": slot_sha.hexdigest()}
    state["files"]["spend_extra"] = {
        "file": extra_name, "records": n_extra,
        "sha256": extra_sha.hexdigest()}
    if cut_tx is None:
        state["runs"] = [r for r in state["runs"]
                         if r["category"] != "spends"]
    state["generation"] = gen
    return marked, delete


# ---------------------------------------------------------------------------
# Phase 5: seal — audit, invariants, manifest
# ---------------------------------------------------------------------------

def _phase_seal(index_dir, state, graph_dir, clock):
    n_tx, n_out = state["n_tx"], state["n_out"]
    sizes = state["sizes"]
    # The arithmetic invariants: the positional files must agree with
    # the counters to the byte, or something lied.
    expect = {"blocks": state["last_height"] * BLOCK_REC,
              "txids": n_tx * TXID_REC,
              "tx_first_out": n_tx * TFO_REC,
              "outputs": n_out * OUT_REC}
    for name, want in expect.items():
        if sizes[name] != want:
            raise OutpointError(f"{name}.bin holds {sizes[name]} bytes "
                                f"but the counters expect {want}")

    files = {}
    ladder = None                # tx_first_out's, filled by the loop
    for name in POSITIONAL:
        path = _positional_path(index_dir, name)
        if os.path.getsize(path) != sizes[name]:
            raise OutpointError(f"{name}.bin changed size since the "
                                "last checkpoint")
        if name == "tx_first_out":
            # Its ladder is sampled during the audit read, by the same
            # function `verify` will use to rebuild it: one rule, one
            # implementation, so the two can never disagree.
            sha, ladder = sha_and_ladder(path, *LADDERS[name], OutpointError)
        else:
            sha = sha_file(path)
        files[name] = {"file": f"{name}.bin",
                       "records": sizes[name] // POSITIONAL[name],
                       "sha256": sha}

    # The ladder sampled above, written next to its file.
    lad_path = os.path.join(index_dir, "tx_first_out.lad")
    tmp = lad_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(ladder)
    durable_replace(tmp, lad_path)
    state["caches"]["tx_first_out"] = {
        "file": "tx_first_out.lad", "every": TFO_LADDER_EVERY,
        "sha256": hashlib.sha256(ladder).hexdigest()}

    # Merged and generated files: re-read against their recorded sha
    # (the audit).
    for name in list(MERGED) + list(GENERATED):
        entry = state["files"][name]
        path = os.path.join(index_dir,
                            checked_name(entry["file"], OutpointError))
        if sha_file(path) != entry["sha256"]:
            raise OutpointError(f"{entry['file']}: sha256 changed "
                                "since its fusion")
        files[name] = entry

    # The spend arithmetic, and it needs saying why it is shaped like
    # this. In v2 the check was "spends.bin holds as many records as the
    # join resolved": two roads to one number. With a DENSE array
    # "records" is the number of SLOTS, which is n_out — already known,
    # so comparing it would confirm nothing at all, the tautology this
    # format has to avoid. The count is therefore recomputed here from
    # the bytes on disk, independently of whatever the fusion counted.
    spender_path = os.path.join(
        index_dir, checked_name(files["spender_of"]["file"], OutpointError))
    real, marked = _count_slots(spender_path, n_out)
    resolved = state["n_spends"] - state["totals"]["unresolved_spends"]
    if real + files["spend_extra"]["records"] != resolved:
        raise OutpointError(
            f"spender_of.bin holds {real} single-spender slots and "
            f"spend_extra.bin {files['spend_extra']['records']} records, "
            f"but the scan emitted {resolved} resolvable inputs")
    # And the two files must agree with each other: a marker with no
    # records behind it, or records with no marker, is a half-broken
    # split representation and would otherwise be invisible.
    extra_path = os.path.join(
        index_dir, checked_name(files["spend_extra"]["file"], OutpointError))
    distinct = len({rec[:ORD] for rec in _read_fixed(
        extra_path, EXTRA_REC, files["spend_extra"]["sha256"])})
    if distinct != marked:
        raise OutpointError(
            f"spender_of.bin marks {marked} output(s) as having more "
            f"than one spender but spend_extra.bin names {distinct}: "
            "the two halves of the spend side disagree")
    state["totals"]["duplicate_spends"] = marked

    source_fp = None
    gpath = os.path.join(graph_dir, ge.MANIFEST_NAME)
    if os.path.exists(gpath):
        with open(gpath) as f:
            graph_manifest = json.load(f)
        # A seal from an earlier major is readable but cannot be a
        # parent: its fingerprint comes from a recipe this code does not
        # compute, so adopting it would put a number inside this
        # artifact's identity that nobody can rederive from these
        # formats. Silently taking it would be the worst outcome, since
        # the wrong ancestry would be sealed and published.
        if graph_manifest.get("format") != ge.FORMAT_TAG:
            raise OutpointError(
                f"the graph is sealed as {graph_manifest.get('format')}, "
                f"not {ge.FORMAT_TAG}: its fingerprint comes from a "
                "recipe this major does not compute and cannot be named "
                "as a parent. Re-seal the graph first with "
                "`manifest reseal <graph-dir>` (the bytes do not change).")
        sealed_to = graph_manifest["identity"]["coverage"]["to"]
        if sealed_to < state["last_height"]:
            # The graph grows after `fingerprint` without invalidating
            # its manifest; declaring that seal as the parent of an
            # index that reaches further is an ancestry claim the seal
            # cannot confirm, and `verify --graph` would confirm it by
            # string equality all the same.
            raise OutpointError(
                f"the graph is sealed through height {sealed_to:,} but "
                f"this index reaches {state['last_height']:,}: the seal "
                "does not cover what the index was built from — run "
                "`graph fingerprint` again, then `build` (the seal is "
                "the only phase left)")
        source_fp = graph_manifest.get("fingerprint")

    # The parent is DECLARED, not sealed: it says where this index came
    # from, not what it is, so it rides in `build`. Two indexes built from
    # the same chain to the same height are the same artifact and take the
    # same name, whether or not their builders had sealed their graph.
    identity = make_identity(
        FORMAT_TAG, 1, state["last_height"],
        ((name, files[name]["sha256"]) for name in FP_ORDER))
    fingerprint = identity_fingerprint(identity)

    manifest = seal_manifest(FORMAT_TAG, identity, {
            "producer": producer(),
            "seconds": clock.stamp(state),
            "wall": clock.wall(),
            "parent": (None if source_fp is None
                       else declared_parent(
                           ge.FORMAT_TAG, source_fp,
                           graph_manifest["identity"]["coverage"])),
            "last_block_hash": state["last_block_hash"],
            "transactions": n_tx,
            "outputs": n_out,
            # Still the number of EDGES, not of slots: the name keeps
            # its meaning across the format change, and `stats` keeps
            # printing the number a reader expects. Slots are n_out and
            # are already published as "outputs".
            "spends": real + files["spend_extra"]["records"],
            "totals": state["totals"],
            "files": files,
            "caches": state["caches"],
            "reconstruction": (
                "one pass over the graph's heights 1..H emits the positional "
                "files in ordinal order plus sorted resolver/spend runs; "
                "fuse resolver runs (equal txids: highest first_out wins, "
                "BIP30); merge-join raw spends against the resolver; fuse "
                "the rewritten spends; the identity is then sealed by the "
                "shared recipe in docs/contracts/Artifact.md"),
    })
    atomic_json(os.path.join(index_dir, MANIFEST_NAME), manifest)
    if source_fp is None:
        print("note: the source graph is not sealed, so this index records "
              "no parent and cannot attest its ancestry. Run `graph "
              "fingerprint` and re-run this build to give it one.",
              file=sys.stderr)
    return manifest


# ---------------------------------------------------------------------------
# build — driving the phases
# ---------------------------------------------------------------------------

def run_build(graph_dir, index_dir, end_height=None,
              flush_records=8_000_000, checkpoint_every=10_000,
              tolerate_unresolved=False):
    """Drive the five phases from wherever the state says we are.
    Safe to re-run after a crash (continues) and after the graph has
    grown (appends): both are the same code path."""
    warn_if_slow_ripemd160("this build")
    os.makedirs(index_dir, exist_ok=True)
    state = _load_state(index_dir, required=False)
    if state is None:
        state = _new_state()
        for name in POSITIONAL:
            open(_positional_path(index_dir, name), "ab").close()
    # One code path, two verbs: an index that was already sealed when
    # this command started is being APPENDED to, and the cost of adding
    # blocks is not the cost of building from nothing. The distinction
    # has to be taken here, before the phase below is flipped back to
    # `scan` and the two become indistinguishable.
    clock = WallClock("append" if state["phase"] == "sealed" else "build",
                      state)
    store = _store(index_dir, state, clock=clock)
    store.clean_orphans(keep=KEEP_TOP)
    store.truncate_appended([(f"{name}.bin", committed)
                             for name, committed
                             in state["sizes"].items()])
    if state["phase"] == "rewind":
        raise OutpointError(
            f"a rewind to height {state['rewind']['height']:,} was "
            "interrupted: finish it with `rewind` before building "
            "again, or this build would extend a half-cut index")
    if end_height is not None and end_height < state["last_height"]:
        # Not a build, and not a rewind either: the old code re-fused
        # every generation into identical bytes and sealed the OLD
        # coverage under a label from argv.
        raise OutpointError(
            f"the index already covers height {state['last_height']:,}, "
            f"above --end {end_height:,}: to shorten it use `rewind "
            f"--to-height {end_height}`, to grow it omit --end")
    if state["phase"] == "sealed":
        state["phase"] = "scan"          # append: scan decides if
                                         # anything new exists

    while state["phase"] != "sealed":
        phase = state["phase"]
        if phase == "scan":
            covered = _phase_scan(graph_dir, store, end_height,
                                  flush_records, checkpoint_every)
            if (state["last_height"] == covered
                    and "txid_index" in state["files"]
                    and not state["runs"]):
                # Append with nothing new: the sealed artifacts stand.
                state["phase"] = "sealed"
                store.write_state()
                print("nothing to do: index already covers height "
                      f"{covered:,}")
                return
            state["phase"] = "merge-txids"
            store.write_state()
        elif phase == "merge-txids":
            dup_log = []
            dups, delete = store.fuse("txid_index",
                                      MERGED["txid_index"],
                                      "txids", dedup="last",
                                      dup_log=dup_log)
            state["totals"]["overwritten_txids"] += dups
            # The colliding records themselves, kept verbatim: a rewind
            # must ask whether a duplicate straddles its cut, and with
            # the records in the state that question costs nothing
            # instead of a pass over txids.bin (see
            # _refuse_straddling_duplicate).
            state["totals"].setdefault("overwritten_txid_records", [])
            state["totals"]["overwritten_txid_records"] += [
                (d + k).hex() for d, k in dup_log]
            state["phase"] = "resolve"
            store.commit(delete)
            print(f"txid_index: {state['files']['txid_index']['records']:,} "
                  f"txids ({dups} duplicate overwritten — BIP30 expects "
                  "2 on the full chain)", file=sys.stderr)
        elif phase == "resolve":
            delete = _phase_resolve(store, flush_records,
                                    tolerate_unresolved)
            state["phase"] = "merge-spends"
            store.commit(delete)
        elif phase == "merge-spends":
            # The count is ASSIGNED, not accumulated: this pass rewrites
            # the whole spend side from the previous generation plus the
            # new runs, so the marked slots it counts are the artifact's
            # total. Adding to the old value would double-count every
            # anomaly that survived an append.
            marked, delete = _fuse_spender_of(store, state["n_out"])
            state["totals"]["duplicate_spends"] = marked
            state["phase"] = "seal"
            store.commit(delete)
            if marked:
                print(f"spender_of: {marked:,} output(s) with MORE THAN "
                      "ONE spender — recorded in spend_extra.bin and "
                      "counted; consensus expects 0", file=sys.stderr)
        elif phase == "seal":
            manifest = _phase_seal(index_dir, state, graph_dir, clock)
            state["phase"] = "sealed"
            store.write_state()
            _print_manifest(index_dir, manifest)
    return _load_manifest(index_dir)["fingerprint"]


def _cut_at(index_dir, height):
    """(transactions, outputs) through `height`, read from the index's
    own blocks.bin.

    A block record holds the ordinals its block STARTS at, so the
    record of height+1 is the count of everything before it, which is
    exactly the total through `height`. No manifest to keep, no
    counting: the artifact already knows where every height ends."""
    with open(_positional_path(index_dir, "blocks"), "rb") as f:
        f.seek(height * BLOCK_REC)
        rec = f.read(BLOCK_REC)
    if len(rec) != BLOCK_REC:
        raise OutpointError(f"blocks.bin has no record for height "
                            f"{height + 1}: the index does not reach "
                            "past the target")
    return (int.from_bytes(rec[:ORD], "big"),
            int.from_bytes(rec[ORD:2 * ORD], "big"))


def _txid_rewind_sift(n_out_cut):
    """The slab sift `GenStore.fuse` applies to the resolver in a rewind:
    a record whose first output is at or above the cut goes, every other
    one keeps its bytes.

    The rule is the per-record sift it replaced. The records above the
    cut are the few of the blocks taken away, scattered over the whole
    file because it is sorted by txid: they are found by columns
    (`columns.AtOrAbove`, a superset, each candidate compared whole) and
    a slab that holds none is written as it was read. The suite pins the
    two roads to the same bytes."""
    cut5 = n_out_cut.to_bytes(ORD, "big")
    above = AtOrAbove(cut5)

    def sift_slab(slab):
        n = len(slab) // RESOLVER_REC
        drops = [i for i in positions(above.flags(slab, 32, RESOLVER_REC, n))
                 if slab[i * RESOLVER_REC + 32:
                         i * RESOLVER_REC + 32 + ORD] >= cut5]
        if not drops:
            return slab
        view, parts, start = memoryview(slab), [], 0
        for i in drops:
            parts.append(view[start:i * RESOLVER_REC])
            start = (i + 1) * RESOLVER_REC
        parts.append(view[start:])
        out = b"".join(parts)
        del view, parts
        return out

    return sift_slab


def run_rewind(index_dir, graph_dir, to_height):
    """Take a sealed index back to a height it already covers, so that
    its bytes equal those of a build that had stopped there.

    Cheap where a rebuild is not, because REMOVING RECORDS FROM A
    SORTED FILE LEAVES IT SORTED: the positional files are truncated to
    the counts blocks.bin already holds, and the two merged files are
    re-fused through a sift that drops what lies above the cut. It is
    the ordinary fusion, so the ladder, the generation numbering and
    the crash-safe commit order are the same code that built them.

    The graph is read for one thing only — the hash of the block at the
    target height, which the index stores but cannot recompute."""
    state = _load_state(index_dir)
    if state["phase"] == "rewind":
        pass                       # a crashed rewind resumes below
    elif state["phase"] != "sealed":
        raise OutpointError(f"the index is in phase {state['phase']}, "
                            "not sealed: finish `build` before "
                            "rewinding it")
    clock = WallClock("rewind", state)
    store = _store(index_dir, state, clock=clock)
    store.clean_orphans(keep=KEEP_TOP)
    store.truncate_appended([(f"{name}.bin", committed)
                             for name, committed
                             in state["sizes"].items()])

    if state["phase"] != "rewind":
        _rewind_plan(index_dir, graph_dir, state, store, to_height)
    plan = state["rewind"]
    if to_height is not None and to_height != plan["height"]:
        raise OutpointError(
            f"a rewind to height {plan['height']:,} was interrupted "
            "and must be finished first: re-run with that height")
    n_tx_cut, n_out_cut = plan["n_tx"], plan["n_out"]

    # The resolver keeps an output ordinal, not a transaction's: a txid
    # is dropped when the outputs it created are above the cut.
    if "txid_index" not in plan["done"]:
        dups, delete = store.fuse(
            "txid_index", MERGED["txid_index"], "txids", dedup="last",
            sift_slab=_txid_rewind_sift(n_out_cut))
        state["totals"]["overwritten_txids"] = (
            n_tx_cut - state["files"]["txid_index"]["records"])
        plan["done"].append("txid_index")
        store.commit(delete)

    if "spends" not in plan["done"]:
        # The cut is `spender >= n_tx_cut`, NOT `>`: the surviving
        # transaction ordinals are 0..n_tx_cut-1, so n_tx_cut is already
        # past the cut. A `>` would leave a spender that does not exist
        # standing, and nothing downstream would see it — the ordinal is
        # valid in shape, merely false.
        #
        # THE MARKER TRAP, and it is why this is not a one-line sift.
        # SLOT_MANY is 2^40-1, so it satisfies `>= n_tx_cut` ALWAYS. The
        # rule applied literally would zero every marked slot, and a
        # duplicate spend would vanish in SILENCE during a rewind —
        # exactly the thing this layout exists to prevent, and silently,
        # because 0 is a legitimate value. `_fuse_spender_of` therefore
        # re-derives each marked slot from the survivors in the overflow
        # file: none left → 0, one left → that spender, two or more →
        # still marked.
        marked, delete = _fuse_spender_of(store, n_out_cut,
                                          cut_tx=n_tx_cut)
        state["totals"]["duplicate_spends"] = marked
        state["n_spends"] = (
            _count_slots(store.path(state["files"]["spender_of"]["file"]),
                         n_out_cut)[0]
            + state["files"]["spend_extra"]["records"])
        plan["done"].append("spends")
        store.commit(delete)

    if "positional" not in plan["done"]:
        cuts = (("blocks", plan["height"]),
                ("txids", n_tx_cut),
                ("tx_first_out", n_tx_cut),
                ("outputs", n_out_cut))
        for name, count in cuts:
            state["sizes"][name] = count * POSITIONAL[name]
        state["last_height"] = plan["height"]
        state["last_block_hash"] = plan["last_block_hash"]
        state["n_tx"], state["n_out"] = n_tx_cut, n_out_cut
        plan["done"].append("positional")
        # The state first, the truncations after — the store's own
        # rule, and here it is what makes this step killable: a crash
        # after the write leaves the files LONGER than the committed
        # sizes, which is the one direction truncate_appended heals on
        # the next load. The old order turned the same crash into a
        # false "tampered with or lost data" refusal.
        store.write_state()
        for name, count in cuts:
            with open(_positional_path(index_dir, name), "ab") as f:
                f.truncate(count * POSITIONAL[name])

    del state["rewind"]
    state["phase"] = "seal"
    store.write_state()
    manifest = _phase_seal(index_dir, state, graph_dir, clock)
    state["phase"] = "sealed"
    store.write_state()
    _print_manifest(index_dir, manifest)
    return manifest["fingerprint"]


def _refuse_straddling_duplicate(index_dir, state, n_tx_cut, n_out_cut,
                                 to_height):
    """The one hazard a sift cannot see, and the only place a rewind
    can be wrong instead of merely refused.

    The resolver keeps the LAST of two equal txids (the BIP30 rule), so
    the earlier record is already gone from the file. If the survivor
    lies above the cut, the sift drops it and the txid disappears —
    while a rebuild to that height would still hold the earlier
    instance. Counting cannot see it: the survivor is one record and it
    is legitimately dropped, so the totals come out right and the
    artifact comes out wrong.

    Asked only when the index says duplicates exist at all — which
    after BIP34 no chain produces any more, so on a modern range this
    costs nothing. When they do exist, the first road is the state
    itself: the fusion keeps the colliding records verbatim, each
    carrying its first_out, and a cut lands at a block boundary, so
    "instance below the cut" is exactly "first_out below the output
    cut" — the whole question costs a few hex decodes. The second road,
    for an index sealed before the collisions were kept, asks the
    txids themselves: the removed range held as sorted contiguous
    blobs (the bytes and nothing else, not a set of per-record
    objects, whose overhead once put a chain-scale rewind out of
    memory), a prefix bitmap in front, and one pass below the cut."""
    total = state["totals"]["overwritten_txids"]
    if not total:
        return

    def refuse(txid):
        raise OutpointError(
            f"txid {txid[::-1].hex()} appears both at or "
            f"below height {to_height:,} and above it: the "
            "resolver kept only the later instance (BIP30) and the "
            "earlier one cannot be brought back — rebuild instead")

    recorded = state["totals"].get("overwritten_txid_records") or []
    if len(recorded) == total:
        instances = {}
        for hx in recorded:
            raw = bytes.fromhex(hx)
            half = len(raw) // 2
            for rec in (raw[:half], raw[half:]):
                instances.setdefault(rec[:32], set()).add(
                    int.from_bytes(rec[32:32 + ORD], "big"))
        for txid, first_outs in instances.items():
            if min(first_outs) < n_out_cut <= max(first_outs):
                refuse(txid)
        return

    path = _positional_path(index_dir, "txids")
    blobs = []
    batch = []
    removed = 0
    for r in _read_fixed(path, TXID_REC, start_record=n_tx_cut):
        batch.append(bytes(r))
        removed += 1
        if len(batch) >= 8_000_000:
            batch.sort()
            blobs.append(b"".join(batch))
            batch.clear()
    if batch:
        batch.sort()
        blobs.append(b"".join(batch))
        batch.clear()
    if not removed:
        return
    # The bitmap is sized to the removed count (at ~1/16 occupancy) and
    # capped at 512 MB: a miss skips the bisects, and on a chain where
    # duplicates are two, essentially everything misses.
    bits = 1 << min(32, max(20, (removed * 16).bit_length()))
    mask = bits - 1
    bitmap = bytearray(bits // 8)
    for blob in blobs:
        for i in range(0, len(blob), TXID_REC):
            p = int.from_bytes(blob[i:i + 4], "big") & mask
            bitmap[p >> 3] |= 1 << (p & 7)
    for i, rec in enumerate(_read_fixed(path, TXID_REC)):
        if i >= n_tx_cut:
            break
        p = int.from_bytes(rec[:4], "big") & mask
        if not bitmap[p >> 3] & (1 << (p & 7)):
            continue
        key = bytes(rec)
        for blob in blobs:
            j = bisect_blob(blob, TXID_REC, key)
            if j >= 0 and blob[j * TXID_REC:(j + 1) * TXID_REC] == key:
                refuse(key)


def _rewind_plan(index_dir, graph_dir, state, store, to_height):
    """Check that this rewind is possible, then write it into the state
    before a single byte moves. Everything that can refuse refuses
    here, while the artifact is still whole."""
    if to_height is None:
        raise OutpointError("a rewind needs a target height")
    if not 1 <= to_height < state["last_height"]:
        raise OutpointError(
            f"target height {to_height:,} is not below the index's "
            f"{state['last_height']:,}: a rewind only ever removes")
    if state["totals"]["unresolved_spends"]:
        raise OutpointError(
            "this index tolerated unresolved spends: how many of them "
            "lay below the target is not recoverable from the files, "
            "so the count would become a lie — rebuild instead")

    # The graph handed to a rewind lends it one thing: the hash of the
    # block at the target, which ends up in the state and the manifest.
    # A graph of another chain would lend a false one and wedge the
    # next build. Where the graph still holds the watermark, the same
    # one-record check the append makes settles which chain it is.
    if ge._load_state(graph_dir)["last_height"] >= state["last_height"]:
        _verify_resume_point(graph_dir, state)
    else:
        print(f"  note: the graph stops below the index watermark "
              f"{state['last_height']:,}; the hash at height "
              f"{to_height:,} is taken from it unconfirmed",
              file=sys.stderr)

    n_tx_cut, n_out_cut = _cut_at(index_dir, to_height)

    _refuse_straddling_duplicate(index_dir, state, n_tx_cut, n_out_cut,
                                 to_height)

    for rec in ge.iter_blocks(graph_dir, from_height=to_height,
                              to_height=to_height):
        last_hash = rec["hash"][::-1].hex()
        break
    else:
        raise OutpointError(f"the graph has no block at height "
                            f"{to_height:,}")

    state["rewind"] = {"height": to_height, "n_tx": n_tx_cut,
                       "n_out": n_out_cut, "last_block_hash": last_hash,
                       "done": []}
    state["phase"] = "rewind"
    store.write_state()
    print(f"rewinding to height {to_height:,}: "
          f"{state['n_tx'] - n_tx_cut:,} transactions and "
          f"{state['n_out'] - n_out_cut:,} outputs go", file=sys.stderr)


def _load_manifest(index_dir, accept=(FORMAT_TAG,)):
    path = os.path.join(index_dir, MANIFEST_NAME)
    if not os.path.exists(path):
        raise OutpointError(f"no {MANIFEST_NAME} in {index_dir}: the "
                            "index is not sealed — run `build`")
    manifest = read_json(path, OutpointError)
    if manifest.get("format") not in accept:
        raise OutpointError(
            f"this index is sealed as {manifest.get('format')!r} and this "
            f"release reads {FORMAT_TAG!r} only: an index of an earlier "
            "format is read with the release that wrote it")
    return manifest


def _print_manifest(index_dir, manifest):
    build = manifest["build"]
    print(f"outpoint index sealed: heights "
          f"1..{manifest['identity']['coverage']['to']:,}")
    print(f"  transactions {build['transactions']:>16,}")
    print(f"  outputs      {build['outputs']:>16,}")
    print(f"  spends       {build['spends']:>16,}")
    t = build["totals"]
    print(f"  overwritten txids (BIP30): {t['overwritten_txids']}, "
          f"duplicate spends: {t['duplicate_spends']}, "
          f"unresolved: {t['unresolved_spends']}")
    total = sum(os.path.getsize(os.path.join(
                    index_dir, checked_name(e["file"], OutpointError)))
                for e in build["files"].values())
    print(f"  on disk      {total / 2**30:>13.2f} GiB "
          "(+ ladder caches)")
    parent = build.get("parent")
    if parent is None:
        print("  source graph: not sealed, so this index declares no parent")
    else:
        print(f"  source graph: {parent['fingerprint']}  (declared)")
    print(f"fingerprint: {manifest['fingerprint']}")


# ---------------------------------------------------------------------------
# Reading: the Index object (SortedFile, the shared search primitive, and
# bisect_blob live in recsort)
# ---------------------------------------------------------------------------

class Index:
    """Read side of a sealed index. This object is the module's reuse
    point: `lookup` below is one consumer, the address-history and
    co-spend backends of check_addresses.py will be the next ones —
    they all ask the same few questions, answered with at most one
    targeted bucket read each (ladders in RAM, blocks.bin in RAM)."""

    def __init__(self, index_dir):
        self.dir = index_dir
        self.manifest = _load_manifest(index_dir, accept=READ_TAGS)
        self.format = self.manifest["format"]
        self.build = self.manifest["build"]
        self._fd = {}
        self._ladders = {}
        self._sorted = {}
        self._extra_map = None
        # blocks.bin resident: three parallel u64 arrays, ~24 bytes per
        # thousand blocks — the price of answering every "which height
        # / what time" question without touching the disk.
        self.first_tx = array("q")
        self.first_out = array("q")
        self.times = array("q")
        # Read by columns: a step of Python per block, at every opening
        # of the index, was most of what a single question paid here.
        for slab in read_checked_slabs(
                _positional_path(index_dir, "blocks"), BLOCK_REC,
                self.build["files"]["blocks"]["sha256"],
                error=OutpointError):
            field_values(slab, 0, ORD, BLOCK_REC, self.first_tx)
            field_values(slab, ORD, ORD, BLOCK_REC, self.first_out)
            field_values(slab, 2 * ORD, 4, BLOCK_REC, self.times)
        self.n_tx = self.build["transactions"]
        self.n_out = self.build["outputs"]
        self.out_rec = OUT_REC
        self.watermark = self.manifest["identity"]["coverage"]["to"]

    # -- plumbing ----------------------------------------------------------

    def _fdesc(self, fname):
        if fname not in self._fd:
            self._fd[fname] = os.open(os.path.join(self.dir, fname),
                                      os.O_RDONLY)
        return self._fd[fname]

    def close(self):
        for fd in self._fd.values():
            os.close(fd)
        self._fd = {}
        for sf in self._sorted.values():
            sf.close()
        self._sorted = {}

    def _pread(self, fname, offset, length):
        data = os.pread(self._fdesc(fname), length, offset)
        if len(data) != length:
            raise OutpointError(f"{fname}: short read at {offset} — "
                                "truncated file")
        return data

    def _ladder(self, name):
        if name not in self._ladders:
            entry = self.build["caches"][name]
            ladder_path = os.path.join(
                self.dir, checked_name(entry["file"], OutpointError))
            with open(ladder_path, "rb") as f:
                blob = f.read()
            if hashlib.sha256(blob).hexdigest() != entry["sha256"]:
                raise OutpointError(f"{entry['file']}: corrupted ladder")
            self._ladders[name] = (blob, entry["every"])
        return self._ladders[name]

    def sorted_file(self, logical):
        """The SortedFile for one of the searchable artifacts, opened
        lazily with its ladder verified and resident."""
        if logical not in self._sorted:
            spec = MERGED[logical]
            self._sorted[logical] = SortedFile.open(
                self.dir, self.build["files"][logical],
                self.build["caches"][logical], spec, error=OutpointError)
        return self._sorted[logical]

    # -- the questions -----------------------------------------------------

    def resolve(self, txid):
        """txid (serialized order) → (first_out, n_out), or None if
        that txid never appeared in confirmed history up to the
        watermark."""
        hits = self.sorted_file("txid_index").find(txid)
        if not hits:
            return None
        r = hits[0]
        return (int.from_bytes(r[32:37], "big"),
                int.from_bytes(r[37:40], "big"))

    def output(self, out_ord):
        """output ordinal → (value_sats, lock hash160).

        The value width is read off the ARTIFACT, not off this module's
        constant: v2 stored satoshis as u64, v3 as u56, and the lock is
        the trailing 20 bytes either way. One expression covers both,
        which is cheaper than a branch and cannot drift apart."""
        rec = self._pread("outputs.bin", out_ord * self.out_rec,
                          self.out_rec)
        v = self.out_rec - 20
        return int.from_bytes(rec[0:v], "big"), rec[v:]

    def outputs_of_tx(self, tx_ord):
        """Every output a transaction created, in vout order, as
        (value_sats, lock): one positional read for the boundary, one
        for the records. The coinbase of height h is
        `outputs_of_tx(first_tx[h - 1])`, which is how a reader gets a
        block's reward without decoding a single script."""
        first = int.from_bytes(
            self._pread("tx_first_out.bin", tx_ord * TFO_REC, TFO_REC),
            "big")
        if tx_ord + 1 < self.n_tx:
            end = int.from_bytes(
                self._pread("tx_first_out.bin", (tx_ord + 1) * TFO_REC,
                            TFO_REC), "big")
        else:
            end = self.n_out
        blob = self._pread("outputs.bin", first * self.out_rec,
                           (end - first) * self.out_rec)
        v = self.out_rec - 20
        return [(int.from_bytes(blob[o:o + v], "big"),
                 blob[o + v:o + self.out_rec])
                for o in range(0, len(blob), self.out_rec)]

    def spenders(self, out_ord):
        """tx ordinals that spent this output: [] if unspent, one
        entry under consensus (more would echo a duplicate_spends
        anomaly, reported as found).

        One 5-byte slot read positionally. The third state is the
        point: a slot that says MANY carries no spender at all, so a
        reader cannot answer from the array alone and cannot silently
        answer wrongly either — it is sent to the overflow file, which
        is resident and, on any real chain, empty."""
        key = out_ord.to_bytes(ORD, "big")
        if not 0 <= out_ord < self.n_out:
            raise OutpointError(f"output ordinal {out_ord} is outside "
                                f"the {self.n_out:,} this index holds")
        slot = self._pread(self.build["files"]["spender_of"]["file"],
                           out_ord * SPENDER_REC, SPENDER_REC)
        if slot == SLOT_UNSPENT:
            return []
        if slot != SLOT_MANY:
            return [int.from_bytes(slot, "big")]
        found = self._extra().get(key)
        if not found:
            raise OutpointError(
                f"output ordinal {out_ord} is marked as having more "
                "than one spender but spend_extra.bin names none: this "
                "index's spend side is half-broken (run `verify`)")
        return [int.from_bytes(s, "big") for s in found]

    def _extra(self):
        """spend_extra.bin, resident, verified, loaded once. Expected
        empty, hence the cap: an untrusted artifact must not be able to
        make a reader hold an arbitrary file in memory."""
        if self._extra_map is None:
            entry = self.build["files"]["spend_extra"]
            if entry["records"] > EXTRA_MAX_RECORDS:
                raise OutpointError(
                    f"{entry['file']} holds {entry['records']:,} "
                    f"duplicate-spend records, over the "
                    f"{EXTRA_MAX_RECORDS:,} this reader will hold "
                    "resident: that index is corrupt, not merely "
                    "anomalous")
            self._extra_map = {}
            extra_path = os.path.join(
                self.dir, checked_name(entry["file"], OutpointError))
            for rec in _read_fixed(extra_path, EXTRA_REC, entry["sha256"]):
                self._extra_map.setdefault(rec[:ORD], []).append(rec[ORD:])
        return self._extra_map

    def txid_of(self, tx_ord):
        return self._pread("txids.bin", tx_ord * TXID_REC, TXID_REC)

    def tx_of_output(self, out_ord):
        """Which tx created output ordinal k: binary search by VALUE
        over tx_first_out.bin, narrowed to one bucket by its ladder —
        the positional file doubling as a sorted one."""
        blob, every = self._ladder("tx_first_out")
        key = out_ord.to_bytes(ORD, "big")
        i = max(bisect_blob(blob, TFO_REC, key), 0)
        start = i * every
        count = min(every, self.n_tx - start)
        bucket = self._pread("tx_first_out.bin", start * TFO_REC,
                             count * TFO_REC)
        lo, hi = 0, count                 # last entry <= out_ord
        while lo < hi:
            mid = (lo + hi) // 2
            if bucket[mid * TFO_REC:(mid + 1) * TFO_REC] <= key:
                lo = mid + 1
            else:
                hi = mid
        return start + lo - 1

    def outpoint_of(self, out_ord):
        """The (txid, vout, tx_ord) an output ordinal came from — the
        reverse walk the co-spend display needs."""
        tx_ord = self.tx_of_output(out_ord)
        first = int.from_bytes(
            self._pread("tx_first_out.bin", tx_ord * TFO_REC, TFO_REC),
            "big")
        return self.txid_of(tx_ord), out_ord - first, tx_ord

    def height_of_tx(self, tx_ord):
        return bisect.bisect_right(self.first_tx, tx_ord)

    def height_of_output(self, out_ord):
        return bisect.bisect_right(self.first_out, out_ord)

    def time_of_height(self, height):
        return self.times[height - 1]


# ---------------------------------------------------------------------------
# stats / verify / lookup
# ---------------------------------------------------------------------------

def run_stats(index_dir, out=sys.stdout):
    state = _load_state(index_dir, accept=READ_TAGS)
    print(f"phase: {state['phase']}   heights 1..{state['last_height']:,}",
          file=out)
    print(f"  transactions {state['n_tx']:>16,}", file=out)
    print(f"  outputs      {state['n_out']:>16,}", file=out)
    print(f"  inputs seen  {state['n_spends']:>16,}", file=out)
    for name, entry in sorted(state["files"].items()):
        print(f"  {entry['file']:<24} {entry['records']:>14,} records",
              file=out)
    if state["runs"]:
        print(f"  {len(state['runs'])} unfused runs", file=out)
    t = state["totals"]
    print(f"  overwritten txids: {t['overwritten_txids']}, duplicate "
          f"spends: {t['duplicate_spends']}, unresolved: "
          f"{t['unresolved_spends']}", file=out)
    if state["phase"] == "sealed":
        print("fingerprint: "
              f"{_load_manifest(index_dir, accept=READ_TAGS)['fingerprint']}",
              file=out)


def run_verify(index_dir, graph_dir=None):
    """Re-read every byte against the manifest: data files, ladders
    rebuilt from the files they index, and the fingerprint recomputed
    from what is actually on disk.

    With `--graph`, the PARENT gets its second road, exactly as
    `derived verify --index` gives one to the derivatives: the parent
    rides in `build` and is a declaration until the graph it names is
    handed over to confront it with. The coverage needs no help here
    (blocks.bin states it), and it is legitimate for it to stop below
    the graph's: `--end` builds a comparable prefix on purpose."""
    manifest = _load_manifest(index_dir, accept=READ_TAGS)
    parent_confirmed = None
    if graph_dir is not None:
        gpath = os.path.join(graph_dir, ge.MANIFEST_NAME)
        if not os.path.exists(gpath):
            raise OutpointError(
                "that graph is not sealed (no manifest): there is no "
                "fingerprint to confront the declared parent with")
        with open(gpath) as f:
            gmanifest = json.load(f)
        # The graph's manifest must first agree with itself: comparing
        # two stored fingerprint strings confirms nothing if the one in
        # the graph was left behind by an edit of its identity block.
        if gmanifest.get("format") != ge.FORMAT_TAG:
            raise OutpointError(
                f"the graph is sealed as {gmanifest.get('format')}, not "
                f"{ge.FORMAT_TAG}: no parent declared by this major can "
                "name it")
        if identity_fingerprint(gmanifest["identity"]) != \
                gmanifest["fingerprint"]:
            raise OutpointError(
                "the given graph's manifest does not match its own "
                "identity block: nothing can be confirmed against it "
                "(run `graph fingerprint` on it)")
        sealed_to = gmanifest["identity"]["coverage"]["to"]
        if sealed_to < manifest["identity"]["coverage"]["to"]:
            raise OutpointError(
                f"that graph is sealed through height {sealed_to:,}, "
                f"below this index's "
                f"{manifest['identity']['coverage']['to']:,}: a seal that "
                "stops short of the child cannot be its parent")
        parent = manifest["build"].get("parent")
        if parent is None or \
                parent["fingerprint"] != gmanifest["fingerprint"]:
            raise OutpointError(
                "that graph is not this index's parent (fingerprints "
                "differ)")
        parent_confirmed = True
    verify_sealed(
        index_dir, manifest, FORMAT_TAG, OutpointError,
        fp_order=FP_ORDER,
        coverage_from_data=lambda: (
            "exact",
            os.path.getsize(_positional_path(index_dir, "blocks")) // BLOCK_REC),
        ladder_hint=" (rebuildable: re-run build after deleting it)",
        ladders=LADDERS,
        trust_hint="--graph",
        parent_confirmed=parent_confirmed)


def _fmt_time(t):
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")


def run_lookup(index_dir, outpoints, out=sys.stdout):
    """The didactic window: one outpoint, its whole story — where the
    coin was born, what it is worth, under which lock, and whether
    history has already consumed it. Takes txids in DISPLAY order
    (what explorers show), reverses them at the door like everything
    else does."""
    idx = Index(index_dir)
    print(f"index covers heights 1..{idx.watermark:,}", file=out)
    try:
        for op in outpoints:
            try:
                txid_hex, vout_str = op.split(":")
                txid = bytes.fromhex(txid_hex)[::-1]
                vout = int(vout_str)
                if len(txid) != 32 or vout < 0:
                    raise ValueError
            except ValueError:
                print(f"{op}: not TXID:VOUT (64 hex chars, colon, "
                      "a number)", file=out)
                continue
            hit = idx.resolve(txid)
            if hit is None:
                print(f"{op}: txid NOT in confirmed history up to the "
                      "watermark", file=out)
                continue
            first_out, n_out = hit
            if vout >= n_out:
                print(f"{op}: tx exists but has only {n_out} outputs",
                      file=out)
                continue
            out_ord = first_out + vout
            value, lock = idx.output(out_ord)
            h = idx.height_of_output(out_ord)
            print(f"{op}", file=out)
            print(f"  created  height {h:,} "
                  f"({_fmt_time(idx.time_of_height(h))})", file=out)
            print(f"  value    {value / SAT:,.8f} BTC ({value:,} sat)",
                  file=out)
            print(f"  lock     hash160(scriptPubKey) {lock.hex()}",
                  file=out)
            spenders = idx.spenders(out_ord)
            if not spenders:
                print(f"  spent    no — UNSPENT as of height "
                      f"{idx.watermark:,}", file=out)
            for tx_ord in spenders:
                sh = idx.height_of_tx(tx_ord)
                print(f"  spent    height {sh:,} "
                      f"({_fmt_time(idx.time_of_height(sh))}) by "
                      f"{idx.txid_of(tx_ord)[::-1].hex()}", file=out)
    finally:
        idx.close()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def main(argv=None):
    p = argparse.ArgumentParser(
        description="Build and query the outpoint index (ordinal "
                    "coordinates over a graph-v2 archive): the one "
                    "expensive derivative behind address history, "
                    "fees and co-spends.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("build", help="drive the five build phases "
                                      "(resumable, appendable)")
    pb.add_argument("--graph", required=True,
                    help="a graph-v2 archive directory")
    pb.add_argument("--index", required=True,
                    help="the index directory to create or grow")
    pb.add_argument("--end", type=int,
                    help="last height to index (default: the graph's "
                         "watermark; a fixed height makes runs "
                         "comparable across machines)")
    pb.add_argument("--flush-records", type=int, default=8_000_000,
                    help="buffered run records before a flush "
                         "(memory knob)")
    pb.add_argument("--checkpoint-every", type=int, default=10_000,
                    help="blocks between checkpoints in the scan")
    pb.add_argument("--tolerate-unresolved", action="store_true",
                    help="count inputs whose prevout is missing "
                         "instead of failing (partial/synthetic "
                         "graphs ONLY — never for published numbers)")

    pr = sub.add_parser("rewind", help="take a sealed index back to a "
                                       "height it already covers")
    pr.add_argument("--index", required=True)
    pr.add_argument("--graph", required=True,
                    help="the graph this index was built from (read "
                         "for one block hash)")
    pr.add_argument("--to-height", type=int, required=True,
                    help="the height to come back to; the result holds "
                         "the same bytes as a build that stopped there")

    pt = sub.add_parser("stats", help="phase, watermark and counts "
                                      "(instant)")
    pt.add_argument("--index", **home.required("index"))

    pv = sub.add_parser("verify", help="re-read everything against "
                                       "the manifest (full audit)")
    pv.add_argument("--index", **home.required("index"))
    pv.add_argument("--graph",
                    help="the sealed graph this index declares as its "
                         "parent: confirms the ancestry instead of "
                         "taking it on trust")

    pl = sub.add_parser("lookup", help="TXID:VOUT → its whole story")
    pl.add_argument("--index", **home.required("index"))
    pl.add_argument("outpoints", nargs="+", metavar="TXID:VOUT",
                    help="txid in display order, colon, output number")

    args = p.parse_args(argv)
    try:
        if args.cmd == "build":
            run_build(args.graph, args.index, end_height=args.end,
                      flush_records=args.flush_records,
                      checkpoint_every=args.checkpoint_every,
                      tolerate_unresolved=args.tolerate_unresolved)
        elif args.cmd == "rewind":
            run_rewind(args.index, args.graph, args.to_height)
        elif args.cmd == "stats":
            run_stats(args.index)
        elif args.cmd == "verify":
            run_verify(args.index, graph_dir=args.graph)
        else:
            run_lookup(args.index, args.outpoints)
    except (OutpointError, ge.GraphError) as e:
        sys.exit(f"ERROR: {e}")


if __name__ == "__main__":
    main()
