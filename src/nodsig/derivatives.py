#!/usr/bin/env python3
"""
derivatives.py — the three spend-side DERIVATIVES of the outpoint
index: the payment history of a lock (Q3), the fee of every
transaction, and the co-spend reading (the common-input hint of Q2).
One build, one directory, one fingerprint — everything derived from
`outpoint-index-v3` alone, no node and no graph needed.

Why these three together: the design promise of the outpoint index
was that ONE expensive derivative unlocks three questions at once.
This module is that promise kept — and because the index already
speaks ordinal coordinates, each answer is a small projection of it,
built with streams and at most one external sort per side, and
readable afterwards with one targeted bucket read.

FROZEN FORMAT — outpoint-derived-v3
===================================
A derivatives directory holds three record files (all integers
big-endian, same rule and same reason as the index: byte order IS
numeric order, so sorting and searching never decode a field):

    history.bin    37 B, sorted by (lock, out_ord):
                       lock 20 | out_ord u40 | spender_tx u40 | value u56
                   One row per output EVER created: who received it
                   (the lock, hash160 of the full scriptPubKey), when
                   (the ordinal, which is chain time), whether and by
                   whom it was spent, and its value. History could be
                   kept as two event rows (a receive and a spend);
                   one row per output CARRIES both events — the reader
                   emits them — at half the records and with the spend
                   attached to its coin for free. Receive height =
                   height_of_output(out_ord); spend height =
                   height_of_tx(spender): both answered from RAM.
    tx_inputs.bin  10 B, sorted by (spender_tx, out_ord):
                       spender_tx u40 | out_ord u40
                   The spend side re-sorted by the SPENDER: every
                   transaction's inputs, adjacent. This is the
                   co-spend reader — outputs consumed together by one
                   transaction, the common-input hint — and the
                   inverse of the index's spender_of.bin.
    fees.bin        7 B per transaction, POSITIONAL by tx ordinal:
                       fee u56 (satoshis)
                   fee = sum of input values − sum of output values;
                   0 for a transaction with no inputs (a coinbase —
                   under consensus the only no-input case). The join
                   that is impossible without the index, now a
                   subtraction and an O(1) read.

UNSPENT sentinel: spender_tx = 0. Transaction ordinal 0 is the first
transaction of block 1 — a coinbase, which can never spend anything —
so 0 is unambiguous, and it SORTS BELOW every real spender: when an
append updates a row from unspent to spent, the spent row wins the
"keep the last of an equal key" rule by construction, the same
mechanism that settles BIP30 in the index. No special cases.

Size, measured against the 2026 chain (~1.3G tx, ~3.5G spends, ~3.7G
outputs): history ~141 GB, tx_inputs ~35 GB, fees ~10 GB ≈ 186 GB.
The value is stored in the history row on purpose (it is also in
outputs.bin): statistical scans over locks — balances, dormancy,
concentration — read one file sequentially instead of paying billions
of random lookups; +30 GB buys every future per-lock analysis.

Ladders (`.lad` sidecars, resident in RAM) give point queries one
~40 KB bucket read, as in the index; history's ladder samples the
20-byte lock, so one lock's whole story is one contiguous scan.

HONEST BOUNDARIES, stated once
==============================
- A lock is an identical scriptPubKey (its hash160): NOT a wallet
  (that is Q2's heuristic, and this module only provides its HINT —
  outputs co-spent by one transaction usually share an owner, with
  known exceptions: CoinJoin and collaborative spends break the
  assumption), and NOT a key under its other faces.
- Fees are in satoshis, absolute: fee RATES need transaction sizes,
  which graph-v2 deliberately excludes — a future derived scan, not a
  silent estimate here.
- The build REFUSES an index with unresolved spends (a tolerated,
  partial graph): fees and histories computed on holes would be
  numbers that look true. Publication-grade sources only.

BUILD = one sequential pass over the index + one sort per side
==============================================================
    scan           outputs.bin, spender_of.bin and tx_first_out.bin
                   are all ordinal-ordered, so ONE aligned pass zips
                   them (spender_of even shares the output's index):
                   each output meets its (at most one) spend in
                   lockstep, emits a history row and, if spent, a
                   spender-side record (spender | out | value, 17 B);
                   per-transaction output sums stream into a temp
                   file for the fee subtraction. Sorted runs flush at
                   checkpoints; the pass resumes from exact record
                   positions (they are all just counters).

                   The two sides resume DIFFERENTLY, and the asymmetry
                   is the format's, not an accident. Outputs and
                   transactions are append-only in the index — an
                   ordinal is theirs forever — so their cursors mean
                   the same thing across generations. spender_of.bin
                   is positional too and its slots never move — and
                   that is exactly the trap, because the obvious
                   conclusion ("so the cursor can be kept") is wrong:
                   a new block spending an OLD output mutates a slot
                   BELOW the cursor. Each cycle therefore re-reads
                   spender_of.bin whole and keeps the edges whose
                   SPENDER is one of its own transactions: an exact
                   partition (an old transaction cannot gain inputs),
                   at the cost of one sequential pass per append.
                   Under v2 the reason was different (the file was
                   re-sorted at every fusion); the reason changed, the
                   rule did not.
    merge-history  fuse history runs → history.bin (+ ladder), the
                   same generation-committed fusion the index uses.
    merge-inputs   fuse spender runs: the stream arrives grouped by
                   spender, so tx_inputs.bin, the fee of every new
                   transaction (group sum − its output sum, read in
                   step from the temp) and fees.bin are all written in
                   the same single walk. Appends in place; committed
                   sizes make a crash truncate-and-redo, like the
                   index's positional files.
    seal           re-read everything (sha256, the audit), check the
                   arithmetic: one history row per output, one
                   tx_inputs row per spend, fees for every tx, and
                   the cross-file identity Σ(spent values in
                   history.bin) == Σ(input values consumed by the fee
                   computation) — two roads to the same satoshis.
                   Then manifest + canonical fingerprint.

`build` drives the phases from state.json, is safe to re-run after a
crash, and APPENDS when the source index has grown: new outputs add
rows, spends of OLD outputs become update rows (same key, spent
spender, value fetched back from the index) that win the dedup, and
fees/tx_inputs only ever extend — appending derivatives equals
rebuilding them, byte for byte. Growing with the chain is therefore a
cadence choice, not a design problem: the practical cost of a sync is
the fusion (the sorted files are rewritten), so frequent syncs would
batch runs and fuse periodically — that mechanism lives with the
scan-side tools, not here.

Ancestry: the manifest records the SOURCE INDEX fingerprint
(which itself records the graph's): graph → index → derivatives, each
sealed artifact naming its parent. Same chain + same height ⇒ same
three files and the same fingerprint on anyone's machine.

Subcommands:
    build     drive the phases (resumable, appendable)
    rewind    back to the height the index now covers, into the same
              bytes a build that stopped there would have written
    stats     phase and counts (instant)
    verify    re-read everything against the manifest (full audit)
    history   one lock's whole story: events in time order + balance
    fee       TXID → its fee (or "coinbase")
    cospends  TXID or TXID:VOUT → what was spent together, with locks
    supply    the issuance identity checked on every block, and the
              fee / subsidy / coinbase series per epoch
    timeline  one pass over history.bin: balance bands per checkpoint,
              and outputs/sats/age weights per (creation, spend) window

Standard library only; the shared machinery is one implementation each:
record I/O and the slab budget in recio, the run writer and the
ladder-backed SortedFile in recsort, the fingerprint and the verify audit
in artifact, the append-and-fuse store (runs, merged generations, the
crash-safe commit order) in genstore, and the Index reader in
outpoint_index — from which this module now borrows nothing private.
"""

import argparse
import hashlib
import heapq
import json
import os
import struct
import sys
import time
from bisect import bisect_right
from datetime import datetime, timezone

from nodsig import outpoint_index as oi
from nodsig import home
from nodsig.artifact import (WallClock, declared_parent,
                             identity_fingerprint, make_identity, producer,
                             seal_manifest, sha_and_ladder, verify_sealed)
from nodsig.genstore import GenStore, new_state_fields
from nodsig.outpoint_index import ORD, OutpointError
from nodsig.hashing import hash160
from nodsig.columns import (AtOrAbove, adjacent_differ, field_sum,
                            flags_and, mask_of, nonzero_rows, positions)
from nodsig.recio import (IO_CHUNK, atomic_json, budgeted_slab, checked_name,
                          read_json, sha_file,
                          durable_replace, read_checked_slabs, read_fixed,
                          read_slabs)
from nodsig.recsort import SortedFile
from nodsig.reuse_scan import SAT

FORMAT_TAG = "outpoint-derived-v3"

# Sealed derivatives this code can READ. v2 is the same three files in
# the same order, with satoshis as u64 instead of u56, so the widths are
# carried on the reader and `verify_sealed` can take the pair directly —
# unlike the index, where a file was replaced and the file LIST changed.
# Builders stay strict: extending a v2 artifact would fuse 38-byte rows
# into a 37-byte file, which is not a format question but a corruption.
# One format per major, read and written: derivatives of an earlier
# format are read with the release that wrote them (the CHANGELOG names
# it). The tuple stays so every read path says, at its call site, that
# it reads.
READ_TAGS = (FORMAT_TAG,)
STATE_NAME = "state.json"
MANIFEST_NAME = "manifest.json"
RUNS_DIR = "runs"

# Satoshi fields follow the index: u56, not u64 (see the comment on
# VALUE_REC there — a consensus bound carrying a layout, declared, with
# a loud refusal at every write site instead of a quiet truncation).
VAL = oi.VALUE_REC
HIST_VAL = 20 + ORD + ORD            # where the value starts in a row

HIST_REC = 20 + ORD + ORD + VAL      # lock | out_ord | spender | value
HIST_KEY = 20                        # searched by lock…
HIST_DEDUP = 25                      # …deduplicated by (lock, out_ord)
HIST_EVERY = 1024                    # ~40 KB bucket
SPRUN_REC = ORD + ORD + VAL          # spender | out_ord | value (runs)
TXIN_REC = ORD + ORD                 # spender | out_ord (final)
TXIN_EVERY = 4096                    # ~40 KB bucket
FEE_REC = VAL

UNSPENT = bytes(ORD)                 # spender 0 = tx 0 = a coinbase

FP_ORDER = ("history", "tx_inputs", "fees")

# Every ladder these derivatives carry, logical name → (record width,
# key length, sampling step): what `verify` needs to rebuild each one
# from the file it indexes instead of taking the seal's word for it.
# fees.bin is read positionally and has none.
LADDERS = {"history": (HIST_REC, HIST_KEY, HIST_EVERY),
           "tx_inputs": (TXIN_REC, ORD, TXIN_EVERY)}

PHASES = ("scan", "merge-history", "merge-inputs", "seal", "sealed")


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def _new_state():
    return {
        "format": FORMAT_TAG,
        "phase": "scan",
        # Cursors into the source index, all plain record counts: the
        # whole resume story is "reopen the streams here".
        "out_pos": 0,
        "spend_pos": 0,
        "tx_pos": 0,
        "out_sums_base": None,       # first tx of the open cycle
        "out_sums_records": 0,
        "source_fingerprint": None,  # binds an OPEN cycle to its index
        "run_seq": 0,
        # runs / files / caches / generation: the store's four keys.
        **new_state_fields(),
        "totals": {"updated_rows": 0, "total_fees_sats": 0,
                   "input_sats": 0},
    }


def _store(derived_dir, state, clock=None):
    """These derivatives' append-and-fuse store. Same machinery as the
    index's, a different directory and a different projection: history
    rows are searched by lock but deduplicated on (lock, ordinal), so
    `fuse` gets HIST_KEY and HIST_DEDUP separately."""
    return GenStore(derived_dir, state, label="derived",
                    error=OutpointError, runs_dir=RUNS_DIR,
                    state_name=STATE_NAME, clock=clock)


def _load_state(derived_dir, required=True, accept=(FORMAT_TAG,)):
    path = os.path.join(derived_dir, STATE_NAME)
    if not os.path.exists(path):
        if required:
            raise OutpointError(f"no {STATE_NAME} in {derived_dir}: "
                                "run `build` first")
        return None
    state = read_json(path, OutpointError)
    found = state.get("format")
    if found not in accept:
        raise OutpointError(
            f"these derivatives are {found!r} and this release reads "
            f"{FORMAT_TAG!r} only: derivatives of an earlier format are "
            "read with the release that wrote them, or rebuilt with "
            "`derived build`")
    return state


def _load_manifest(derived_dir, accept=(FORMAT_TAG,)):
    path = os.path.join(derived_dir, MANIFEST_NAME)
    if not os.path.exists(path):
        raise OutpointError(f"no {MANIFEST_NAME} in {derived_dir}: "
                            "the derivatives are not sealed — run "
                            "`build`")
    manifest = read_json(path, OutpointError)
    if manifest.get("format") not in accept:
        raise OutpointError(
            f"these derivatives are sealed as {manifest.get('format')!r} and "
            f"this release reads {FORMAT_TAG!r} only: derivatives of an "
            "earlier format are read with the release that wrote them")
    return manifest


def _appended_sizes(state):
    """tx_inputs.bin, fees.bin and the out_sums temp grow in place, so
    the store must cut whatever sits past their committed size. Their
    record counts live in different corners of the state, which is why
    the list is built here and not there."""
    return [("tx_inputs.bin",
             state["files"].get("tx_inputs", {}).get("records", 0)
             * TXIN_REC),
            ("fees.bin",
             state["files"].get("fees", {}).get("records", 0)
             * FEE_REC),
            ("out_sums.tmp.bin", state["out_sums_records"] * 8)]


# ---------------------------------------------------------------------------
# Phase 1: scan — the aligned pass over the index
# ---------------------------------------------------------------------------

def _index_stream(index, logical, rec, start):
    """One of the index's files as a record stream, sha-verified when
    read whole; a resumed (offset) stream cannot be — the derivative
    seal is the audit that closes that honesty gap."""
    entry = index.build["files"][logical]
    path = os.path.join(index.dir,
                        checked_name(entry["file"], OutpointError))
    return read_fixed(path, rec,
                      expect_sha=entry["sha256"] if start == 0 else None,
                      start_record=start, error=OutpointError)


def _owned_slots(index, start, cycle_base5, slab_bytes=IO_CHUNK):
    """The slots of spender_of.bin from `start` on that a scan cycle
    must stop at, as (ordinal, slot), then (slot count, None) once.

    A cycle owns the edges whose SPENDER is one of its own transactions
    (at or above `cycle_base5`); the marker of an output with more than
    one spender is all 0xFF, so it is always among them, and the caller
    refuses it where it stands. Every other slot is stepped over.

    The stepping over was a loop of Python per slot: on the 2026 chain,
    3.8 billion slots re-read to find the ~1.1 million edges of one day
    (241 s of an append; 25 s for a prototype of this road, measured on
    the same file). Here a
    slab is judged by columns: non-zero AND possibly at or above the
    cycle's first transaction (`columns.AtOrAbove`, a superset), and
    only those candidates are compared whole. The order, the cursor and
    the refusal are the per-slot loop's, which the suite pins.

    The digest is checked when the walk starts at 0, after the last
    slab and before the end is reported: a resumed (offset) walk cannot
    be, and the derivative seal is the audit that closes that gap."""
    entry = index.build["files"]["spender_of"]
    path = os.path.join(index.dir,
                        checked_name(entry["file"], OutpointError))
    rec = oi.SPENDER_REC
    above = AtOrAbove(cycle_base5)
    pos = start
    for slab in read_checked_slabs(
            path, rec, entry["sha256"] if start == 0 else None,
            slab_bytes, start_record=start, error=OutpointError):
        n = len(slab) // rec
        flags = flags_and(nonzero_rows(slab, 0, rec, rec, n),
                          above.flags(slab, 0, rec, n))
        for i in positions(flags):
            o = i * rec
            slot = slab[o:o + rec]
            if slot >= cycle_base5:
                yield pos + i, slot
        pos += n
    yield pos, None


class _ForwardOutputs:
    """A sliding window over the index's outputs.bin, for an ASCENDING
    stream of ordinals.

    The append path asks for the (value, lock) of every OLD output its
    new blocks spend, in the order the spend walk yields them — which is
    ascending, because spender_of.bin is indexed by it. One
    positioned read per ordinal pays a network round-trip for 28 bytes,
    up to hundreds of millions of times per append; a window slid only
    forward turns a dense update stream into one sequential pass over
    the file and a sparse one into far fewer, far larger reads."""

    WINDOW = 4 * 2**20

    def __init__(self, index):
        self.f = open(oi._positional_path(index.dir, "outputs"), "rb")
        self.base = 0
        self.buf = b""

    def close(self):
        self.f.close()

    def fetch(self, out_ord):
        """→ (value_sats, lock). `out_ord` must not decrease between
        calls; the window only ever moves forward."""
        off = out_ord * oi.OUT_REC
        if not (self.base <= off
                and off + oi.OUT_REC <= self.base + len(self.buf)):
            self.f.seek(off)
            self.buf = self.f.read(self.WINDOW)
            self.base = off
            if len(self.buf) < oi.OUT_REC:
                raise OutpointError(
                    f"outputs.bin: short read at ordinal {out_ord}")
        i = off - self.base
        rec = self.buf[i:i + oi.OUT_REC]
        return (int.from_bytes(rec[0:oi.VALUE_REC], "big"),
                rec[oi.VALUE_REC:])


def _phase_scan(index, store, flush_records, checkpoint_every):
    derived_dir, state = store.dir, store.state
    man = index.build
    n_out_t, n_tx_t = man["outputs"], man["transactions"]
    n_sp_t = man["spends"]
    out_pos, spend_pos = state["out_pos"], state["spend_pos"]
    tx_pos = state["tx_pos"]
    if out_pos > n_out_t or spend_pos > n_out_t or tx_pos > n_tx_t:
        raise OutpointError("state cursors are past the index: this "
                            "is not the index the build started on")
    # Whether the index has grown is read on the APPEND-ONLY files: an
    # output and a transaction keep their ordinal forever, so these two
    # cursors mean the same thing across generations. The spend cursor
    # does not (see below) and must not be asked.
    if out_pos == n_out_t and tx_pos == n_tx_t:
        return False                       # nothing new to scan

    store.make_runs_dir()
    if state["out_sums_base"] is None:
        # A NEW CYCLE OPENS. outputs.bin and tx_first_out.bin only ever
        # grow at the tail, so their cursors survive an index append
        # untouched. The SLOT CURSOR does not, and the reason is not
        # the one v2 had. spender_of.bin is positional and its slots
        # never move, so it is tempting to keep the cursor across an
        # append — and wrong: a new block almost always spends outputs
        # older than the newest one, and each such spend MUTATES A SLOT
        # BELOW THE CURSOR. The cycle therefore re-reads
        # spender_of.bin from the start and keeps the edges whose SPENDER
        # is one of its own transactions. That is an exact partition of
        # the file: every edge belongs to the cycle that scanned its
        # spender, an old transaction can never gain an input, and a
        # transaction's inputs never change.
        state["out_sums_base"] = tx_pos
        spend_pos = state["spend_pos"] = 0

    outs = _index_stream(index, "outputs", oi.OUT_REC, out_pos)
    cycle_base5 = state["out_sums_base"].to_bytes(ORD, "big")
    slots = _owned_slots(index, spend_pos, cycle_base5)
    tfo = _index_stream(index, "tx_first_out", oi.TFO_REC, tx_pos)

    # Checkpoints sit on transaction boundaries, so the resumed tx's
    # first output must be exactly where the output cursor stands.
    first = next(tfo, None)
    if first is None or int.from_bytes(first, "big") != out_pos:
        raise OutpointError("scan cursors do not sit on a tx boundary "
                            "— state does not match the index")
    nb = next(tfo, None)
    boundary = int.from_bytes(nb, "big") if nb is not None else n_out_t

    hist_buf, sprun_buf = [], []
    osums_buf = bytearray()
    cur_sum = 0
    last_cp_out = out_pos
    last_cp_time = time.monotonic()
    checkpoint_due = False

    def next_spend():
        """The next edge THIS cycle owns, as (output | spender), from
        the slot cursor on.

        The cursor is now simply an OUTPUT ORDINAL: spender_of.bin has
        one slot per output, in output order, so the position and the
        key are the same number and the old bookkeeping (a cursor that
        counted stepped-over records because it was a position in a
        file that got re-sorted) is gone with the file it described.
        Slots owned by an earlier cycle are still stepped over, and the
        record returned is the one buffered next and never one already
        digested, so a checkpoint resumes exactly here.

        The marker is refused, not represented: an output with more
        than one spender is an anomaly the INDEX records and counts,
        and derivatives are built on publication-grade sources only
        (INVARIANTS). This is the same refusal the v2 code made when it
        saw two rows with one key — the same rule, at the same layer,
        reading a different shape."""
        nonlocal spend_pos
        got = next(slots, None)
        if got is None:
            return None
        spend_pos, slot = got           # stepped over: unspent, or an
        if slot is None:                # earlier cycle's; None = the end
            return None
        if slot == oi.SLOT_MANY:
            raise OutpointError(
                f"output ordinal {spend_pos} has MORE THAN ONE "
                "spender: this index records a duplicate_spends "
                "anomaly, and derivatives computed over one would "
                "be numbers that look true. Fix the source, do not "
                "derive from it")
        return spend_pos.to_bytes(ORD, "big") + slot

    def flush_run(cat, records):
        state["run_seq"] += 1
        name = f"run_{state['run_seq']:06d}_{cat}.bin"
        store.write_run(name, cat, records)

    def checkpoint():
        nonlocal last_cp_out, last_cp_time
        if hist_buf:
            flush_run("history", hist_buf)
            hist_buf.clear()
        if sprun_buf:
            flush_run("spends", sprun_buf)
            sprun_buf.clear()
        if osums_buf:
            with open(os.path.join(derived_dir, "out_sums.tmp.bin"),
                      "ab") as f:
                f.write(osums_buf)
                os.fsync(f.fileno())
            state["out_sums_records"] += len(osums_buf) // 8
            osums_buf.clear()
        state["out_pos"], state["spend_pos"] = out_pos, spend_pos
        state["tx_pos"] = tx_pos
        store.write_state()
        # The rate of THIS interval: outputs since the last checkpoint
        # over the time since the last checkpoint. Dividing an interval
        # numerator by the time since the phase began (which is what a
        # never-reset `started` gives) understates the rate by orders
        # of magnitude as the run goes on.
        now = time.monotonic()
        rate = (out_pos - last_cp_out) / max(now - last_cp_time, 1e-9)
        print(f"scan @ output {out_pos:>13,}/{n_out_t:,} "
              f"| {rate:,.0f} out/s", file=sys.stderr)
        last_cp_out, last_cp_time = out_pos, now

    old_outputs = _ForwardOutputs(index)

    def emit_update(sp_rec):
        """A NEW spend of an output from a previous cycle: re-emit its
        row with the spender set. Same key, and the spent row sorts
        above the old unspent one (spender 0), so the fusion's
        keep-last quietly replaces it — append equals rebuild."""
        nonlocal spend_pos
        so = int.from_bytes(sp_rec[:ORD], "big")
        value, lock = old_outputs.fetch(so)
        hist_buf.append(lock + sp_rec[:ORD] + sp_rec[ORD:2 * ORD]
                        + value.to_bytes(VAL, "big"))
        sprun_buf.append(sp_rec[ORD:2 * ORD] + sp_rec[:ORD]
                         + value.to_bytes(VAL, "big"))
        spend_pos += 1

    spend_rec = next_spend()
    for out_rec in outs:
        while out_pos == boundary:        # crossed into the next tx
            osums_buf += cur_sum.to_bytes(8, "big")
            cur_sum = 0
            tx_pos += 1
            nb = next(tfo, None)
            boundary = (int.from_bytes(nb, "big") if nb is not None
                        else n_out_t)
            if checkpoint_due:            # boundaries are safe points
                checkpoint()
                checkpoint_due = False
        # One conversion per output: the two loop conditions and the
        # row below all want the same five bytes, and this loop runs
        # once per output of the chain.
        out5 = out_pos.to_bytes(ORD, "big")
        while spend_rec is not None and spend_rec[:ORD] < out5:
            emit_update(spend_rec)
            spend_rec = next_spend()
        spender = UNSPENT
        # One slot per output, so at most one edge can name this
        # ordinal: the "spent twice" case cannot reach here any more,
        # because the shape cannot express it. It is caught upstream by
        # next_spend, on the marker, which is where the index put it.
        if spend_rec is not None and spend_rec[:ORD] == out5:
            spender = spend_rec[ORD:2 * ORD]
            spend_pos += 1
            spend_rec = next_spend()
        value = out_rec[:oi.VALUE_REC]
        lock = out_rec[oi.VALUE_REC:]
        hist_buf.append(lock + out5 + spender + value)
        if spender != UNSPENT:
            sprun_buf.append(spender + out5 + value)
        cur_sum += int.from_bytes(value, "big")
        out_pos += 1
        if (len(hist_buf) + len(sprun_buf) >= flush_records
                or out_pos - last_cp_out >= checkpoint_every):
            checkpoint_due = True

    # Trailing spends can only be updates of old outputs (an append
    # whose new blocks spend more than they create cannot happen —
    # every block has a coinbase — but the drain is still written). A
    # slot past the watermark is no longer possible to express: the
    # file has exactly n_out slots, and the length check below is what
    # says so.
    while spend_rec is not None:
        emit_update(spend_rec)
        spend_rec = next_spend()

    osums_buf += cur_sum.to_bytes(8, "big")    # the last open tx
    tx_pos += 1
    if tx_pos != n_tx_t or next(tfo, None) is not None:
        raise OutpointError("transaction walk did not end on the "
                            "index totals — corrupt index")
    # The cycle walked spender_of.bin to its last SLOT: the cursor is a
    # file position, so this closes the partition — every edge was
    # either kept by this cycle or recognised as an earlier one's. The
    # total is now the output count, because the file holds one slot
    # per output and not one record per edge.
    if spend_pos != n_out_t:
        raise OutpointError(
            f"the spend walk stopped at slot {spend_pos} of "
            f"{n_out_t} — corrupt index")
    old_outputs.close()
    checkpoint()
    return True


# ---------------------------------------------------------------------------
# Phase 3: merge-inputs — tx_inputs, fees and the fee arithmetic
# ---------------------------------------------------------------------------

def _phase_merge_inputs(store):
    derived_dir, state = store.dir, store.state
    base = state["out_sums_base"]
    if base is None:
        raise OutpointError("no open cycle: scan must run first")
    end_tx = base + state["out_sums_records"]

    todo = store.run_sources("spends")
    slab = budgeted_slab(max(len(todo), 1))
    stream = heapq.merge(*[store.read(p, SPRUN_REC, sha, slab)
                           for p, sha in todo])

    txin_prev = state["files"].get(
        "tx_inputs", {"file": "tx_inputs.bin", "records": 0})
    fees_prev = state["files"].get(
        "fees", {"file": "fees.bin", "records": 0})
    if fees_prev["records"] != base:
        raise OutpointError("fees.bin does not end where this cycle "
                            "begins — state corrupted")

    txin_buf, fee_buf = bytearray(), bytearray()
    txin_records = 0
    input_sats = 0
    fee_sats = 0
    t = base
    base5 = base.to_bytes(ORD, "big")
    end5 = end_tx.to_bytes(ORD, "big")

    with open(os.path.join(derived_dir, "out_sums.tmp.bin"), "rb") as \
            osums, \
            open(os.path.join(derived_dir, "tx_inputs.bin"), "ab") as \
            txin_f, \
            open(os.path.join(derived_dir, "fees.bin"), "ab") as fee_f:

        def out_sum_next():
            data = osums.read(8)
            if len(data) != 8:
                raise OutpointError("out_sums temp shorter than the "
                                    "transaction walk — corrupt state")
            return int.from_bytes(data, "big")

        def fee_row(fee):
            nonlocal t, fee_sats
            if fee > oi.MAX_VALUE:
                raise OutpointError(
                    f"a fee of {fee} satoshis is past the "
                    f"{oi.MAX_VALUE} a u56 field holds — more than the "
                    "whole supply, so the source is not consensus data")
            fee_buf.extend(fee.to_bytes(VAL, "big"))
            fee_sats += fee
            t += 1
            if len(fee_buf) >= IO_CHUNK:
                fee_f.write(fee_buf)
                fee_buf.clear()

        cur, in_sum, prev10 = None, 0, None
        for rec in stream:
            sp5 = rec[:ORD]
            if not base5 <= sp5 < end5:
                raise OutpointError(
                    "a spender outside this cycle's transactions — an "
                    "old tx cannot gain inputs, this is corruption")
            if sp5 != cur:
                if cur is not None:
                    fee = in_sum - out_sum_next()
                    if fee < 0:
                        raise OutpointError(
                            f"negative fee at tx ordinal {t}: inputs "
                            "worth less than outputs — corrupt data")
                    fee_row(fee)
                while t < int.from_bytes(sp5, "big"):
                    out_sum_next()          # keep the temp in step
                    fee_row(0)              # no inputs: a coinbase
                cur, in_sum = sp5, 0
            if rec[:TXIN_REC] == prev10:
                raise OutpointError("duplicate (spender, output) edge "
                                    "— corrupt runs")
            prev10 = rec[:TXIN_REC]
            txin_buf.extend(rec[:TXIN_REC])
            txin_records += 1
            in_sum += int.from_bytes(rec[ORD + ORD:], "big")
            input_sats += int.from_bytes(rec[ORD + ORD:], "big")
            if len(txin_buf) >= IO_CHUNK:
                txin_f.write(txin_buf)
                txin_buf.clear()
        if cur is not None:
            fee = in_sum - out_sum_next()
            if fee < 0:
                raise OutpointError(f"negative fee at tx ordinal {t}")
            fee_row(fee)
        while t < end_tx:
            out_sum_next()
            fee_row(0)
        txin_f.write(txin_buf)
        fee_f.write(fee_buf)
        # Positional files grow in place and the state names their
        # sizes: on disk before the state is, or a power loss leaves a
        # state longer than its files ("the file lost data").
        for f in (txin_f, fee_f):
            f.flush()
            os.fsync(f.fileno())

    delete = store.drop_runs("spends")
    state["files"]["tx_inputs"] = {
        "file": "tx_inputs.bin",
        "records": txin_prev["records"] + txin_records}
    state["files"]["fees"] = {"file": "fees.bin", "records": end_tx}
    state["totals"]["input_sats"] += input_sats
    state["totals"]["total_fees_sats"] += fee_sats
    return delete


# ---------------------------------------------------------------------------
# Phase 4: seal — audit, invariants, manifest
# ---------------------------------------------------------------------------

def _blocks_prefix(index, n_blocks):
    """The first `n_blocks` records of the index's blocks table, by
    digest: 14 bytes a height, read once at a seal and once at the
    next append. A strict extension of the parent keeps them; a rebuild
    below the derivatives' cursors does not, whatever its counts."""
    entry = index.manifest["build"]["files"]["blocks"]
    path = os.path.join(index.dir, checked_name(entry["file"], OutpointError))
    want = n_blocks * oi.BLOCK_REC
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        got = f.read(want)
    digest.update(got)
    return {"n_blocks": n_blocks,
            "sha256": digest.hexdigest() if len(got) == want else None}


# The seal reads history in slabs of about a million rows: the size the
# column road was measured with, and a few tens of MB resident.
HIST_SEAL_SLAB = (1 << 20) * HIST_REC


def _history_totals(path, expect_sha, slab_bytes=HIST_SEAL_SLAB):
    """(distinct locks, spent rows, spent satoshis) of a history file,
    its sha256 checked on the way.

    Asked of COLUMNS, slab by slab (`columns.py`): a row is spent when
    the OR of its five spender bytes is not zero; the spent satoshis are
    the value columns masked by that and summed by bit planes; a lock
    begins wherever a row's 20 lock bytes differ from the row before it
    (each column XOR-ed with itself one row down), plus the first row of
    a slab when it differs from the last row of the previous one. The
    loop it replaced read every row (3.8 billion on the 2026 chain, 620
    to 690 s of a seal; 310 s for a prototype of this road, measured on
    the same file); the
    three numbers are the loop's, which the suite pins on random rows
    with locks running across slab boundaries."""
    locks = spent_rows = spent_sats = 0
    prev_lock = None
    for slab in read_checked_slabs(path, HIST_REC, expect_sha, slab_bytes,
                                   error=OutpointError):
        n = len(slab) // HIST_REC
        spent = nonzero_rows(slab, HIST_DEDUP, ORD, HIST_REC, n)
        spent_rows += spent.count(1)
        spent_sats += field_sum(slab, HIST_VAL, VAL, HIST_REC, n,
                                mask_of(spent))
        locks += adjacent_differ(slab, 0, HIST_KEY, HIST_REC, n)
        if slab[:HIST_KEY] != prev_lock:
            locks += 1
        last = (n - 1) * HIST_REC
        prev_lock = slab[last:last + HIST_KEY]
    return locks, spent_rows, spent_sats


def _fee_total(path, slab_bytes=IO_CHUNK):
    """(sha256 object, sum) of fees.bin: hashed once per slab, and the
    7-byte fees summed by columns rather than one by one (97 s of a seal
    on the 2026 chain; 22 s for a prototype of this road, measured on
    the same file)."""
    digest, total = hashlib.sha256(), 0
    for slab in read_slabs(path, FEE_REC, slab_bytes, error=OutpointError):
        digest.update(slab)
        total += field_sum(slab, 0, FEE_REC, FEE_REC, len(slab) // FEE_REC)
    return digest, total


def _phase_seal(store, index):
    derived_dir, state = store.dir, store.state
    man = index.manifest
    ibuild = index.build
    files = {}

    # history: sha audit + the per-lock statistics in the same read.
    entry = state["files"]["history"]
    if entry["records"] != ibuild["outputs"]:
        raise OutpointError(
            f"history.bin holds {entry['records']} rows but the index "
            f"has {ibuild['outputs']} outputs: exactly one row per output "
            "is the format's first invariant")
    locks, spent_rows, spent_sats = _history_totals(
        store.path(entry["file"]), entry["sha256"])
    files["history"] = dict(entry)

    # The cross-file identity: the satoshis history says were spent
    # must equal the satoshis the fee arithmetic consumed — two
    # independent walks meeting on one number.
    if spent_sats != state["totals"]["input_sats"]:
        raise OutpointError(
            f"history says {spent_sats} sats were spent but the fee "
            f"walk consumed {state['totals']['input_sats']} — the two "
            "roads MUST meet; do not use this build")
    if spent_rows != ibuild["spends"]:
        raise OutpointError("spent-row count does not match the "
                            "index's spend count")

    # tx_inputs: sha + ladder sampled in the same audit read.
    entry = state["files"]["tx_inputs"]
    if entry["records"] != ibuild["spends"]:
        raise OutpointError("tx_inputs.bin does not hold one row per "
                            "spend")
    # Hashed by slab and sampled by record in one read, by the same
    # function `verify` will use to rebuild this ladder: one rule, one
    # implementation, so the two can never disagree.
    sha, ladder = sha_and_ladder(store.path(entry["file"]),
                                 *LADDERS["tx_inputs"], OutpointError)
    files["tx_inputs"] = dict(entry, sha256=sha)
    lad_path = os.path.join(derived_dir, "tx_inputs.lad")
    tmp = lad_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(ladder)
    durable_replace(tmp, lad_path)
    state["caches"]["tx_inputs"] = {
        "file": "tx_inputs.lad", "every": TXIN_EVERY,
        "sha256": hashlib.sha256(ladder).hexdigest()}

    # fees: sha + the totals must re-add to the committed number.
    entry = state["files"]["fees"]
    if entry["records"] != ibuild["transactions"]:
        raise OutpointError("fees.bin does not hold one row per "
                            "transaction")
    digest, fee_sum = _fee_total(store.path(entry["file"]))
    if fee_sum != state["totals"]["total_fees_sats"]:
        raise OutpointError("fees.bin does not re-add to the committed "
                            "fee total")
    files["fees"] = dict(entry, sha256=digest.hexdigest())

    identity = make_identity(
        FORMAT_TAG, 1, man["identity"]["coverage"]["to"],
        ((name, files[name]["sha256"]) for name in FP_ORDER))

    manifest = seal_manifest(FORMAT_TAG, identity, {
            "producer": producer(),
            "seconds": store.clock.stamp(state),
            "wall": store.clock.wall(),
            "parent": declared_parent(oi.FORMAT_TAG, man["fingerprint"],
                                      man["identity"]["coverage"]),
            "transactions": ibuild["transactions"],
            "outputs": ibuild["outputs"],
            "spends": ibuild["spends"],
            "totals": {
                "total_fees_sats": state["totals"]["total_fees_sats"],
                "input_sats": state["totals"]["input_sats"],
                "spent_outputs": spent_rows,
                "unspent_outputs": ibuild["outputs"] - spent_rows,
                "distinct_locks": locks,
                "updated_rows": state["totals"]["updated_rows"],
            },
            "files": files,
            "caches": state["caches"],
            "reconstruction": (
                "zip outputs.bin+spender_of.bin+tx_first_out.bin of the source "
                "index in ordinal order; one history row per output "
                "(spender 0 = unspent, appends re-emit spent rows and "
                "keep-last wins); spender-side records fused by (spender, "
                "out_ord) give tx_inputs and, against the per-tx output "
                "sums, fees; the identity is then sealed by the shared "
                "recipe in docs/contracts/Artifact.md"),
    })
    atomic_json(os.path.join(derived_dir, MANIFEST_NAME), manifest)

    # The state first, the deletion after — the store's own rule. The
    # old order removed the tmp with the zeroed counter only in memory,
    # so a kill before the caller's write_state left a state claiming
    # bytes of a file that was gone, and the next load refused it as
    # corruption.
    state["out_sums_records"] = 0
    state["out_sums_base"] = None
    state["source_fingerprint"] = None      # the cycle is closed
    # What the next append must extend: the parent's blocks table, by
    # digest, so an index rebuilt below these cursors (a reorg handled
    # by `index rewind` + `build` without `derived rewind`) is refused
    # instead of sealed with rows it no longer implies.
    state["parent_prefix"] = _blocks_prefix(index, index.watermark)
    store.write_state()
    tmp_path = os.path.join(derived_dir, "out_sums.tmp.bin")
    if os.path.exists(tmp_path):
        os.remove(tmp_path)
    return manifest


# ---------------------------------------------------------------------------
# build — driving the phases
# ---------------------------------------------------------------------------

def run_build(index_dir, derived_dir, flush_records=8_000_000,
              checkpoint_every=5_000_000):
    """Drive the four phases from wherever the state says we are.
    Re-run after a crash (continues) or after the index has grown
    (appends): same code path, same bytes as a rebuild."""
    index = oi.Index(index_dir)
    try:
        # The reader accepts a v2 index, on purpose: the published
        # artifacts must stay readable. A BUILD is a different promise.
        # This walk needs the spend side laid out per output, which a v2
        # index does not have, and there is no honest way to fake it —
        # so the refusal is stated here, where the source is named,
        # rather than as a KeyError three frames down on a file that
        # simply is not there.
        if index.format != oi.FORMAT_TAG:
            raise OutpointError(
                f"that index is {index.format} and this tool builds "
                f"derivatives from {oi.FORMAT_TAG}: its spend side is a "
                "sorted (output, spender) file, not one slot per "
                "output. Rebuild the index with this version, or read "
                "the old pair with the version that wrote it")
        if index.build["totals"]["unresolved_spends"]:
            raise OutpointError(
                "the source index tolerates unresolved spends: fees "
                "and histories built on holes would be plausible lies "
                "— derivatives require a strict index")
        os.makedirs(derived_dir, exist_ok=True)
        state = _load_state(derived_dir, required=False)
        if state is None:
            state = _new_state()
        # Sealed already means this run is an APPEND, and the phase is
        # about to be reset to make the two paths one: read the verb off
        # it while the difference is still visible.
        clock = WallClock(
            "append" if state["phase"] == "sealed" else "build", state)
        store = _store(derived_dir, state, clock=clock)
        store.clean_orphans()
        store.truncate_appended(_appended_sizes(state))
        if state["phase"] == "rewind":
            raise OutpointError(
                f"a rewind to height {state['rewind']['height']:,} was "
                "interrupted: finish it with `rewind` before building "
                "again, or this build would extend half-cut files")
        if state["phase"] == "sealed":
            prefix = state.get("parent_prefix")
            if prefix is not None and \
                    _blocks_prefix(index, prefix["n_blocks"]) != prefix:
                raise OutpointError(
                    "the index changed below the derivatives' coverage "
                    f"(its first {prefix['n_blocks']:,} blocks are not "
                    "the ones these derivatives were sealed on): a "
                    "reorg or a rebuild — run `derived rewind` first, "
                    "or build into a fresh directory")
            state["phase"] = "scan"
        if state["source_fingerprint"] is None:
            state["source_fingerprint"] = index.manifest["fingerprint"]
        elif (state["source_fingerprint"]
              != index.manifest["fingerprint"]):
            raise OutpointError(
                "the index changed while a derivatives build was open "
                "— finish that build against its original index, or "
                "start a fresh directory")

        while state["phase"] != "sealed":
            phase = state["phase"]
            if phase == "scan":
                grew = _phase_scan(index, store, flush_records,
                                   checkpoint_every)
                if not grew and "history" in state["files"] \
                        and not state["runs"]:
                    declared = _load_manifest(derived_dir)["build"]
                    if declared["parent"]["fingerprint"] != \
                            index.manifest["fingerprint"]:
                        raise OutpointError(
                            "the index has the same counts as the one "
                            "these derivatives were sealed on but a "
                            "different fingerprint: not the same index "
                            "— run `derived rewind`, or build into a "
                            "fresh directory")
                    state["phase"] = "sealed"
                    state["source_fingerprint"] = None
                    store.write_state()
                    print("nothing to do: derivatives already cover "
                          f"the index at height "
                          f"{index.watermark:,}")
                    return
                state["phase"] = "merge-history"
                store.write_state()
            elif phase == "merge-history":
                dups, delete = store.fuse(
                    "history", (HIST_REC, HIST_KEY, HIST_EVERY),
                    "history", dedup="last", dedup_len=HIST_DEDUP)
                state["totals"]["updated_rows"] += dups
                state["phase"] = "merge-inputs"
                store.commit(delete)
                print(f"history: "
                      f"{state['files']['history']['records']:,} rows "
                      f"({dups:,} updated by this append)",
                      file=sys.stderr)
            elif phase == "merge-inputs":
                delete = _phase_merge_inputs(store)
                state["phase"] = "seal"
                store.commit(delete)
            elif phase == "seal":
                manifest = _phase_seal(store, index)
                state["phase"] = "sealed"
                store.write_state()
                _print_manifest(manifest)
        return _load_manifest(derived_dir)["fingerprint"]
    finally:
        index.close()


def _fee_tail_sum(path, start_tx, slab_bytes=IO_CHUNK):
    """The satoshis of the fees from transaction `start_tx` to the end
    of fees.bin: what a rewind takes off the committed total.

    Read in whole-record slabs (`read_slabs`). The tail used to be read
    in fixed 8 MiB pieces, which 7-byte records do not divide: from the
    second piece on every record was split across two reads and summed
    as two wrong numbers, so a rewind that dropped more than 8 MiB of
    fees committed a total its own seal then refused. `slab_bytes` is
    there for the tests, which make the slab smaller than the tail."""
    dropped = 0
    for slab in read_slabs(path, FEE_REC, slab_bytes=slab_bytes,
                           start_record=start_tx, error=OutpointError):
        for i in range(0, len(slab), FEE_REC):
            dropped += int.from_bytes(slab[i:i + FEE_REC], "big")
    return dropped


def _history_rewind_sift(n_out_cut, n_tx_cut):
    """(sift_slab, spent) for the rewind of history: the slab sift
    `GenStore.fuse` applies, and a one-item list that holds, once the
    fusion is over, the satoshis of the surviving spent rows.

    The rule is the per-row sift it replaced: a row whose OUTPUT is at
    or above the cut goes (the output is not there yet); a row whose
    SPENDER is at or above the cut goes back to UNSPENT, its value and
    its key unchanged; the spent satoshis are summed on what survives.
    Here the few rows either test can name are found by columns
    (`columns.AtOrAbove`, a superset, each candidate compared whole),
    the slab is copied only when a spender is put back, and the sum is
    taken by columns on the slab as it will be written. On the 2026
    chain the per-row sift was 1,589 s of a rewind; a prototype of this
    road took 421 s on the same file. The suite pins the two roads to
    the same bytes."""
    out_cut = n_out_cut.to_bytes(ORD, "big")
    tx_cut = n_tx_cut.to_bytes(ORD, "big")
    above_out, above_tx = AtOrAbove(out_cut), AtOrAbove(tx_cut)
    spent = [0]

    def sift_slab(slab):
        n = len(slab) // HIST_REC
        resets = [i for i in positions(above_tx.flags(slab, HIST_DEDUP,
                                                      HIST_REC, n))
                  if slab[i * HIST_REC + HIST_DEDUP:
                          i * HIST_REC + HIST_VAL] >= tx_cut]
        if resets:
            # A dropped row may be reset too: it is not written anyway.
            slab = bytearray(slab)
            for i in resets:
                o = i * HIST_REC + HIST_DEDUP
                slab[o:o + ORD] = UNSPENT
        drops = [i for i in positions(above_out.flags(slab, HIST_KEY,
                                                      HIST_REC, n))
                 if slab[i * HIST_REC + HIST_KEY:
                         i * HIST_REC + HIST_DEDUP] >= out_cut]
        if drops:
            view, parts, start = memoryview(slab), [], 0
            for i in drops:
                parts.append(view[start:i * HIST_REC])
                start = (i + 1) * HIST_REC
            parts.append(view[start:])
            slab = b"".join(parts)
            del view, parts
            n -= len(drops)
        if n:
            spent[0] += field_sum(slab, HIST_VAL, VAL, HIST_REC, n,
                                  mask_of(nonzero_rows(slab, HIST_DEDUP,
                                                       ORD, HIST_REC, n)))
        return slab

    return sift_slab, spent


def run_rewind(index_dir, derived_dir):
    """Take sealed derivatives back to the height their index now
    covers, so that their bytes equal those of a build that had
    stopped there.

    There is no height argument on purpose: the derivatives have never
    chosen their own coverage, they follow the index. Rewind the index
    first (`index rewind`), then this brings its three files back to
    meet it — the same order in which a build extends them.

    history is the only file with something to undo rather than drop: a
    row whose spender lies above the cut was spent by a transaction
    that, at the target height, had not happened yet. Its five spender
    bytes go back to UNSPENT and its value stays where it is, which
    changes neither its key nor its place in the order."""
    index = oi.Index(index_dir)
    try:
        state = _load_state(derived_dir)
        if state["phase"] not in ("sealed", "rewind"):
            raise OutpointError(
                f"the derivatives are in phase {state['phase']}, not "
                "sealed: finish `build` before rewinding them")
        store = _store(derived_dir, state, clock=WallClock("rewind", state))
        store.clean_orphans()
        store.truncate_appended(_appended_sizes(state))
        man = index.manifest
        if state["phase"] != "rewind":
            _rewind_plan_derived(derived_dir, state, store, man)
        plan = state["rewind"]
        n_out_cut, n_tx_cut = plan["outputs"], plan["transactions"]
        n_sp_cut = plan["spends"]

        if "history" not in plan["done"]:
            sift_slab, spent = _history_rewind_sift(n_out_cut, n_tx_cut)
            dups, delete = store.fuse(
                "history", (HIST_REC, HIST_KEY, HIST_EVERY), "history",
                dedup="last", dedup_len=HIST_DEDUP, sift_slab=sift_slab)
            # The satoshis the fee walk must agree with at seal, counted
            # on the rows that survive: the identity is recomputed, not
            # carried over from a coverage that no longer exists.
            state["totals"]["input_sats"] = spent[0]
            plan["done"].append("history")
            store.commit(delete)

        if "positional" not in plan["done"]:
            # The dropped fee tail is read BEFORE anything moves: it is
            # a few records against re-reading the whole surviving file,
            # and the seal repeats the full re-add anyway, so the one
            # independent road is kept where it was.
            dropped = _fee_tail_sum(store.path("fees.bin"), n_tx_cut)
            state["totals"]["total_fees_sats"] -= dropped
            for name, _rec, count in (("tx_inputs", TXIN_REC, n_sp_cut),
                                      ("fees", FEE_REC, n_tx_cut)):
                state["files"][name] = dict(state["files"][name],
                                            records=count)
            state["out_pos"], state["tx_pos"] = n_out_cut, n_tx_cut
            state["spend_pos"] = n_sp_cut
            state["out_sums_base"] = None
            state["out_sums_records"] = 0
            plan["done"].append("positional")
            # The state first, the truncations after: a kill in between
            # leaves the files LONGER than the committed sizes, which is
            # the direction truncate_appended heals on the next load.
            # The old order (truncate, then commit) turned the same kill
            # into a false "tampered with or lost data" refusal.
            store.write_state()
            for name, rec, count in (("tx_inputs", TXIN_REC, n_sp_cut),
                                     ("fees", FEE_REC, n_tx_cut)):
                with open(store.path(f"{name}.bin"), "ab") as f:
                    f.truncate(count * rec)

        del state["rewind"]
        state["phase"] = "seal"
        state["source_fingerprint"] = man["fingerprint"]
        store.write_state()
        manifest = _phase_seal(store, index)
        state["phase"] = "sealed"
        store.write_state()
        _print_manifest(manifest)
        return manifest["fingerprint"]
    finally:
        index.close()


def _rewind_plan_derived(derived_dir, state, store, man):
    """Refuse before moving a byte, then write the target into the
    state so a crash resumes instead of guessing."""
    ibuild = man["build"]
    index_height = man["identity"]["coverage"]["to"]
    if ibuild["totals"]["unresolved_spends"]:
        raise OutpointError(
            "the source index tolerates unresolved spends: derivatives "
            "over holes would be plausible lies")
    covered = _load_manifest(derived_dir)["identity"]["coverage"]["to"]
    if index_height >= covered:
        raise OutpointError(
            f"the index covers height {index_height:,} "
            f"and the derivatives {covered:,}: a rewind only ever "
            "removes, so rewind the index first, then these")
    if state["files"]["fees"]["records"] < ibuild["transactions"]:
        raise OutpointError(
            "the derivatives hold fewer transactions than the index: "
            "these two were never built together")
    state["rewind"] = {"height": index_height,
                       "outputs": ibuild["outputs"],
                       "transactions": ibuild["transactions"],
                       "spends": ibuild["spends"], "done": []}
    state["phase"] = "rewind"
    store.write_state()
    print(f"rewinding derivatives to height "
          f"{index_height:,}: "
          f"{state['files']['history']['records'] - ibuild['outputs']:,} "
          "history rows go", file=sys.stderr)


def _print_manifest(manifest):
    b = manifest["build"]
    t = b["totals"]
    print(f"derivatives sealed: heights "
          f"1..{manifest['identity']['coverage']['to']:,}")
    print(f"  history rows  {b['outputs']:>16,} "
          f"({t['spent_outputs']:,} spent, "
          f"{t['unspent_outputs']:,} unspent)")
    print(f"  distinct locks{t['distinct_locks']:>16,}")
    print(f"  tx inputs     {b['spends']:>16,}")
    print(f"  fees          {b['transactions']:>16,} txs, "
          f"{t['total_fees_sats'] / SAT:,.8f} BTC total")
    print(f"  source index: {manifest['build']['parent']['fingerprint']}"
          "  (declared)")
    print(f"fingerprint: {manifest['fingerprint']}")


# ---------------------------------------------------------------------------
# Reading: the Derived object (CLI here, address-check backends next)
# ---------------------------------------------------------------------------

class Derived:
    """Read side of sealed derivatives, bound to the Index they came
    from — the binding is CHECKED (fingerprints must match), because a
    history read against a different index would mix coordinate
    systems and answer nonsense with confidence."""

    def __init__(self, derived_dir, index):
        self.dir = derived_dir
        self.index = index
        self.manifest = _load_manifest(derived_dir, accept=READ_TAGS)
        self.format = self.manifest["format"]
        self.build = self.manifest["build"]
        self.val = VAL
        self.hist_rec = HIST_REC
        self.fee_rec = FEE_REC
        parent = self.manifest["build"].get("parent")
        if (parent is None
                or parent["fingerprint"] != index.manifest["fingerprint"]):
            raise OutpointError(
                "these derivatives were built on a different index "
                "(fingerprints differ): append/rebuild them first")
        self._sorted = {}
        self._fees_fd = None

    def _sorted_file(self, name, rec, key_len):
        if name not in self._sorted:
            self._sorted[name] = SortedFile.open(
                self.dir, self.build["files"][name],
                self.build["caches"][name],
                (rec, key_len, LADDERS[name][2]), error=OutpointError)
        return self._sorted[name]

    def close(self):
        for sf in self._sorted.values():
            sf.close()
        self._sorted = {}
        if self._fees_fd is not None:
            os.close(self._fees_fd)
            self._fees_fd = None

    # -- the questions -----------------------------------------------------

    def rows(self, lock):
        """One lock's history rows, streamed in ordinal (= time)
        order: (out_ord, spender_tx | None, value_sats)."""
        sf = self._sorted_file("history", self.hist_rec, HIST_KEY)
        for rec in sf.scan(lock):
            spender = rec[25:30]
            yield (int.from_bytes(rec[20:25], "big"),
                   None if spender == UNSPENT
                   else int.from_bytes(spender, "big"),
                   int.from_bytes(rec[HIST_VAL:], "big"))

    def balance(self, lock):
        """(unspent outputs, satoshis) — the offline balance, no node
        asked."""
        n = sats = 0
        for _out, spender, value in self.rows(lock):
            if spender is None:
                n += 1
                sats += value
        return n, sats

    def fee(self, tx_ord):
        if self._fees_fd is None:
            self._fees_fd = os.open(
                os.path.join(self.dir, "fees.bin"), os.O_RDONLY)
        data = os.pread(self._fees_fd, self.fee_rec,
                        tx_ord * self.fee_rec)
        if len(data) != self.fee_rec:
            raise OutpointError("fees.bin: short read")
        return int.from_bytes(data, "big")

    def inputs_of(self, tx_ord):
        """The output ordinals a transaction consumed — [] for a
        coinbase."""
        sf = self._sorted_file("tx_inputs", TXIN_REC, ORD)
        return [int.from_bytes(r[ORD:], "big")
                for r in sf.scan(tx_ord.to_bytes(ORD, "big"))]


# ---------------------------------------------------------------------------
# stats / verify
# ---------------------------------------------------------------------------

def run_stats(derived_dir, out=sys.stdout):
    state = _load_state(derived_dir, accept=READ_TAGS)
    print(f"phase: {state['phase']}   cursors: "
          f"{state['out_pos']:,} outputs, {state['spend_pos']:,} "
          f"spends, {state['tx_pos']:,} txs", file=out)
    for name, entry in sorted(state["files"].items()):
        print(f"  {entry['file']:<22} {entry['records']:>14,} records",
              file=out)
    if state["runs"]:
        print(f"  {len(state['runs'])} unfused runs", file=out)
    t = state["totals"]
    print(f"  fees total {t['total_fees_sats']:,} sats, updated rows "
          f"{t['updated_rows']:,}", file=out)
    if state["phase"] == "sealed":
        print("fingerprint: "
              f"{_load_manifest(derived_dir, accept=READ_TAGS)['fingerprint']}",
              file=out)


def run_verify(derived_dir, index_dir=None):
    """Re-read every byte against the manifest: data files, ladders
    rebuilt from the files they index, and the fingerprint recomputed
    from what is actually on disk.

    With `--index`, two things get their second road at once. The
    coverage: these files hold ordinals, not heights, so nothing in them
    states the watermark, but the parent index writes one blocks.bin
    record per height. And the PARENT itself, which rides in `build` and
    is therefore a declaration until an index is handed over to confront
    it with. Without the flag the audit says both were taken on trust,
    and points at the flag that would settle them."""
    manifest = _load_manifest(derived_dir, accept=READ_TAGS)
    coverage = None
    if index_dir is not None:
        imanifest = oi._load_manifest(index_dir, accept=oi.READ_TAGS)
        # The parent's manifest must first agree with itself: comparing
        # two stored fingerprint strings confirms nothing if the one in
        # the parent was left behind by an edit of its identity block.
        if identity_fingerprint(imanifest["identity"]) != \
                imanifest["fingerprint"]:
            raise OutpointError(
                "the given index's manifest does not match its own "
                "identity block: nothing can be confirmed against it "
                "(run `index verify` on it)")
        parent = manifest["build"].get("parent")
        if parent is None or parent["fingerprint"] != imanifest["fingerprint"]:
            raise OutpointError(
                "that index is not this artifact's parent (fingerprints "
                "differ): the coverage cannot be checked against it")
        coverage = lambda: (                              # noqa: E731
            "exact", imanifest["identity"]["coverage"]["to"])
    # The comparison above already refused a mismatched parent, so
    # reaching this call with an index means the declaration WAS
    # confronted — and the report has to say so, or it tells the
    # operator to pass the very flag they passed.
    verify_sealed(derived_dir, manifest, READ_TAGS, OutpointError,
                  fp_order=FP_ORDER,
                  ladders=LADDERS,
                  coverage_from_data=coverage,
                  trust_hint="--index",
                  parent_confirmed=(True if index_dir is not None
                                    else None))


# ---------------------------------------------------------------------------
# The didactic windows: history, fee, cospends
# ---------------------------------------------------------------------------

def _open_pair(derived_dir, index_dir):
    index = oi.Index(index_dir)
    return Derived(derived_dir, index), index


def _lock_from_args(args):
    """The CLI takes a lock fingerprint or a raw scriptPubKey, NOT an
    address: decoding addresses (and explaining what each type means)
    is check_addresses.py's job — same boundary as the archive's
    lookup. Everything here is public chain data."""
    try:
        if args.lock:
            lock = bytes.fromhex(args.lock)
            if len(lock) != 20:
                raise OutpointError("--lock must be 20 hex bytes "
                                    "(hash160 of the scriptPubKey)")
            return lock
        return hash160(bytes.fromhex(args.spk))
    except ValueError:
        raise OutpointError("--lock/--spk take hex, and this is not hex")


def run_history(derived_dir, index_dir, lock, limit=100,
                out=sys.stdout):
    """One lock's story, as a reader sees it: events in time order —
    each row of history.bin unfolds into its receive and, when spent,
    its spend.

    The rows are one sequential scan; the heights that order them are
    resident bisects. What costs a seek is naming an event (its txid
    and outpoint), so only the events that will be printed are named:
    the last `limit` by (height, ordinal) are kept in a heap of that
    size while the rows stream, and resolved after. The totals and the
    balance come out of the same pass; `balance` is not asked again."""
    import heapq
    derived, index = _open_pair(derived_dir, index_dir)
    try:
        # (height, out_ord, kind, value, spender): the first three are
        # the order, the rest is what printing needs besides the names.
        heap = []
        cap = limit if limit > 0 else None
        received = spent = n_rows = n_events = n_utxo = sats = 0

        def keep(event):
            nonlocal n_events
            n_events += 1
            if cap is None or len(heap) < cap:
                heapq.heappush(heap, event)
            elif event > heap[0]:
                heapq.heapreplace(heap, event)

        for out_ord, spender, value in derived.rows(lock):
            n_rows += 1
            received += value
            keep((index.height_of_output(out_ord), out_ord, 0, value, None))
            if spender is None:
                n_utxo += 1
                sats += value
            else:
                spent += value
                keep((index.height_of_tx(spender), out_ord, 1, value,
                      spender))
        if not n_rows:
            print(f"lock {lock.hex()}: never seen in confirmed "
                  f"history up to height {index.watermark:,}",
                  file=out)
            return
        print(f"lock {lock.hex()} — {n_rows:,} outputs, "
              f"{n_events:,} events, index through height "
              f"{index.watermark:,}", file=out)
        shown = sorted(heap)
        if n_events > len(shown):
            print(f"  … {n_events - len(shown):,} earlier events "
                  "omitted (--limit)", file=out)
        for h, out_ord, kind, value, spender in shown:
            txid, vout, _ = index.outpoint_of(out_ord)
            op = f"{txid[::-1].hex()}:{vout}"
            if kind == 0:
                text = f"IN   +{value / SAT:,.8f}  {op}"
            else:
                text = (f"OUT  -{value / SAT:,.8f}  {op} spent by "
                        f"{index.txid_of(spender)[::-1].hex()}")
            print(f"  height {h:>9,}  "
                  f"{_fmt_time(index.time_of_height(h))}  {text}",
                  file=out)
        print(f"received {received / SAT:,.8f}  spent "
              f"{spent / SAT:,.8f}  balance {sats / SAT:,.8f} BTC "
              f"in {n_utxo} unspent output(s)", file=out)
    finally:
        derived.close()
        index.close()


def _fmt_time(t):
    """A height's block time as a date. Shorter than the index's own
    (which prints the hour): a history line is about the day."""
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d")


def _txid_from_hex(hx):
    """A display-order txid string → serialized-order bytes, or None
    when it is not one. The CLI takes text from a human: a typo is an
    answerable question ("that is not a txid"), not a traceback —
    `nodsig index lookup` has always treated it that way."""
    try:
        raw = bytes.fromhex(hx)
    except ValueError:
        return None
    return raw[::-1] if len(raw) == 32 else None


def _tx_ord_of(index, txid):
    hit = index.resolve(txid)
    if hit is None:
        return None
    first_out, _n = hit
    return index.tx_of_output(first_out)


def run_fee(derived_dir, index_dir, txid_hexes, out=sys.stdout):
    derived, index = _open_pair(derived_dir, index_dir)
    try:
        for hx in txid_hexes:
            txid = _txid_from_hex(hx)
            if txid is None:
                print(f"{hx}: not a TXID (64 hex characters)", file=out)
                continue
            tx_ord = _tx_ord_of(index, txid)
            if tx_ord is None:
                print(f"{hx}: txid NOT in confirmed history up to the "
                      "watermark", file=out)
                continue
            if not derived.inputs_of(tx_ord):
                print(f"{hx}: coinbase — creates coins, pays no fee",
                      file=out)
                continue
            fee = derived.fee(tx_ord)
            print(f"{hx}: fee {fee:,} sat ({fee / SAT:,.8f} BTC)",
                  file=out)
    finally:
        derived.close()
        index.close()


def run_cospends(derived_dir, index_dir, arg, out=sys.stdout):
    """What was spent TOGETHER: the common-input hint, read from
    tx_inputs.bin. Takes a spending TXID, or TXID:VOUT to first find
    the transaction that spent that outpoint."""
    derived, index = _open_pair(derived_dir, index_dir)
    try:
        if ":" in arg:
            txid_hex, _, vout_s = arg.partition(":")
            txid = _txid_from_hex(txid_hex)
            vout = int(vout_s) if vout_s.isdigit() else None
            if txid is None or vout is None:
                print(f"{arg}: not TXID:VOUT (64 hex chars, colon, a "
                      "number)", file=out)
                return
            hit = index.resolve(txid)
            if hit is None:
                print(f"{arg}: txid NOT in confirmed history", file=out)
                return
            first_out, n_out = hit
            if vout >= n_out:
                print(f"{arg}: tx has only {n_out} outputs", file=out)
                return
            spenders = index.spenders(first_out + vout)
            if not spenders:
                print(f"{arg}: UNSPENT as of height "
                      f"{index.watermark:,} — nothing was co-spent "
                      "with it", file=out)
                return
            tx_ords = spenders
        else:
            txid = _txid_from_hex(arg)
            if txid is None:
                print(f"{arg}: not a TXID (64 hex characters)", file=out)
                return
            tx_ord = _tx_ord_of(index, txid)
            if tx_ord is None:
                print(f"{arg}: txid NOT in confirmed history", file=out)
                return
            tx_ords = [tx_ord]
        for tx_ord in tx_ords:
            ins = derived.inputs_of(tx_ord)
            h = index.height_of_tx(tx_ord)
            if not ins:
                print(f"{index.txid_of(tx_ord)[::-1].hex()} "
                      f"(height {h:,}): coinbase — spends nothing",
                      file=out)
                continue
            print(f"{index.txid_of(tx_ord)[::-1].hex()} "
                  f"(height {h:,}) spends {len(ins)} output(s) "
                  "together:", file=out)
            total = 0
            for so in ins:
                value, lock = index.output(so)
                txid, vout, _ = index.outpoint_of(so)
                total += value
                print(f"  {txid[::-1].hex()}:{vout}  "
                      f"{value / SAT:,.8f} BTC  lock {lock.hex()}",
                      file=out)
            fee = derived.fee(tx_ord)
            print(f"  in {total / SAT:,.8f} BTC, fee {fee:,} sat — "
                  "co-spent locks are a common-input HINT (Q2): same "
                  "spender, not proof of same owner (CoinJoin breaks "
                  "the assumption)", file=out)
    finally:
        derived.close()
        index.close()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# supply: the issuance identity, checked on every block
# ---------------------------------------------------------------------------
#
# Consensus lets a coinbase claim AT MOST the subsidy of its height plus
# the fees of its block; it may claim less, and what it leaves is gone.
# The index holds the coinbase values, the derivatives hold every fee, and
# the subsidy is a formula: three sources that no other command confronts.
# One sequential pass over fees.bin plus one small read per block, and the
# same totals re-add per epoch: the fee series `blockstats` declares out
# of its reach, because a fee is a join it never makes.

SUBSIDY_HALVING = 210_000            # blocks between halvings (consensus)
INITIAL_SUBSIDY = 50 * SAT


def subsidy_at(height):
    """The subsidy consensus allows at `height`, in satoshis: 50 BTC,
    halved every 210,000 blocks, zero after the 64th halving (the shift
    would otherwise wrap the rule, not the coins)."""
    halvings = height // SUBSIDY_HALVING
    return INITIAL_SUBSIDY >> halvings if halvings < 64 else 0


def _fees_by_height(derived, index):
    """Yield the fee sum of every height, 1..watermark, from ONE
    sequential pass over fees.bin: the tx boundaries come from the
    resident first_tx array, so no record is ever looked up."""
    entry = derived.build["files"]["fees"]
    path = os.path.join(derived.dir,
                        checked_name(entry["file"], OutpointError))
    rec = derived.fee_rec
    fmt = ">IHB" if rec == 7 else ">Q"    # u56 (v3) or u64 (v2)
    first_tx = index.first_tx
    heights = len(first_tx)
    h = 0
    nxt = first_tx[1] if heights > 1 else index.n_tx
    acc = 0
    ord_ = 0
    for slab in read_slabs(path, rec, error=OutpointError):
        for parts in struct.iter_unpack(fmt, slab):
            while ord_ >= nxt:            # crossed into the next height
                yield acc
                acc = 0
                h += 1
                nxt = first_tx[h + 1] if h + 1 < heights else index.n_tx
            acc += ((parts[0] << 24) | (parts[1] << 8) | parts[2]) \
                if rec == 7 else parts[0]
            ord_ += 1
    yield acc
    for _ in range(h + 1, heights):     # cannot happen (every block has
        yield 0                          # a coinbase), kept total


class _Forward:
    """A read-ahead cursor over one positional file, for a walk whose
    offsets never decrease: `supply` visits every block's coinbase in
    height order, and the coinbase's boundary, outputs and spender
    slots sit in three files at offsets that only grow. One pread per
    record would be three seeks per block, millions on the chain; one
    pread per chunk serves every record the chunk holds, and the walk
    becomes the sequential read the files were laid out for. Refuses
    to go backwards instead of quietly re-reading: a walk that does is
    not the walk this cursor is for."""

    __slots__ = ("fd", "chunk", "base", "buf", "name")

    def __init__(self, path, chunk=IO_CHUNK):
        self.name = os.path.basename(path)
        self.fd = os.open(path, os.O_RDONLY)
        self.chunk = chunk
        self.base = 0
        self.buf = b""

    def read(self, offset, length):
        if offset < self.base:
            raise OutpointError(f"{self.name}: a forward cursor was asked "
                                f"to go back from {self.base} to {offset}")
        end = offset + length
        if end > self.base + len(self.buf):
            self.base = offset
            self.buf = os.pread(self.fd, max(self.chunk, length), offset)
            if len(self.buf) < length:
                raise OutpointError(f"{self.name}: short read at {offset} — "
                                    "truncated file")
        o = offset - self.base
        return self.buf[o:o + length]

    def close(self):
        os.close(self.fd)


def run_supply(derived_dir, index_dir, epoch_blocks=SUBSIDY_HALVING,
               csv_path=None, price_dir=None, out=None):
    """Check coinbase(h) <= subsidy(h) + fees(h) on every height and
    print the issuance series per epoch. A violation is an error exit:
    it would mean the index or the derivatives disagree with consensus,
    and no total below could be trusted.

    `price_dir`, a blockprice table built on THIS index, adds the fees
    in its currency: computed block by block (fee(h) times price(h)),
    summed per epoch, with the blocks that had no price counted apart.
    It is the one figure here that rests on an external input, and the
    output says so; see docs/external-inputs.md.

    THE RULE FOR A COLUMN OF THE CSV. A column is in `--csv` when the
    index's block table and the block's ONE coinbase transaction give
    it with positional reads, plus the fee from the derivatives: never
    a scan of the block's transactions or outputs. So n_tx and n_out
    (differences of two block records), the coinbase's outputs, value,
    first spender and value spent (one transaction, one slot per
    output) are in; the number of inputs, the value moved, sizes and
    signatures are not, and belong to `blockstats`, which reads the
    graph in one pass. n_tx and n_out are therefore reported by both
    commands, from two different artifacts, and are expected to agree:
    a disagreement means one of the two artifacts is broken.

    `cb_first_spend_ord` is the lowest ordinal among the transactions
    that spent an output of the coinbase, 0 when none has (a coinbase
    cannot be a spender, so 0 is free). It is the first spend of an
    OUTPUT; FirstSpend-v1 records the first spend of a LOCK, which is
    a different question under the same words."""
    from decimal import Decimal
    out = out or sys.stdout
    derived, index = _open_pair(derived_dir, index_dir)
    prices = None
    if price_dir is not None:
        from nodsig import blockprice as bpm
        try:
            table = bpm.BlockPrice(price_dir)
        except bpm.BlockPriceError as e:
            raise OutpointError(f"price table: {e}")
        if table.meta["parents"]["index"]["fingerprint"] \
                != index.manifest["fingerprint"]:
            raise OutpointError("the price table was built on another "
                                "index (parent fingerprint differs)")
        prices = list(table.rows())
        cur = table.currency
        col = cur.lower()
    csv = open(csv_path, "w") if csv_path else None
    # The coinbase of every height, read forward: its boundary from
    # tx_first_out.bin, its outputs from outputs.bin and, for the CSV,
    # its spender slots, each file behind one _Forward cursor.
    from nodsig.outpoint_index import (SLOT_MANY, SLOT_UNSPENT, SPENDER_REC,
                                       TFO_REC)
    cursors = [_Forward(os.path.join(index.dir, "tx_first_out.bin")),
               _Forward(os.path.join(index.dir, "outputs.bin"))]
    tfo, outs = cursors
    spo = None
    if csv:
        spo = _Forward(os.path.join(
            index.dir, checked_name(index.build["files"]["spender_of"]["file"],
                                    OutpointError)))
        cursors.append(spo)
    out_rec = index.out_rec
    val = out_rec - 20
    try:
        heights = len(index.first_tx)
        tot = {"blocks": 0, "tx": 0, "fees": 0, "coinbase": 0,
               "subsidy": 0, "unclaimed": 0, "short": 0,
               "fees_fiat": Decimal(0), "priced": 0, "fees_unpriced": 0}
        buckets = {}
        violations = []
        if csv:
            csv.write("height,time,n_tx,coinbase_sats,fees_sats,"
                      "subsidy_sats,n_out,cb_n_out,cb_first_spend_ord,"
                      "cb_spent_sats"
                      + (f",price_{col},fees_{col}" if prices else "")
                      + "\n")
        fees = _fees_by_height(derived, index)
        for i in range(heights):
            h = i + 1
            first_tx = index.first_tx[i]
            next_tx = index.first_tx[i + 1] if i + 1 < heights \
                else index.n_tx
            first_out = index.first_out[i]
            if first_tx + 1 < index.n_tx:
                cb_end = int.from_bytes(
                    tfo.read((first_tx + 1) * TFO_REC, TFO_REC), "big")
            else:
                cb_end = index.n_out
            blob = outs.read(first_out * out_rec, (cb_end - first_out) * out_rec)
            cb_outputs = [(int.from_bytes(blob[o:o + val], "big"),
                           blob[o + val:o + out_rec])
                          for o in range(0, len(blob), out_rec)]
            coinbase = sum(v for v, _ in cb_outputs)
            fee = next(fees)
            if csv:
                next_out = index.first_out[i + 1] if i + 1 < heights \
                    else index.n_out
                cb_first_spend = 0
                cb_spent = 0
                slots = spo.read(first_out * SPENDER_REC,
                                 len(cb_outputs) * SPENDER_REC)
                for k, (v, _lock) in enumerate(cb_outputs):
                    slot = slots[k * SPENDER_REC:(k + 1) * SPENDER_REC]
                    if slot == SLOT_UNSPENT:
                        spenders = []
                    elif slot == SLOT_MANY:
                        spenders = index.spenders(first_out + k)
                    else:
                        spenders = [int.from_bytes(slot, "big")]
                    if spenders:
                        cb_spent += v
                        lowest = min(spenders)
                        if cb_first_spend == 0 or lowest < cb_first_spend:
                            cb_first_spend = lowest
            subsidy = subsidy_at(h)
            allowed = subsidy + fee
            if coinbase > allowed:
                violations.append((h, coinbase, allowed))
            elif coinbase < allowed:
                tot["unclaimed"] += allowed - coinbase
                tot["short"] += 1
            tot["blocks"] += 1
            tot["tx"] += next_tx - first_tx
            tot["fees"] += fee
            tot["coinbase"] += coinbase
            tot["subsidy"] += subsidy
            b = buckets.setdefault(h // epoch_blocks, {
                "blocks": 0, "tx": 0, "fees": 0, "coinbase": 0,
                "subsidy": 0, "unclaimed": 0, "fees_fiat": Decimal(0),
                "priced": 0, "fees_unpriced": 0})
            b["blocks"] += 1
            b["tx"] += next_tx - first_tx
            b["fees"] += fee
            b["coinbase"] += coinbase
            b["subsidy"] += subsidy
            b["unclaimed"] += max(allowed - coinbase, 0)
            fiat_cols = ""
            if prices:
                price = prices[i][0] if i < len(prices) else None
                if price is None:
                    b["fees_unpriced"] += fee
                    tot["fees_unpriced"] += fee
                    fiat_cols = ",,"
                else:
                    fee_fiat = Decimal(fee) * price / SAT
                    b["fees_fiat"] += fee_fiat
                    b["priced"] += 1
                    tot["fees_fiat"] += fee_fiat
                    tot["priced"] += 1
                    fiat_cols = f",{price:f},{fee_fiat:.6f}"
            if csv:
                csv.write(f"{h},{index.times[i]},{next_tx - first_tx},"
                          f"{coinbase},{fee},{subsidy},"
                          f"{next_out - first_out},{len(cb_outputs)},"
                          f"{cb_first_spend},{cb_spent}{fiat_cols}\n")

        print(f"supply identity over heights 1..{heights:,} "
              f"(genesis is not in the index: its 50 BTC are outside "
              f"every total here)", file=out)
        print(f"  coinbase   {tot['coinbase'] / SAT:>20,.8f} BTC", file=out)
        print(f"  subsidy    {tot['subsidy'] / SAT:>20,.8f} BTC", file=out)
        print(f"  fees       {tot['fees'] / SAT:>20,.8f} BTC", file=out)
        print(f"  unclaimed  {tot['unclaimed'] / SAT:>20,.8f} BTC in "
              f"{tot['short']:,} block(s) that claimed less than "
              f"subsidy + fees", file=out)
        print("  coinbase counts every output the coinbase transactions "
              "created, both BIP30 instances (100 BTC) and unspendable "
              "outputs included: it is not circulating supply; issued "
              "supply is coinbase minus fees. subsidy is the schedule's "
              "allowance; unclaimed cannot be split between subsidy and "
              "fees, because a coinbase claims one sum", file=out)
        if violations:
            print(f"  VIOLATED in {len(violations):,} block(s): coinbase "
                  f"above subsidy + fees", file=out)
            for h, cb, allowed in violations[:10]:
                print(f"    height {h:,}: coinbase {cb:,} sat, allowed "
                      f"{allowed:,}", file=out)
        else:
            print("  ok  coinbase <= subsidy + fees on every block",
                  file=out)
        if prices:
            print(f"  fees       {tot['fees_fiat']:>20,.2f} {cur} over "
                  f"{tot['priced']:,} priced block(s), block by block; "
                  f"{tot['blocks'] - tot['priced']:,} block(s) had no "
                  f"price ({tot['fees_unpriced'] / SAT:,.8f} BTC of fees "
                  "not converted)", file=out)
        label = ("halving epoch" if epoch_blocks == SUBSIDY_HALVING
                 else f"{epoch_blocks:,}-block bucket")
        print(f"\nper {label}:", file=out)
        print(f"  {'heights':>19}  {'blocks':>9}  {'tx':>13}  "
              f"{'fees BTC':>16}  {'coinbase BTC':>16}  "
              f"{'subsidy BTC':>16}  {'unclaimed BTC':>14}  fees/coinbase"
              + (f"  {'fees ' + cur:>18}  {'priced':>9}" if prices else ""),
              file=out)
        for k in sorted(buckets):
            b = buckets[k]
            lo = max(k * epoch_blocks, 1)
            hi = (k + 1) * epoch_blocks - 1
            share = b["fees"] / b["coinbase"] if b["coinbase"] else 0.0
            print(f"  {lo:>9,}–{hi:<9,}  {b['blocks']:>9,}  {b['tx']:>13,}  "
                  f"{b['fees'] / SAT:>16,.2f}  {b['coinbase'] / SAT:>16,.2f}  "
                  f"{b['subsidy'] / SAT:>16,.2f}  "
                  f"{b['unclaimed'] / SAT:>14,.8f}  {share:.4f}"
                  + (f"  {b['fees_fiat']:>18,.2f}  {b['priced']:>9,}"
                     if prices else ""), file=out)
        if prices:
            print(f"\n{cur} figures rest on an external input: blockprice "
                  f"digest {table.meta['digest']}, series "
                  + ", ".join(f"{s['publisher']} {s['digest'][:16]}..."
                              for s in table.meta["parents"]["series"])
                  + f". {_price_sentence(table)}.", file=out)
        if csv:
            print(f"\nper-block series written to {csv_path}", file=out)
        if violations:
            raise OutpointError(
                f"supply identity violated at {len(violations):,} "
                "height(s): the index and the derivatives disagree with "
                "consensus; do not trust these artifacts")
    finally:
        for c in cursors:
            c.close()
        if csv:
            csv.close()
        derived.close()
        index.close()


# ---------------------------------------------------------------------------
# timeline: the whole of history.bin, folded over checkpoints
# ---------------------------------------------------------------------------
#
# history.bin is the one file built so that "statistical scans over locks
# — balances, dormancy, concentration — read one file sequentially"
# (the +30 GB argument at the top of this module). This command is that
# scan: ONE pass over every row, aggregating along the two axes the row
# carries — WHEN (creation and spend heights, via the index's resident
# block table) and HOW MUCH (the value, and the balance it builds up
# per lock). Everything it emits is an aggregate; no lock, no address,
# no output ever appears in the output.
#
# Two primitive tables, and deliberately nothing else. Derived readings
# — dormancy waves, coin-age destroyed per era, a realized figure —
# are FORMULAS over these two, stated in the docs; emitting them too
# would be a second answer to the same question, and two answers is how
# two artifacts start to diverge.
#
#   bands    per (checkpoint, balance band): how many locks held a
#            balance in that band, and their satoshis. A checkpoint is
#            a height on a fixed grid (plus the tip, always); a band is
#            a decade — 1..9 sats, 10..99, and so on. Balance history
#            per lock is folded with difference arrays, so the cost is
#            linear in the rows and independent of the checkpoint count.
#   windows  per (creation window, spend window | unspent): output
#            count, satoshis, and the two height-weighted sums
#            Σ value*create_height and Σ value*spend_height (unit:
#            sat-heights). Those two are the primitives of every age
#            reading: coin-age destroyed in a cell is their difference;
#            the value-weighted mean age of the unspent at ANY height H
#            is (H * sats - Σ value*create_height) / sats — exact, not
#            window-resolution.
#
# `--price` (a blockprice table built on this same index — an external
# input, digest declared, see docs/external-inputs.md) adds what the
# chain cannot hold: Σ value*price(create_height) per cell, the
# at-creation cost basis of the coins that ended in that cell, plus the
# satoshis that actually had a price so the coverage is stated next to
# the figure. Prices are accumulated as integer micro-units per row and
# turned into a currency figure once per cell: the hot loop never
# touches Decimal.
#
# The pass double-checks itself before sealing anything: the row count
# must equal the manifest's outputs, the spent satoshis must re-add to
# the manifest's input_sats (the same two-roads identity the seal
# checks), and the unspent satoshis of the windows table must equal the
# tip row of the bands table — the two mechanics meet on one number,
# so a defect in either fails the run instead of shipping a wrong CSV.

TIMELINE_TAG = "derived-timeline-v2"
TIMELINE_GRID = 10_000
BANDS_CSV = "timeline_bands.csv"
WINDOWS_CSV = "timeline_windows.csv"
PRICED_CSV = "timeline_priced.csv"
TIMELINE_META = "timeline.meta.json"
TIMELINE_FILES = ("bands", "windows")           # the identity, in order

BANDS_COLUMNS = ("checkpoint", "band_floor_sats", "locks", "sats")
WINDOWS_COLUMNS = ("create_from", "spend_from", "outputs", "sats",
                   "sat_heights_created", "sat_heights_spent")
# The third table, OUTSIDE the identity: the same chain with another
# series is the same timeline with another third file. The currency is
# in the last column's name, so the file says what it is expressed in.
PRICED_COLUMNS = ("create_from", "spend_from", "sats_priced")

# What the numbers rest on, written in the meta and not only in prose:
# a reader who joins the bands with the windows, or either with the
# reuse curve, needs the two semantics side by side (a checkpoint row
# holds balances THROUGH its height; a window starts AT a checkpoint
# and ends one height before the next).
TIMELINE_CONVENTIONS = {
    "checkpoint": "balances through the height, inclusive",
    "window": "[from, from + grid)",
    "unspent": ("one row per output ever created and not spent by the "
                "coverage height; includes the two BIP30-overwritten "
                "coinbases (100 BTC) and provably unspendable outputs, "
                "which a node does not track (block-stats-v3 counts them "
                "per block)"),
}
UNSPENT_SENTENCE = ("unspent counts every output ever created and not spent "
                    "up to the watermark: it includes the two "
                    "BIP30-overwritten coinbases (100 BTC) and provably "
                    "unspendable outputs, which a node does not track; "
                    "`blockstats build` counts those per block")

# Decade edges for the balance bands: every positive balance consensus
# can express falls below 10^16 (MAX_VALUE is 7.2e16 but the supply is
# 2.1e15). bisect_right over this list IS the band index: 1..9 -> 0,
# 10..99 -> 1, …
_POW10 = tuple(10 ** k for k in range(1, 17))

# Guide cell sizes, as shifts. Chosen against the real chain's densities
# (~3,990 outputs and ~1,455 transactions per block) so a cell holds ~1
# block boundary: the bisect then probes 0-2 candidates instead of ~20
# levels over 957k entries — measured at +41% on the whole pass, which
# runs twice per row and billions of times.
_GUIDE_OUT_SHIFT = 12
_GUIDE_TX_SHIFT = 11


def _guide(boundaries, shift):
    """The coarse table over an ascending boundary array: g[q] = how
    many boundaries lie below q << shift. bisect_right(boundaries, x)
    then equals the same bisect confined to [g[x >> shift],
    g[(x >> shift) + 1]] — and when that cell is empty, g[x >> shift]
    IS the answer, no probe at all. An x past the last cell can only
    sit above every boundary (the last cell starts above boundaries[-1]
    by construction), so callers answer len(boundaries) there."""
    n_cells = (int(boundaries[-1]) >> shift) + 2
    g = [0] * (n_cells + 1)
    i, n = 0, len(boundaries)
    for q in range(n_cells + 1):
        threshold = q << shift
        while i < n and boundaries[i] < threshold:
            i += 1
        g[q] = i
    return g


def _price_micro_by_height(table, index):
    """A blockprice table flattened to one integer per height: the
    price in micro-units, 0 where the table has none. The table's own
    reader hands out Decimals; the timeline loop multiplies a price
    once per ROW, so the conversion to integers happens here, once per
    height."""
    if table.meta["parents"]["index"]["fingerprint"] \
            != index.manifest["fingerprint"]:
        raise OutpointError("the price table was built on another "
                            "index (parent fingerprint differs)")
    micro = [0] * len(index.first_tx)
    for i, (price, _series) in enumerate(table.rows()):
        if price is not None and i < len(micro):
            micro[i] = int(price * 1_000_000)
    return micro


def _price_sentence(table):
    """What the priced figures could not have known at the block, per
    series, from the `lookahead_s` a blockprice-v2 table declares; and
    the limit every fiat figure carries."""
    parts = []
    for series in table.meta["parents"]["series"]:
        la = series.get("lookahead_s")
        who = f"series {series['order']} ({series['publisher']})"
        if la is None:
            parts.append(f"{who} does not say when its observation was "
                         "fixed within its period")
        elif la == 0:
            parts.append(f"{who} stamps its observation when it was fixed: "
                         "a block's price was known at the block")
        else:
            parts.append(f"{who} stamps its observation at the start of "
                         f"its period: a block's price may be a number "
                         f"fixed up to {la / 3600:g} hours after the block")
    parts.append("fiat figures depend on external series identified by "
                 "digest; a series fetched later may differ where its "
                 "publisher corrected the past")
    return "; ".join(parts)


def _write_csv(path, header, lines):
    """Write header + lines atomically, digesting the bytes AS WRITTEN
    (the blockstats rule: the digest is born with the file, never from
    a re-read, so it cannot drift from what is on disk)."""
    digest = hashlib.sha256()
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        head = (",".join(header) + "\n").encode()
        f.write(head)
        digest.update(head)
        for line in lines:
            data = (line + "\n").encode()
            f.write(data)
            digest.update(data)
    durable_replace(tmp, path)
    return digest.hexdigest()


def run_timeline(derived_dir, index_dir, out_dir, grid=TIMELINE_GRID,
                 price_dir=None, out=None):
    """One sequential pass over history.bin → the two timeline tables,
    written under `out_dir` with a sealed meta beside them."""
    out = out or sys.stdout
    derived, index = _open_pair(derived_dir, index_dir)
    price_micro = None
    table = None
    if price_dir is not None:
        from nodsig import blockprice as bpm
        try:
            table = bpm.BlockPrice(price_dir)
        except bpm.BlockPriceError as e:
            raise OutpointError(f"price table: {e}")
        price_micro = _price_micro_by_height(table, index)
    try:
        first_out, first_tx = index.first_out, index.first_tx
        watermark = index.watermark
        cps = list(range(grid, watermark + 1, grid))
        if not cps or cps[-1] != watermark:
            cps.append(watermark)          # the tip is always a checkpoint
        ncp = len(cps)
        g_out = _guide(first_out, _GUIDE_OUT_SHIFT)
        g_tx = _guide(first_tx, _GUIDE_TX_SHIFT)

        # windows: (create_window, spend_window | -1) → accumulators.
        # bands: difference arrays over the checkpoint axis, one row of
        # 16 decades per checkpoint boundary, integrated at the end.
        windows = {}
        diff_locks = [[0] * len(_POW10) for _ in range(ncp + 1)]
        diff_sats = [[0] * len(_POW10) for _ in range(ncp + 1)]

        def close_lock(deltas):
            """Fold one lock's balance history into the difference
            arrays: between two touched heights the balance is
            constant, so each constant stretch is one +/- pair per
            axis instead of one write per checkpoint."""
            heights = sorted(deltas)
            balance = 0
            for k, h in enumerate(heights):
                balance += deltas[h]
                if balance < 0:
                    raise OutpointError(
                        "a lock's balance went negative during the "
                        "fold: a spend precedes its output, so these "
                        "artifacts are corrupt — do not use this run")
                if balance == 0:
                    continue               # out of every band
                h_next = heights[k + 1] if k + 1 < len(heights) else None
                ci = bisect_right(cps, h - 1)
                cj = (bisect_right(cps, h_next - 1)
                      if h_next is not None else ncp)
                if ci >= cj:
                    continue               # no checkpoint saw this stretch
                b = bisect_right(_POW10, balance)
                diff_locks[ci][b] += 1
                diff_locks[cj][b] -= 1
                diff_sats[ci][b] += balance
                diff_sats[cj][b] -= balance

        entry = derived.build["files"]["history"]
        path = os.path.join(derived.dir,
                            checked_name(entry["file"], OutpointError))
        hist_rec = derived.hist_rec
        fb = int.from_bytes
        br = bisect_right
        n_blocks = len(first_out)
        len_go, len_gt = len(g_out), len(g_tx)
        rows = 0
        locks = 0
        cur_lock = None
        deltas = {}
        t0 = time.monotonic()
        for slab in read_slabs(path, hist_rec, error=OutpointError):
            for off in range(0, len(slab), hist_rec):
                lock = slab[off:off + HIST_KEY]
                out_ord = fb(slab[off + 20:off + 25], "big")
                spender = fb(slab[off + 25:off + 30], "big")
                value = fb(slab[off + HIST_VAL:off + hist_rec], "big")
                # the two height lookups, guide-confined (see _guide)
                q = out_ord >> _GUIDE_OUT_SHIFT
                if q + 1 >= len_go:
                    h_cre = n_blocks
                else:
                    lo, hi = g_out[q], g_out[q + 1]
                    h_cre = lo if lo == hi else br(first_out, out_ord,
                                                   lo, hi)
                if spender == 0:
                    cell = (h_cre // grid, -1)
                    h_spe = 0
                else:
                    q = spender >> _GUIDE_TX_SHIFT
                    if q + 1 >= len_gt:
                        h_spe = n_blocks
                    else:
                        lo, hi = g_tx[q], g_tx[q + 1]
                        h_spe = lo if lo == hi else br(first_tx, spender,
                                                       lo, hi)
                    cell = (h_cre // grid, h_spe // grid)
                acc = windows.get(cell)
                if acc is None:
                    acc = windows[cell] = [0, 0, 0, 0, 0, 0]
                acc[0] += 1
                acc[1] += value
                acc[2] += value * h_cre
                acc[3] += value * h_spe
                if price_micro is not None:
                    pm = price_micro[h_cre - 1]
                    if pm:
                        acc[4] += value
                        acc[5] += value * pm
                if lock != cur_lock:
                    if cur_lock is not None:
                        close_lock(deltas)
                    cur_lock, deltas = lock, {}
                    locks += 1
                deltas[h_cre] = deltas.get(h_cre, 0) + value
                if h_spe:
                    deltas[h_spe] = deltas.get(h_spe, 0) - value
                rows += 1
            if rows % 50_000_000 < len(slab) // hist_rec:
                rate = rows / max(time.monotonic() - t0, 1e-9)
                print(f"timeline @ row {rows:>13,}/"
                      f"{entry['records']:,} | {rate:,.0f} rows/s",
                      file=sys.stderr)
        if cur_lock is not None:
            close_lock(deltas)

        # The pass confronts the manifest before writing a byte: these
        # are the same identities the seal checked, re-met by different
        # code, so a decode or lookup defect fails here instead of
        # shipping a plausible CSV.
        if rows != derived.build["outputs"]:
            raise OutpointError(
                f"the pass read {rows:,} rows but the manifest says "
                f"{derived.build['outputs']:,} outputs — corrupt file "
                "or truncated read; do not use this run")
        totals = derived.build.get("totals", {})
        spent_sats = sum(a[1] for c, a in windows.items() if c[1] >= 0)
        spent_rows = sum(a[0] for c, a in windows.items() if c[1] >= 0)
        unspent_sats = sum(a[1] for c, a in windows.items() if c[1] < 0)
        if "input_sats" in totals and spent_sats != totals["input_sats"]:
            raise OutpointError(
                f"the pass counted {spent_sats:,} spent sats but the "
                f"manifest committed {totals['input_sats']:,} — the two "
                "roads MUST meet; do not use this run")
        if "distinct_locks" in totals and locks != totals["distinct_locks"]:
            raise OutpointError(
                f"the pass saw {locks:,} distinct locks, the manifest "
                f"{totals['distinct_locks']:,} — the file is not sorted "
                "the way the format promises")

        # Integrate the difference arrays into the bands table, and let
        # the two mechanics meet: the tip row must re-add to the
        # windows' unspent satoshis, or one of the folds is wrong.
        bands_lines = []
        tip_sats = 0
        run_l = [0] * len(_POW10)
        run_s = [0] * len(_POW10)
        for ci in range(ncp):
            for b in range(len(_POW10)):
                run_l[b] += diff_locks[ci][b]
                run_s[b] += diff_sats[ci][b]
                if run_l[b] or run_s[b]:
                    floor = 1 if b == 0 else _POW10[b - 1]
                    bands_lines.append(f"{cps[ci]},{floor},"
                                       f"{run_l[b]},{run_s[b]}")
            if ci == ncp - 1:
                tip_sats = sum(run_s)
        if tip_sats != unspent_sats:
            raise OutpointError(
                f"bands at the tip hold {tip_sats:,} sats, the windows "
                f"say {unspent_sats:,} unspent — the two mechanics MUST "
                "meet; do not use this run")

        if "spent_outputs" in totals and spent_rows != totals["spent_outputs"]:
            raise OutpointError(
                f"the pass walked {spent_rows:,} spent rows, the manifest "
                f"declares {totals['spent_outputs']:,} spent outputs — the "
                "two roads MUST meet; do not use this run")

        from decimal import Decimal
        windows_lines = []
        priced_lines = []
        for (cw, sw), acc in sorted(windows.items()):
            spend_from = "" if sw < 0 else str(sw * grid)
            windows_lines.append(f"{cw * grid},{spend_from},{acc[0]},"
                                 f"{acc[1]},{acc[2]},{acc[3]}")
            if price_micro is not None:
                # Σ(sats * micro-units/BTC) → currency units: one
                # Decimal division per CELL, after the pass. One row
                # per cell, in the windows' order, zeros where nothing
                # had a price: the join is by key, not by position.
                cost = Decimal(acc[5]) / (SAT * 1_000_000)
                priced_lines.append(f"{cw * grid},{spend_from},{acc[4]},"
                                    f"{cost:.6f}")

        os.makedirs(out_dir, exist_ok=True)
        clock = WallClock("build")
        bands_sha = _write_csv(os.path.join(out_dir, BANDS_CSV),
                               BANDS_COLUMNS, bands_lines)
        windows_sha = _write_csv(os.path.join(out_dir, WINDOWS_CSV),
                                 WINDOWS_COLUMNS, windows_lines)
        price = None
        if table is not None:
            currency = table.currency.lower()
            priced_sha = _write_csv(
                os.path.join(out_dir, PRICED_CSV),
                PRICED_COLUMNS + (f"cost_at_creation_{currency}",),
                priced_lines)
            price = {"file": PRICED_CSV, "sha256": priced_sha,
                     "rows": len(priced_lines),
                     "digest": table.meta["digest"],
                     "currency": table.currency,
                     "series": table.meta["parents"]["series"],
                     "sentence": _price_sentence(table)}

        # The identity: the two chain tables and nothing else. The same
        # derivatives on the same grid seal the same name whether or
        # not a price was given; the price is an external input beside
        # the artifact, described in `build`.
        identity = make_identity(TIMELINE_TAG, 1, watermark,
                                 [("bands", bands_sha),
                                  ("windows", windows_sha)])
        coinage = sum(a[3] - a[2] for c, a in windows.items()
                      if c[1] >= 0)
        meta = seal_manifest(TIMELINE_TAG, identity, {
            "producer": producer(),
            "seconds": clock.stamp(),
            "wall": clock.wall(),
            "parent": declared_parent(
                derived.format, derived.manifest["fingerprint"],
                derived.manifest["identity"]["coverage"]),
            "grid": grid,
            "checkpoints": ncp,
            "rows": rows,
            "files": {"bands": {"file": BANDS_CSV, "sha256": bands_sha,
                                "rows": len(bands_lines)},
                      "windows": {"file": WINDOWS_CSV,
                                  "sha256": windows_sha,
                                  "rows": len(windows_lines)}},
            "caches": {},
            "totals": {"distinct_locks": locks,
                       "spent_outputs": spent_rows,
                       "unspent_outputs": rows - spent_rows,
                       "unspent_sats": unspent_sats,
                       "coinage_destroyed_sat_heights": coinage},
            "conventions": dict(TIMELINE_CONVENTIONS),
            "price": price,
            "reconstruction": (
                "one pass over history.bin; heights from the parent "
                "index's block table; bands = locks and sats per "
                "(checkpoint on the grid + the tip, balance decade); "
                "windows = outputs, sats, sum(value*create_height) and "
                "sum(value*spend_height) per (creation window, spend "
                "window | unspent), windows of `grid` heights keyed by "
                "their first height"),
        })
        meta_tmp = os.path.join(out_dir, TIMELINE_META + ".tmp")
        with open(meta_tmp, "w") as f:
            json.dump(meta, f, indent=1)
        durable_replace(meta_tmp, os.path.join(out_dir, TIMELINE_META))

        print(f"{TIMELINE_TAG} written: {out_dir}", file=out)
        print(f"  covers heights 1..{watermark:,}  ({rows:,} rows, "
              f"{locks:,} locks, grid {grid:,}, {ncp} checkpoints)",
              file=out)
        print(f"  unspent   {unspent_sats / SAT:>20,.8f} BTC in "
              f"{rows - spent_rows:,} outputs", file=out)
        print(f"  {UNSPENT_SENTENCE}", file=out)
        print(f"  a checkpoint row holds balances through its height; a "
              f"window is [from, from + {grid:,})", file=out)
        print(f"  coin-age destroyed "
              f"{coinage / SAT:>20,.0f} BTC-heights (one height is not a "
              "fixed number of days: convert through the header times)",
              file=out)
        if table is not None:
            priced_sats = sum(a[4] for a in windows.values())
            print(f"  at-creation cost in {PRICED_CSV}, outside the "
                  f"identity, rests on an external input: blockprice "
                  f"digest {table.meta['digest']}; "
                  f"{priced_sats / SAT:,.8f} BTC of "
                  f"{(spent_sats + unspent_sats) / SAT:,.8f} had a "
                  "price at creation", file=out)
            print(f"  {price['sentence']}", file=out)
        print(f"fingerprint: {meta['fingerprint']}", file=out)
        return meta["fingerprint"]
    finally:
        derived.close()
        index.close()


def run_timeline_verify(timeline_dir, derived_dir=None, price_dir=None,
                        out=None):
    """The shared audit over a sealed timeline: the two chain tables
    against the identity, the fingerprint recomputed; the parent
    declared until the derivatives confront it; the priced table, when
    there is one, against the digests `build.price` recorded, and the
    block-price table against its digest when given."""
    out = out or sys.stdout
    meta = read_json(os.path.join(timeline_dir, TIMELINE_META), OutpointError)
    if meta.get("format") != TIMELINE_TAG:
        raise OutpointError(f"{TIMELINE_META} says {meta.get('format')!r}, "
                            f"this build reads {TIMELINE_TAG!r}")
    parent_confirmed = None
    if derived_dir:
        dman = read_json(os.path.join(derived_dir, MANIFEST_NAME),
                         OutpointError)
        declared = meta["build"]["parent"]
        if dman.get("fingerprint") != declared["fingerprint"]:
            raise OutpointError(
                f"this timeline declares the derivatives "
                f"{declared['fingerprint'][:16]}… and the ones given are "
                f"{str(dman.get('fingerprint'))[:16]}…: not the same "
                "artifact")
        parent_confirmed = (f"ok parent {dman['format']} "
                            f"{dman['fingerprint']}")
    verify_sealed(timeline_dir, meta, TIMELINE_TAG, OutpointError,
                  fp_order=list(TIMELINE_FILES),
                  parent_confirmed=parent_confirmed)
    price = meta["build"].get("price")
    if price is None:
        print("price: none (the timeline holds chain figures only)",
              file=out)
        return meta["fingerprint"]
    path = os.path.join(timeline_dir, checked_name(price["file"],
                                                   OutpointError))
    if sha_file(path) != price["sha256"]:
        raise OutpointError(f"{price['file']}: sha256 differs from the one "
                            "the meta recorded: the priced table changed "
                            "after the pass")
    print(f"ok  {price['file']}: sha256 as recorded, {price['rows']:,} "
          f"rows, {price['currency']}", file=out)
    if price_dir:
        from nodsig import blockprice as bpm
        try:
            table = bpm.BlockPrice(price_dir)
        except bpm.BlockPriceError as e:
            raise OutpointError(f"price table: {e}")
        if table.meta["digest"] != price["digest"]:
            raise OutpointError(
                f"the priced table rests on blockprice {price['digest'][:16]}… "
                f"and the table given is {table.meta['digest'][:16]}…: not "
                "the same input")
        print(f"ok  blockprice {price['digest']} confirmed", file=out)
    else:
        print(f"blockprice {price['digest']}: declared, not confirmed "
              "(pass --price to confront it)", file=out)
    print(f"  {price['sentence']}", file=out)
    return meta["fingerprint"]


def main(argv=None):
    p = argparse.ArgumentParser(
        description="History per lock, fee per transaction and "
                    "co-spends — the three derivatives of the "
                    "outpoint index.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("build", help="build or append the three "
                                      "derivatives from a sealed "
                                      "strict index")
    pb.add_argument("--index", required=True,
                    help="a sealed outpoint-index-v3 directory")
    pb.add_argument("--out", required=True,
                    help="the derivatives directory to create or grow")
    pb.add_argument("--flush-records", type=int, default=8_000_000,
                    help="buffered run records before a flush "
                         "(memory knob)")
    pb.add_argument("--checkpoint-every", type=int, default=5_000_000,
                    help="outputs between checkpoints in the scan")

    pr = sub.add_parser("rewind", help="bring sealed derivatives back "
                                       "to the height their index now "
                                       "covers")
    pr.add_argument("--index", required=True,
                    help="the source index, already rewound: it is the "
                         "one that names the target height")
    pr.add_argument("--derived", required=True)

    pt = sub.add_parser("stats", help="phase and counts (instant)")
    pt.add_argument("--derived", **home.required("derived"))

    pv = sub.add_parser("verify", help="re-read everything against "
                                       "the manifest (full audit)")
    pv.add_argument("--derived", **home.required("derived"))
    pv.add_argument("--index", help="the parent index, so the declared "
                                    "coverage can be confronted with the "
                                    "heights it actually holds")

    ph = sub.add_parser("history", help="one lock's whole story")
    ph.add_argument("--derived", **home.required("derived"))
    ph.add_argument("--index", **home.required("index"))
    g = ph.add_mutually_exclusive_group(required=True)
    g.add_argument("--lock", help="hash160 of the scriptPubKey, hex")
    g.add_argument("--spk", help="raw scriptPubKey, hex (hashed here)")
    ph.add_argument("--limit", type=int, default=100,
                    help="most recent events to print (summary is "
                         "always complete)")

    pf = sub.add_parser("fee", help="TXID → its fee")
    pf.add_argument("--derived", **home.required("derived"))
    pf.add_argument("--index", **home.required("index"))
    pf.add_argument("txids", nargs="+", metavar="TXID",
                    help="txid in display order")

    pc = sub.add_parser("cospends", help="TXID or TXID:VOUT → what "
                                         "was spent together")
    pc.add_argument("--derived", **home.required("derived"))
    pc.add_argument("--index", **home.required("index"))
    pc.add_argument("target", metavar="TXID[:VOUT]")

    psu = sub.add_parser("supply", help="check coinbase <= subsidy + "
                                        "fees on every block; fees, "
                                        "subsidy and coinbase per epoch")
    psu.add_argument("--derived", **home.required("derived"))
    psu.add_argument("--index", **home.required("index"))
    psu.add_argument("--epoch", type=int, default=SUBSIDY_HALVING,
                     help="blocks per bucket (default: the halving "
                          "epoch, 210,000)")
    psu.add_argument("--csv", metavar="PATH",
                     help="also write the per-block series: height, "
                          "time, n_tx, coinbase, fees, subsidy, n_out, "
                          "and the coinbase's outputs, first spender "
                          "and value spent")
    psu.add_argument("--price", metavar="DIR",
                     help="a blockprice table built on this index: adds "
                          "the fees in its currency, block by block "
                          "(requires a price series; an external input)")

    ptl = sub.add_parser("timeline", help="one pass over history.bin: "
                                          "balance bands per checkpoint "
                                          "and the creation/spend "
                                          "window table")
    ptl.add_argument("--derived", required=True)
    ptl.add_argument("--index", required=True)
    ptl.add_argument("--out", required=True,
                     help="directory for the two CSVs and their meta")
    ptl.add_argument("--grid", type=int, default=TIMELINE_GRID,
                     help="heights per checkpoint and per window "
                          "(default 10,000; the tip is always included)")
    ptl.add_argument("--price", metavar="DIR",
                     help="a blockprice table built on this index: writes "
                          "the at-creation cost per window to a third CSV "
                          "outside the identity (an external input, digest "
                          "declared in the meta)")

    ptv = sub.add_parser("timeline-verify",
                         help="audit a sealed timeline: the two chain "
                              "tables against the meta, the parent and "
                              "the price table when given")
    ptv.add_argument("--timeline", **home.required(
        "timeline", help="the directory `derived timeline` wrote"))
    ptv.add_argument("--derived", help="the derivatives it declares, to "
                                       "confirm the parent")
    ptv.add_argument("--price", metavar="DIR",
                     help="the blockprice table the priced figures rest "
                          "on, to confirm its digest")

    args = p.parse_args(argv)
    try:
        if args.cmd == "build":
            run_build(args.index, args.out,
                      flush_records=args.flush_records,
                      checkpoint_every=args.checkpoint_every)
        elif args.cmd == "rewind":
            run_rewind(args.index, args.derived)
        elif args.cmd == "stats":
            run_stats(args.derived)
        elif args.cmd == "verify":
            run_verify(args.derived, args.index)
        elif args.cmd == "history":
            run_history(args.derived, args.index,
                        _lock_from_args(args), limit=args.limit)
        elif args.cmd == "fee":
            run_fee(args.derived, args.index, args.txids)
        elif args.cmd == "supply":
            if args.epoch < 1:
                p.error("--epoch must be at least 1 block")
            run_supply(args.derived, args.index, epoch_blocks=args.epoch,
                       csv_path=args.csv, price_dir=args.price)
        elif args.cmd == "timeline":
            if args.grid < 1:
                p.error("--grid must be at least 1 block")
            run_timeline(args.derived, args.index, args.out,
                         grid=args.grid, price_dir=args.price)
        elif args.cmd == "timeline-verify":
            run_timeline_verify(args.timeline, derived_dir=args.derived,
                                price_dir=args.price)
        else:
            run_cospends(args.derived, args.index, args.target)
    except OutpointError as e:
        sys.exit(f"ERROR: {e}")


if __name__ == "__main__":
    main()
