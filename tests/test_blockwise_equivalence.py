#!/usr/bin/env python3
"""
test_blockwise_equivalence.py — the roads that walk a file by slabs and
columns write and count exactly what the per-record loops they replaced
wrote and counted.

Four loops of pure Python over whole files made most of the cost of a
one-day append of the index and the derivatives, and of their rewind:

  - the fusion of the spender array (`outpoint_index._fuse_spender_of`),
    which copied billions of slots one by one to change a million;
  - the derivatives' re-read of that array (`derivatives._phase_scan`),
    which stepped over every slot to find the edges of one cycle;
  - the derivatives' seal, which read every history row and every fee
    to add up four numbers;
  - the derivatives' rewind, which sifted every history row through a
    Python function to drop a few and reset a few more.

Each was replaced by a road that copies whole slabs and settles only
the records that can change, found by columns (`columns.py`). What this
file asserts is never "faster": it is the same bytes, the same digests
and the same counts, against REFERENCES written the old way inside this
file, on random records shaped like the chain's (unspent slots, markers
of more than one spender, spenders on both sides of a cut, rows of one
lock spread over a slab boundary), with slabs small enough that every
case falls across a boundary somewhere. A reference that imported the
code under test would compare that code with itself.

The end-to-end side (append ≡ rebuild, rewind ≡ build, the golden
fingerprints) is pinned by the suites of the two artifacts, which run
the new roads on synthetic chains.
"""

import hashlib
import heapq
import json
import os
import random
import shutil
import tempfile

import pytest

from nodsig import columns as co
from nodsig import firstreveal as fr
from nodsig import firstspend as fsp
from nodsig import graphemit as ge
from nodsig import nonces as nn
from nodsig import outpoint_index as oi
from nodsig.genstore import GenStore
from nodsig.recio import budgeted_slab, read_checked_slabs, read_fixed

ORD = oi.ORD
MANY = oi.SLOT_MANY
UNSPENT = oi.SLOT_UNSPENT


@pytest.fixture
def tmp():
    d = tempfile.mkdtemp(prefix="nodsig-blockwise-")
    yield d
    shutil.rmtree(d, ignore_errors=True)


def o5(n):
    return n.to_bytes(ORD, "big")


# ---------------------------------------------------------------------------
# columns.py against the obvious loops
# ---------------------------------------------------------------------------

def _random_fields(rnd, n, width, near):
    """n big-endian fields, many of them near `near` (equal, one above,
    one below, sharing leading bytes), some zero, some all 0xFF."""
    out = []
    for _ in range(n):
        k = rnd.randrange(8)
        if k == 0:
            v = 0
        elif k == 1:
            v = (1 << (8 * width)) - 1
        elif k in (2, 3):
            v = max(0, min((1 << (8 * width)) - 1,
                           near + rnd.randrange(-3, 4)))
        elif k == 4:
            v = max(0, min((1 << (8 * width)) - 1,
                           near + rnd.randrange(-300, 300)))
        else:
            v = rnd.randrange(1 << (8 * rnd.randrange(1, width + 1)))
        out.append(v.to_bytes(width, "big"))
    return out


def test_columns_answer_what_the_loops_answer():
    rnd = random.Random(20261120)
    for trial in range(400):
        width = rnd.choice((1, 2, 5, 7))
        pre, post = rnd.randrange(3), rnd.randrange(3)
        rec = pre + width + post
        n = rnd.randrange(1, 60)
        near = rnd.randrange(1 << (8 * width))
        if rnd.random() < 0.3:
            near = rnd.randrange(min(300, 1 << (8 * width)))  # small
        fields = _random_fields(rnd, n, width, near)
        rows = [rnd.randbytes(pre) + f + rnd.randbytes(post)
                for f in fields]
        slab = b"".join(rows)
        if trial % 2:
            slab = bytearray(slab)

        nz = co.nonzero_rows(slab, pre, width, rec, n)
        assert list(nz) == [1 if any(f) else 0 for f in fields]
        ff = co.all_ff_rows(slab, pre, width, rec, n)
        assert list(ff) == [1 if f == b"\xff" * width else 0
                            for f in fields]
        assert list(co.positions(nz)) == [i for i, f in enumerate(fields)
                                          if any(f)]

        t = near.to_bytes(width, "big")
        cand = co.AtOrAbove(t).flags(slab, pre, rec, n)
        for i, f in enumerate(fields):
            if f >= t:
                assert cand[i] == 1, (trial, i, f, t)   # a superset

        assert co.field_sum(slab, pre, width, rec, n) == sum(
            int.from_bytes(f, "big") for f in fields)
        chosen = [rnd.random() < 0.5 for _ in fields]
        mask = co.mask_of(bytes(1 if c else 0 for c in chosen))
        assert co.field_sum(slab, pre, width, rec, n, mask) == sum(
            int.from_bytes(f, "big") for f, c in zip(fields, chosen) if c)

        keys = [rnd.choice((b"a", b"b")) * width for _ in range(n)]
        kslab = b"".join(rnd.randbytes(pre) + k + rnd.randbytes(post)
                         for k in keys)
        assert co.adjacent_differ(kslab, pre, width, rec, n) == sum(
            1 for i in range(1, n) if keys[i] != keys[i - 1])
        assert list(co.same_as_before(kslab, pre, width, rec, n)) == [
            1 if i and keys[i] == keys[i - 1] else 0 for i in range(n)]

        assert co.field_max(slab, pre, width, rec, n) == max(
            int.from_bytes(f, "big") for f in fields)


def test_field_values_are_the_integers_a_loop_reads():
    from array import array
    rng = random.Random(978)
    for _ in range(60):
        pre, width, post = rng.randrange(4), rng.randint(1, 7), \
            rng.randrange(4)
        rec, n = pre + width + post, rng.randrange(40)
        slab = bytes(rng.choice((0, 255, rng.randrange(256)))
                     for _ in range(rec * n))
        want = array("q", (int.from_bytes(slab[i + pre:i + pre + width],
                                          "big")
                           for i in range(0, len(slab), rec)))
        assert co.field_values(slab, pre, width, rec) == want
        # Appending to an array that already holds rows keeps them.
        held = array("q", (5, 6))
        assert co.field_values(slab, pre, width, rec, held) is held
        assert held == array("q", (5, 6)) + want
    with pytest.raises(ValueError):
        co.field_values(b"\0" * 16, 0, 8, 8)


def test_the_largest_field_is_the_one_a_loop_finds():
    # A row left behind on an early byte must stay behind when the best
    # rows hold a zero on the next one: (1,0,0) beats (0,0,7).
    assert co.field_max(bytes((1, 0, 0, 0, 0, 7)), 0, 3, 3, 2) == 0x010000
    assert co.field_max(b"", 0, 3, 3, 0) == 0
    rnd = random.Random(20261128)
    for trial in range(2000):
        width = rnd.randrange(1, 6)
        pre, post = rnd.randrange(3), rnd.randrange(3)
        n = rnd.randrange(1, 12)
        # Bytes from a tiny alphabet, zero included: ties on every byte.
        fields = [bytes(rnd.choice((0, 0, 1, 2, 255)) for _ in range(width))
                  for _ in range(n)]
        slab = b"".join(rnd.randbytes(pre) + f + rnd.randbytes(post)
                        for f in fields)
        assert co.field_max(slab, pre, width, pre + width + post, n) == max(
            int.from_bytes(f, "big") for f in fields), trial


# ---------------------------------------------------------------------------
# the fusion of the spender array
# ---------------------------------------------------------------------------

def _reference_fuse_spender_of(store, n_out, cut_tx=None):
    """outpoint_index._fuse_spender_of as it was written before the
    slab road (v3.4.5), slot by slot."""
    state = store.state
    old_slots = state["files"].get("spender_of")
    old_extra = state["files"].get("spend_extra")

    todo = [] if cut_tx is not None else store.run_sources("spends")
    slab = budgeted_slab(len(todo) + 1)
    edges = heapq.merge(*[store.read(p, oi.SPEND_REC, sha, slab)
                          for p, sha in todo])

    n_old = old_slots["records"] if old_slots is not None else 0
    slots = (store.read(store.path(old_slots["file"]), oi.SPENDER_REC,
                        old_slots["sha256"], slab)
             if old_slots is not None else iter(()))
    extra = oi._read_extra(store, old_extra)

    gen = state["generation"] + 1
    slot_name = f"spender_of_g{gen:04d}.bin"
    extra_name = f"spend_extra_g{gen:04d}.bin"
    cut5 = None if cut_tx is None else cut_tx.to_bytes(ORD, "big")

    head = next(edges, None)
    marked = n_extra = 0
    slot_sha, extra_sha = hashlib.sha256(), hashlib.sha256()
    with open(store.path(slot_name), "wb") as sf, \
            open(store.path(extra_name), "wb") as ef:
        sbuf, ebuf = bytearray(), bytearray()
        for o in range(n_out):
            o5_ = o.to_bytes(ORD, "big")
            known = []
            if o < n_old:
                v = next(slots)
                if v == MANY:
                    known = list(extra.get(o5_, ()))
                elif v != UNSPENT:
                    known = [v]
            while head is not None and head[:ORD] == o5_:
                known.append(head[ORD:])
                head = next(edges, None)
            if cut5 is not None:
                known = [s for s in known if s < cut5]

            known.sort()
            if not known:
                sbuf += UNSPENT
            elif len(known) == 1:
                sbuf += known[0]
            else:
                sbuf += MANY
                marked += 1
                for s in known:
                    ebuf += o5_ + s
                    n_extra += 1
        slot_sha.update(sbuf)
        sf.write(sbuf)
        extra_sha.update(ebuf)
        ef.write(ebuf)
    for _ in slots:
        pass
    if head is not None:
        raise oi.OutpointError("a spend names an output past the index")

    delete = []
    for logical in ("spender_of", "spend_extra"):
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


# Cuts a random draw seldom gives: zero, one, a first significant byte of
# 0xFF, a field of all 0xFF but the last bit, byte boundaries.
TRICKY_CUTS = (0, 1, 255, 256, 65535, 0x00FFFFFFFF, 0xFF00000000,
               0xFFFFFFFFFE)


def _spender(rnd, cut):
    """A spender ordinal: near the cut, small, or anywhere."""
    k = rnd.randrange(4)
    if k == 0:                       # never the marker, 2^40-1
        return min((1 << 40) - 2, max(1, cut + rnd.randrange(-3, 4)))
    if k == 1:
        return rnd.randrange(1, 400)
    return rnd.randrange(1, (1 << 40) - 1)


def _spender_world(rnd, rewind):
    """(n_old, n_out, cut, old slots, extra records, runs): a previous
    generation with unspent slots, single spenders and markers (with
    their spenders in spend_extra, and once in a while a marker whose
    spenders are missing), plus runs of new edges that land on unspent
    slots, on spent ones and on markers, several on one output."""
    n_old = rnd.randrange(0, 120)
    if rewind:
        n_out = rnd.randrange(0, n_old + 1)
    else:
        n_out = n_old + rnd.randrange(0, 40)
    cut = rnd.choice((rnd.randrange(1, 400), rnd.randrange(1, 1 << 40),
                      rnd.choice(TRICKY_CUTS)))
    slots, extra = [], []
    for o in range(n_old):
        k = rnd.randrange(10)
        if k < 4:
            slots.append(UNSPENT)
        elif k < 9:
            slots.append(o5(_spender(rnd, cut)))
        else:
            slots.append(MANY)
            if rnd.random() < 0.9:
                for s in sorted({_spender(rnd, cut)
                                 for _ in range(rnd.randrange(2, 4))}):
                    extra.append(o5(o) + o5(s))
    runs = []
    if not rewind:
        for _ in range(rnd.randrange(0, 4)):
            run = []
            for _ in range(rnd.randrange(0, 30)):
                if not n_out:
                    break
                o = rnd.randrange(n_out)
                run.append(o5(o) + o5(_spender(rnd, cut)))
            runs.append(run)
    extra.sort()
    return n_old, n_out, cut, slots, extra, runs


def _spender_store(d, world):
    n_old, n_out, cut, slots, extra, runs = world
    os.makedirs(d, exist_ok=True)
    state = {"runs": [], "files": {}, "caches": {}, "generation": 3}
    store = GenStore(d, state, label="index", error=oi.OutpointError)
    if n_old or slots:
        blob = b"".join(slots)
        with open(store.path("spender_of_g0003.bin"), "wb") as f:
            f.write(blob)
        state["files"]["spender_of"] = {
            "file": "spender_of_g0003.bin", "records": n_old,
            "sha256": hashlib.sha256(blob).hexdigest()}
        eblob = b"".join(extra)
        with open(store.path("spend_extra_g0003.bin"), "wb") as f:
            f.write(eblob)
        state["files"]["spend_extra"] = {
            "file": "spend_extra_g0003.bin", "records": len(extra),
            "sha256": hashlib.sha256(eblob).hexdigest()}
    store.make_runs_dir()
    for i, run in enumerate(runs):
        if run:
            store.write_run(f"run_{i:06d}_spends.bin", "spends", list(run))
    return store


def _outcome(store, got):
    marked, delete = got
    st = store.state
    out = {"marked": marked,
           "delete": sorted(os.path.relpath(p, store.dir) for p in delete),
           "files": st["files"], "runs": st["runs"],
           "generation": st["generation"]}
    for logical in ("spender_of", "spend_extra"):
        with open(store.path(st["files"][logical]["file"]), "rb") as f:
            out[logical + "_bytes"] = f.read()
    return out


@pytest.mark.parametrize("rewind", [False, True])
def test_the_spender_fusion_writes_what_the_slot_loop_wrote(tmp, rewind):
    rnd = random.Random(7 + rewind)
    for trial in range(300):
        world = _spender_world(rnd, rewind)
        cut = world[2] if rewind else None
        a = _spender_store(os.path.join(tmp, f"a{trial}"), world)
        b = _spender_store(os.path.join(tmp, f"b{trial}"), world)
        want = _outcome(a, _reference_fuse_spender_of(a, world[1], cut))
        slab = oi.SPENDER_REC * rnd.randrange(1, 23)
        got = _outcome(b, oi._fuse_spender_of(b, world[1], cut,
                                              slab_bytes=slab))
        assert got == want, (trial, rewind, slab)


def test_the_spender_fusion_still_proves_the_previous_generation(tmp):
    """The old file is read to its end on a rewind too: a flipped byte
    in the part being cut is still a refusal, not a new generation."""
    rnd = random.Random(11)
    world = None
    while world is None or world[0] < 10 or world[1] > world[0] - 5:
        world = _spender_world(rnd, rewind=True)
    store = _spender_store(tmp, world)
    path = store.path(store.state["files"]["spender_of"]["file"])
    with open(path, "r+b") as f:
        f.seek(os.path.getsize(path) - 1)
        last = f.read(1)
        f.seek(-1, os.SEEK_CUR)
        f.write(bytes([last[0] ^ 1]))
    with pytest.raises(oi.OutpointError, match="sha256 mismatch"):
        oi._fuse_spender_of(store, world[1], world[2],
                            slab_bytes=oi.SPENDER_REC * 3)


def test_the_spender_fusion_refuses_runs_out_of_order(tmp):
    """The slot loop could never meet an edge below its position and
    refused it at the end; by position it would land on a slot already
    written, so the slab road refuses it where it sees it."""
    world = (0, 20, 5, [], [],
             [[o5(9) + o5(3), o5(4) + o5(2)]])         # 9 then 4
    store = _spender_store(tmp, world)
    store.make_runs_dir()
    name = "run_000009_spends.bin"
    blob = b"".join(world[5][0])                       # NOT sorted
    with open(store.run_path(name), "wb") as f:
        f.write(blob)
    store.state["runs"] = [{"name": name, "category": "spends",
                            "records": 2,
                            "sha256": hashlib.sha256(blob).hexdigest(),
                            "bytes": len(blob)}]
    with pytest.raises(oi.OutpointError, match="out of order"):
        oi._fuse_spender_of(store, 20, slab_bytes=oi.SPENDER_REC * 100)


def _unsorted_run(store, edges):
    """A spends run written as given, NOT sorted, and named in the state
    with its true digest: what a producer bug would leave behind."""
    store.make_runs_dir()
    name = "run_000009_spends.bin"
    blob = b"".join(edges)
    with open(store.run_path(name), "wb") as f:
        f.write(blob)
    store.state["runs"] = [{"name": name, "category": "spends",
                            "records": len(edges),
                            "sha256": hashlib.sha256(blob).hexdigest(),
                            "bytes": len(blob)}]


@pytest.mark.parametrize("marker", [False, True])
def test_runs_out_of_order_are_refused_over_a_previous_generation(
        tmp, marker):
    """The two roads an append takes over slots it already had: the
    plain one (no marker in the piece) and the general one (a marker
    beside the edges). An edge below the last one, in the same piece or
    in an earlier one, would otherwise land on a slot already written."""
    slots = [UNSPENT] * 20
    if marker:
        slots[2] = MANY
    for edges, slab in (([o5(9) + o5(3), o5(4) + o5(2)], 100),   # one piece
                        ([o5(12) + o5(3), o5(4) + o5(2)], 10)):  # two
        d = os.path.join(tmp, f"{marker}-{slab}")
        store = _spender_store(d, (20, 20, 5, slots, [], []))
        _unsorted_run(store, edges)
        with pytest.raises(oi.OutpointError, match="out of order"):
            oi._fuse_spender_of(store, 20,
                                slab_bytes=oi.SPENDER_REC * slab)


def test_an_edge_past_the_last_output_is_refused(tmp):
    """Carried from piece to piece, the edge past n_out must still be
    there at the end to be refused, on both kinds of piece."""
    for n_old, slab in ((0, 3), (12, 3), (12, 100)):
        d = os.path.join(tmp, f"{n_old}-{slab}")
        store = _spender_store(d, (n_old, 12, 5, [UNSPENT] * n_old, [],
                                   [[o5(3) + o5(1), o5(12) + o5(2)]]))
        with pytest.raises(oi.OutpointError, match="past the 12"):
            oi._fuse_spender_of(store, 12,
                                slab_bytes=oi.SPENDER_REC * slab)


@pytest.mark.parametrize("claimed", [7, 11])
def test_a_state_that_miscounts_the_slots_is_refused(tmp, claimed):
    """The file is the one the digest describes, but the state says it
    holds more or fewer slots: corrupt state. The slot loop used the
    first n slots in silence (fewer) or stopped with StopIteration
    (more); both are refusals now."""
    store = _spender_store(tmp, (9, 12, 5, [o5(4)] * 9, [], []))
    store.state["files"]["spender_of"]["records"] = claimed
    with pytest.raises(oi.OutpointError, match="corrupt state"):
        oi._fuse_spender_of(store, 12, slab_bytes=oi.SPENDER_REC * 4)


def test_checked_slabs_are_the_records_of_read_fixed(tmp):
    rnd = random.Random(3)
    path = os.path.join(tmp, "f.bin")
    for rec in (1, 5, 7, 37):
        blob = rnd.randbytes(rec * rnd.randrange(0, 50))
        with open(path, "wb") as f:
            f.write(blob)
        sha = hashlib.sha256(blob).hexdigest()
        slabs = list(read_checked_slabs(path, rec, sha, rec * 4))
        assert b"".join(slabs) == blob
        assert all(len(s) % rec == 0 for s in slabs)
        assert b"".join(read_fixed(path, rec, sha, rec * 4)) == blob
        if blob:
            with pytest.raises(RuntimeError, match="sha256 mismatch"):
                list(read_checked_slabs(path, rec, "0" * 64, rec * 4))


# ---------------------------------------------------------------------------
# the derivatives: the re-read of the spender array
# ---------------------------------------------------------------------------

from nodsig import derivatives as dv                      # noqa: E402

HIST = dv.HIST_REC


def _reference_owned(slots, start, cycle_base5):
    """derivatives._phase_scan's next_spend as it was (v3.4.5): one step
    per slot from the cursor, the marker refused where it stands. Gives
    the (ordinal, slot) it stopped at, then the final cursor."""
    out, pos = [], start
    for slot in slots[start:]:
        if slot == MANY:
            out.append((pos, "refused"))
            return out
        if slot != UNSPENT and slot >= cycle_base5:
            out.append((pos, slot))
        pos += 1
    out.append((pos, None))
    return out


class _FakeIndex:
    def __init__(self, d, blob):
        self.dir = d
        with open(os.path.join(d, "spender_of_g0001.bin"), "wb") as f:
            f.write(blob)
        self.build = {"files": {"spender_of": {
            "file": "spender_of_g0001.bin",
            "sha256": hashlib.sha256(blob).hexdigest()}}}


def test_the_cycle_finds_the_edges_the_slot_loop_found(tmp):
    rnd = random.Random(17)
    for trial in range(300):
        cut = rnd.choice((0, rnd.randrange(1, 400),
                          rnd.randrange(1, 1 << 40), rnd.choice(TRICKY_CUTS)))
        n = rnd.randrange(0, 120)
        slots = []
        for _ in range(n):
            k = rnd.randrange(10)
            slots.append(UNSPENT if k < 4 else MANY if k == 9 and
                         rnd.random() < 0.2 else o5(_spender(rnd, cut)))
        start = rnd.randrange(0, n + 1)
        d = os.path.join(tmp, str(trial))
        os.makedirs(d)
        index = _FakeIndex(d, b"".join(slots))
        want = _reference_owned(slots, start, o5(cut))
        got = []
        for pos, slot in dv._owned_slots(index, start, o5(cut),
                                         slab_bytes=5 * rnd.randrange(1, 9)):
            if slot == MANY:
                got.append((pos, "refused"))
                break
            got.append((pos, slot))
        assert got == want, (trial, cut, start)


def test_the_cycle_still_proves_the_spender_array(tmp):
    blob = b"".join(o5(v) for v in (0, 7, 0, 9, 3))
    index = _FakeIndex(tmp, blob)
    index.build["files"]["spender_of"]["sha256"] = "0" * 64
    with pytest.raises(oi.OutpointError, match="sha256 mismatch"):
        list(dv._owned_slots(index, 0, o5(5), slab_bytes=10))
    # A resumed walk cannot be checked and is not: the seal closes it.
    assert list(dv._owned_slots(index, 1, o5(5), slab_bytes=10)) == [
        (1, o5(7)), (3, o5(9)), (5, None)]


# ---------------------------------------------------------------------------
# the derivatives: the seal's totals
# ---------------------------------------------------------------------------

def _history_rows(rnd, n, cut_out=None, cut_tx=None):
    """Sorted history rows: a few locks with runs of rows long enough to
    cross small slabs, unspent and spent rows, values up to 2^56-1,
    spenders and outputs on both sides of the cuts."""
    locks = sorted({rnd.choice((b"\x00" * 20, b"\xff" * 20,
                                rnd.randbytes(20), rnd.randbytes(1) * 20))
                    for _ in range(rnd.randrange(1, 6))})
    rows = set()
    for _ in range(n):
        lock = rnd.choice(locks)
        if cut_out is not None and rnd.random() < 0.5:
            out = min((1 << 40) - 1, max(0, cut_out + rnd.randrange(-4, 5)))
        else:
            out = rnd.randrange(1 << rnd.choice((8, 16, 40)))
        k = rnd.randrange(4)
        if k == 0:
            sp = 0
        elif cut_tx is not None and k == 1:
            sp = min((1 << 40) - 2, max(1, cut_tx + rnd.randrange(-4, 5)))
        else:
            sp = rnd.randrange(1, (1 << 40) - 1)
        val = rnd.choice((0, 1, 546, rnd.randrange(1 << 56), (1 << 56) - 1))
        rows.add((lock, out, sp, val))
    # one row per (lock, out): what a deduplicating fusion leaves
    uniq = {}
    for lock, out, sp, val in sorted(rows):
        uniq[(lock, out)] = (sp, val)
    return [lock + o5(out) + o5(sp) + val.to_bytes(7, "big")
            for (lock, out), (sp, val) in sorted(uniq.items())]


def _reference_history_totals(rows):
    locks = spent_rows = spent_sats = 0
    prev = None
    for rec in rows:
        if rec[:dv.HIST_KEY] != prev:
            locks += 1
            prev = rec[:dv.HIST_KEY]
        if rec[25:30] != UNSPENT:
            spent_rows += 1
            spent_sats += int.from_bytes(rec[dv.HIST_VAL:], "big")
    return locks, spent_rows, spent_sats


def test_the_seal_counts_what_the_row_loop_counted(tmp):
    rnd = random.Random(29)
    path = os.path.join(tmp, "h.bin")
    for trial in range(300):
        rows = _history_rows(rnd, rnd.randrange(0, 80))
        blob = b"".join(rows)
        with open(path, "wb") as f:
            f.write(blob)
        got = dv._history_totals(path, hashlib.sha256(blob).hexdigest(),
                                 slab_bytes=HIST * rnd.randrange(1, 9))
        assert got == _reference_history_totals(rows), trial

        fees = [rnd.choice((0, 1, rnd.randrange(1 << 56), (1 << 56) - 1))
                for _ in range(rnd.randrange(0, 50))]
        fblob = b"".join(v.to_bytes(dv.FEE_REC, "big") for v in fees)
        with open(path, "wb") as f:
            f.write(fblob)
        digest, total = dv._fee_total(path, dv.FEE_REC * rnd.randrange(1, 9))
        assert (digest.hexdigest(), total) == (
            hashlib.sha256(fblob).hexdigest(), sum(fees)), trial


def test_the_seal_still_proves_the_history(tmp):
    rows = _history_rows(random.Random(2), 30)
    path = os.path.join(tmp, "h.bin")
    with open(path, "wb") as f:
        f.write(b"".join(rows))
    with pytest.raises(oi.OutpointError, match="sha256 mismatch"):
        dv._history_totals(path, "0" * 64, slab_bytes=HIST * 4)


# ---------------------------------------------------------------------------
# the derivatives: the rewind of history
# ---------------------------------------------------------------------------

def _reference_rewind_sift(n_out_cut, n_tx_cut):
    """derivatives.run_rewind's per-row sift as it was (v3.4.5)."""
    out_cut = n_out_cut.to_bytes(ORD, "big")
    tx_cut = n_tx_cut.to_bytes(ORD, "big")
    spent = [0]

    def sift(rec):
        if rec[dv.HIST_KEY:dv.HIST_DEDUP] >= out_cut:
            return None
        if rec[dv.HIST_DEDUP:dv.HIST_DEDUP + ORD] >= tx_cut:
            rec = rec[:dv.HIST_DEDUP] + UNSPENT + rec[30:]
        elif rec[dv.HIST_DEDUP:dv.HIST_DEDUP + ORD] != UNSPENT:
            spent[0] += int.from_bytes(rec[dv.HIST_VAL:], "big")
        return bytes(rec)
    return sift, spent


def _history_store(d, rows):
    os.makedirs(d, exist_ok=True)
    state = {"runs": [], "files": {}, "caches": {}, "generation": 5}
    store = GenStore(d, state, label="derived", error=oi.OutpointError)
    blob = b"".join(rows)
    with open(store.path("history_g0005.bin"), "wb") as f:
        f.write(blob)
    with open(store.path("history_g0005.lad"), "wb") as f:
        f.write(b"")
    state["files"]["history"] = {"file": "history_g0005.bin",
                                 "records": len(rows),
                                 "sha256": hashlib.sha256(blob).hexdigest()}
    state["caches"]["history"] = {"file": "history_g0005.lad",
                                  "every": 3, "sha256": "x"}
    return store


def _fused_outcome(store, got):
    dups, delete = got
    st = store.state
    out = {"dups": dups, "files": st["files"], "caches": st["caches"],
           "generation": st["generation"],
           "delete": sorted(os.path.relpath(p, store.dir) for p in delete)}
    for what in ("files", "caches"):
        with open(store.path(st[what]["history"]["file"]), "rb") as f:
            out[what + "_bytes"] = f.read()
    return out


def test_the_rewind_writes_what_the_row_sift_wrote(tmp, monkeypatch):
    from nodsig import genstore
    rnd = random.Random(31)
    for trial in range(300):
        cut_out = rnd.choice((rnd.randrange(1, 300),
                              rnd.randrange(1, 1 << 40),
                              rnd.choice(TRICKY_CUTS)))
        cut_tx = rnd.choice((rnd.randrange(1, 300),
                             rnd.randrange(1, 1 << 40),
                             rnd.choice(TRICKY_CUTS)))
        rows = _history_rows(rnd, rnd.randrange(0, 80), cut_out, cut_tx)
        spec = (HIST, dv.HIST_KEY, rnd.randrange(1, 5))
        a = _history_store(os.path.join(tmp, f"a{trial}"), rows)
        b = _history_store(os.path.join(tmp, f"b{trial}"), rows)
        sift, want_spent = _reference_rewind_sift(cut_out, cut_tx)
        want = _fused_outcome(a, a.fuse("history", spec, "history",
                                        dedup="last",
                                        dedup_len=dv.HIST_DEDUP, sift=sift))
        monkeypatch.setattr(genstore, "IO_CHUNK", HIST * rnd.randrange(1, 9))
        sift_slab, got_spent = dv._history_rewind_sift(cut_out, cut_tx)
        got = _fused_outcome(b, b.fuse("history", spec, "history",
                                       dedup="last",
                                       dedup_len=dv.HIST_DEDUP,
                                       sift_slab=sift_slab))
        monkeypatch.undo()
        assert got == want, trial
        assert got_spent == want_spent, trial


def test_a_slab_sift_refuses_what_its_road_cannot_say(tmp):
    rows = _history_rows(random.Random(5), 20)
    spec = (HIST, dv.HIST_KEY, 4)
    keep = lambda slab: slab                                 # noqa: E731
    store = _history_store(os.path.join(tmp, "a"), rows)
    store.make_runs_dir()
    store.write_run("run_000001_history.bin", "history", [rows[0]])
    with pytest.raises(ValueError, match="no runs"):
        store.fuse("history", spec, "history", dedup="last",
                   dedup_len=dv.HIST_DEDUP, sift_slab=keep)
    # Two rows with one (lock, out) in a deduplicated generation is
    # corruption: the per-record road would drop one in silence.
    from nodsig import genstore
    twin = rows[:5] + [rows[4]] + rows[5:]
    for slab_rows in (64, 5):              # inside a slab, then across two
        store = _history_store(os.path.join(tmp, f"b{slab_rows}"), twin)
        old = genstore.IO_CHUNK
        genstore.IO_CHUNK = HIST * slab_rows
        try:
            with pytest.raises(oi.OutpointError, match="share their key"):
                store.fuse("history", spec, "history", dedup="last",
                           dedup_len=dv.HIST_DEDUP, sift_slab=keep)
        finally:
            genstore.IO_CHUNK = old


# ---------------------------------------------------------------------------
# The rewind of the resolver (txid_index): a txid goes when the outputs
# it created are at or above the cut.
# ---------------------------------------------------------------------------

TXID = oi.RESOLVER_REC


def _reference_txid_sift(n_out_cut):
    """outpoint_index.run_rewind's per-record sift as it was (v3.4.6)."""
    cut5 = n_out_cut.to_bytes(ORD, "big")
    return lambda r: r if r[32:32 + ORD] < cut5 else None


def _txid_rows(rnd, n, cut):
    """Resolver records sorted by txid, their first output on both sides
    of the cut and on it."""
    txids = sorted({rnd.randbytes(32) for _ in range(n)})
    rows = []
    for t in txids:
        first = rnd.choice((cut, max(cut - 1, 0), min(cut + 1, (1 << 40) - 1),
                            rnd.randrange(0, 300), rnd.randrange(1 << 40),
                            rnd.choice(TRICKY_CUTS), (1 << 40) - 1))
        rows.append(t + o5(first) + rnd.randrange(1, 1 << 24).to_bytes(3, "big"))
    return rows


def _txid_store(d, rows):
    os.makedirs(d, exist_ok=True)
    state = {"runs": [], "files": {}, "caches": {}, "generation": 5}
    store = GenStore(d, state, label="index", error=oi.OutpointError)
    blob = b"".join(rows)
    with open(store.path("txid_index_g0005.bin"), "wb") as f:
        f.write(blob)
    with open(store.path("txid_index_g0005.lad"), "wb") as f:
        f.write(b"")
    state["files"]["txid_index"] = {
        "file": "txid_index_g0005.bin", "records": len(rows),
        "sha256": hashlib.sha256(blob).hexdigest()}
    state["caches"]["txid_index"] = {"file": "txid_index_g0005.lad",
                                     "every": 3, "sha256": "x"}
    return store


def _txid_outcome(store, got):
    dups, delete = got
    st = store.state
    out = {"dups": dups, "files": st["files"], "caches": st["caches"],
           "generation": st["generation"],
           "delete": sorted(os.path.relpath(p, store.dir) for p in delete)}
    for what in ("files", "caches"):
        with open(store.path(st[what]["txid_index"]["file"]), "rb") as f:
            out[what + "_bytes"] = f.read()
    return out


def test_the_resolver_rewind_writes_what_the_record_sift_wrote(
        tmp, monkeypatch):
    from nodsig import genstore
    rnd = random.Random(47)
    kept_some = dropped_some = False
    for trial in range(300):
        cut = rnd.choice((rnd.randrange(1, 300), rnd.randrange(1, 1 << 40),
                          rnd.choice(TRICKY_CUTS)))
        rows = _txid_rows(rnd, rnd.randrange(0, 80), cut)
        spec = (TXID, 32, rnd.randrange(1, 5))
        a = _txid_store(os.path.join(tmp, f"a{trial}"), rows)
        b = _txid_store(os.path.join(tmp, f"b{trial}"), rows)
        want = _txid_outcome(a, a.fuse("txid_index", spec, "txids",
                                       dedup="last",
                                       sift=_reference_txid_sift(cut)))
        monkeypatch.setattr(genstore, "IO_CHUNK", TXID * rnd.randrange(1, 9))
        got = _txid_outcome(b, b.fuse("txid_index", spec, "txids",
                                      dedup="last",
                                      sift_slab=oi._txid_rewind_sift(cut)))
        monkeypatch.undo()
        assert got == want, trial
        kept = got["files"]["txid_index"]["records"]
        kept_some = kept_some or kept > 0
        dropped_some = dropped_some or kept < len(rows)
    assert kept_some and dropped_some


def test_the_resolver_rewind_still_proves_the_resolver(tmp):
    rows = _txid_rows(random.Random(3), 40, 1000)
    store = _txid_store(os.path.join(tmp, "a"), rows)
    path = store.path("txid_index_g0005.bin")
    with open(path, "r+b") as f:
        f.seek(TXID * 17 + 5)
        byte = f.read(1)
        f.seek(TXID * 17 + 5)
        f.write(bytes([byte[0] ^ 1]))
    with pytest.raises(oi.OutpointError):
        store.fuse("txid_index", (TXID, 32, 4), "txids", dedup="last",
                   sift_slab=oi._txid_rewind_sift(1000))


# ---------------------------------------------------------------------------
# The tallies of the nonce census: six numbers of the fused file.
# ---------------------------------------------------------------------------

def _reference_tallies(records):
    """nonces._tallies' per-record loop as it was (v3.4.6)."""
    ecdsa = schnorr = n = 0
    groups = sightings = 0
    top = 0
    in_run = 0
    last = None
    for rec in records:
        n += 1
        flags = rec[nn.REC - 1]
        if flags & nn.FLAG_ECDSA:
            ecdsa += 1
        if flags & nn.FLAG_SCHNORR:
            schnorr += 1
        h = int.from_bytes(rec[nn.POINT_LEN:nn.POINT_LEN + nn.HEIGHT_BYTES],
                           "big")
        if h > top:
            top = h
        point = rec[:nn.POINT_LEN]
        if point == last:
            sightings += 1
            if in_run == 0:
                groups += 1
            in_run += 1
        else:
            in_run = 0
            last = point
    return {"records": n, "ecdsa": ecdsa, "schnorr": schnorr,
            "repeated_points": groups, "repeat_sightings": sightings,
            "highest_height": top}


def _census(d, records):
    os.makedirs(d, exist_ok=True)
    blob = b"".join(records)
    with open(os.path.join(d, "nonces_g0001.bin"), "wb") as f:
        f.write(blob)
    state = {"files": {nn.LOGICAL: {
        "file": "nonces_g0001.bin", "records": len(records),
        "sha256": hashlib.sha256(blob).hexdigest()}}}
    return state


def _census_records(rnd, n):
    """Sorted records with points that repeat (runs of every length, so
    that they open, go on and close across slab boundaries), heights on
    the byte boundaries, and every value of the flags byte."""
    pool = [rnd.randbytes(nn.POINT_LEN)
            for _ in range(max(1, n // rnd.choice((1, 2, 5, 30))))]
    if rnd.random() < 0.3:
        pool += [pool[0][:-1] + bytes([pool[0][-1] ^ 1]),   # one bit apart
                 bytes(nn.POINT_LEN), b"\xff" * nn.POINT_LEN]
    heights = (0, 1, 255, 256, 65535, 65536, (1 << 24) - 1)
    out = []
    for _ in range(n):
        h = rnd.choice((rnd.choice(heights), rnd.randrange(1 << 24),
                        rnd.randrange(300)))
        out.append(rnd.choice(pool) + h.to_bytes(nn.HEIGHT_BYTES, "big")
                   + bytes([rnd.randrange(256)]))
    out.sort()
    return out


def test_the_tallies_count_what_the_record_loop_counted(tmp, monkeypatch):
    rnd = random.Random(53)
    repeats = False
    for trial in range(400):
        records = _census_records(rnd, rnd.randrange(1, 90))
        d = os.path.join(tmp, f"n{trial}")
        state = _census(d, records)
        monkeypatch.setattr(nn, "TALLY_SLAB",
                            nn.REC * rnd.choice((1, 2, 3, 7, 64, 1000)))
        got = nn._tallies(d, state)
        monkeypatch.undo()
        want = _reference_tallies(records)
        assert got == want, trial
        repeats = repeats or want["repeated_points"] > 1
    assert repeats


def test_the_tallies_of_nothing_are_zeros(tmp):
    d = os.path.join(tmp, "empty")
    assert nn._tallies(d, _census(d, [])) == _reference_tallies([])
    assert nn._tallies(d, {"files": {}}) == _reference_tallies([])


def test_the_tallies_still_prove_the_census(tmp):
    records = _census_records(random.Random(7), 50)
    d = os.path.join(tmp, "bad")
    state = _census(d, records)
    with open(os.path.join(d, "nonces_g0001.bin"), "r+b") as f:
        f.seek(nn.REC * 20 + 3)
        byte = f.read(1)
        f.seek(nn.REC * 20 + 3)
        f.write(bytes([byte[0] ^ 1]))
    with pytest.raises(nn.NonceError, match="sha256"):
        nn._tallies(d, state)


# ---------------------------------------------------------------------------
# The repeated points of the nonce census: the groups `nonces groups`
# reports and `nonces resolve` re-reads the blocks of.
# ---------------------------------------------------------------------------

def _reference_groups(records, min_count, keep):
    """nonces.run_groups' per-record loop as it was (v3.4.8): what every
    group holds, in the order of the file."""
    groups = []
    current = None
    for rec in records:
        point = rec[:nn.POINT_LEN]
        if current is None or current[0] != point:
            if current is not None and current[1] >= min_count:
                groups.append(tuple(current))
            current = [point, 0, 0, None, None, ()]
        h = int.from_bytes(rec[nn.POINT_LEN:nn.POINT_LEN + nn.HEIGHT_BYTES],
                           "big")
        current[1] += 1
        current[2] |= rec[nn.REC - 1]
        if current[3] is None:
            current[3] = h
        current[4] = h
        if len(current[5]) < keep:
            current[5] += (h,)
    if current is not None and current[1] >= min_count:
        groups.append(tuple(current))
    return groups


def _as_tuples(groups):
    return [(g.point, g.count, g.flags, g.first, g.last, tuple(g.sample))
            for g in groups]


def test_the_groups_by_slab_are_the_groups_of_the_record_loop(
        tmp, monkeypatch):
    rnd = random.Random(61)
    several = carried = False
    for trial in range(400):
        records = _census_records(rnd, rnd.randrange(1, 90))
        d = os.path.join(tmp, f"g{trial}")
        state = _census(d, records)
        rows = rnd.choice((1, 2, 3, 7, 64, 1000))
        min_count = rnd.choice((2, 2, 3, 5))
        keep = rnd.choice((0, 1, 8))
        monkeypatch.setattr(nn, "TALLY_SLAB", nn.REC * rows)
        got, scanned = nn._groups_by_slab(d, state, min_count, keep)
        monkeypatch.undo()
        want = _reference_groups(records, min_count, keep)
        assert _as_tuples(got) == want, trial
        assert scanned == len(records), trial
        several = several or len(want) > 1
        # A run that crosses the end of a slab: the case the walk by
        # slabs has and the walk by records does not.
        carried = carried or any(
            records[i][:nn.POINT_LEN] == records[i - 1][:nn.POINT_LEN]
            for i in range(rows, len(records), rows))
    assert several and carried


def test_a_group_on_the_first_and_on_the_last_row(tmp, monkeypatch):
    a, b, c = (bytes([v]) * nn.POINT_LEN for v in (1, 2, 3))
    rec = lambda p, h, f: p + h.to_bytes(nn.HEIGHT_BYTES, "big") + bytes([f])
    records = [rec(a, 5, 1), rec(a, 9, 2), rec(b, 7, 1),
               rec(c, 2, 1), rec(c, 2, 1), rec(c, 300, 2)]
    for rows in (1, 2, 3, 4, 5, 6, 100):
        d = os.path.join(tmp, f"edge{rows}")
        state = _census(d, records)
        monkeypatch.setattr(nn, "TALLY_SLAB", nn.REC * rows)
        got, scanned = nn._groups_by_slab(d, state, 2, 8)
        monkeypatch.undo()
        assert _as_tuples(got) == [(a, 2, 3, 5, 9, (5, 9)),
                                   (c, 3, 3, 2, 300, (2, 2, 300))], rows
        assert scanned == 6


def test_the_groups_of_nothing_and_of_no_repeat(tmp):
    d = os.path.join(tmp, "empty")
    assert nn._groups_by_slab(d, _census(d, []), 2, 8) == ([], 0)
    assert nn._groups_by_slab(d, {"files": {}}, 2, 8) == ([], 0)
    d = os.path.join(tmp, "single")
    records = sorted(bytes([v]) * nn.REC for v in range(40))
    assert nn._groups_by_slab(d, _census(d, records), 2, 8) == ([], 40)


def test_the_groups_still_prove_the_census(tmp):
    records = _census_records(random.Random(7), 50)
    d = os.path.join(tmp, "badgroups")
    state = _census(d, records)
    with open(os.path.join(d, "nonces_g0001.bin"), "r+b") as f:
        f.seek(nn.REC * 20 + 3)
        byte = f.read(1)
        f.seek(nn.REC * 20 + 3)
        f.write(bytes([byte[0] ^ 1]))
    with pytest.raises(nn.NonceError, match="sha256"):
        nn._groups_by_slab(d, state, 2, 8)


# ---------------------------------------------------------------------------
# The scan of firstreveal: the archive's keys above the sealed height.
# ---------------------------------------------------------------------------

class _ScanStore:
    """What a `_phase_scan` asks of its GenStore, kept in memory: every
    run as it was written and the state as it stood at every write."""

    def __init__(self, state):
        self.state = state
        self.runs = []
        self.states = []

    def make_runs_dir(self):
        pass

    def write_run(self, name, category, records, into=None):
        self.runs.append((name, category, [bytes(r) for r in records]))
        return len(records)

    def write_state(self):
        self.states.append(dict(self.state))


def _reference_firstreveal_scan(store, keys_path, keys_sha, flush_records):
    """firstreveal._phase_scan's per-record loop as it was (v3.4.6),
    without the checkpoint by the clock."""
    from nodsig.recio import read_fixed
    state = store.state
    buf = []
    sealed_to = state["sealed_to"]

    def flush():
        if not buf:
            return
        state["run_seq"] += 1
        name = f"run_{state['run_seq']:06d}_{fr.LOGICAL}.bin"
        store.write_run(name, fr.LOGICAL, buf)
        buf.clear()

    start = state["keys_pos"]
    consumed = start
    expect = keys_sha if start == 0 else None
    for rec in read_fixed(keys_path, fr.KEYS_REC, expect_sha=expect,
                          start_record=start, error=fr.FirstRevealError):
        if int.from_bytes(rec[fr.KEYS_REC - fr.H:], "big") > sealed_to:
            buf.append(bytes(rec[fr.KEYS_REC - fr.H:]) + bytes(rec[:fr.KEY]))
        consumed += 1
        if len(buf) >= flush_records:
            flush()
            state["keys_pos"] = consumed
            store.write_state()
    flush()
    state["keys_pos"] = consumed
    store.write_state()


def _keys_file(path, rnd, n, sealed_to):
    top = (1 << (8 * fr.H)) - 1
    rows = []
    for d in sorted({rnd.randbytes(fr.KEY) for _ in range(n)}):
        h = rnd.choice((sealed_to, min(sealed_to + 1, top),
                        max(sealed_to - 1, 0), rnd.randrange(300),
                        rnd.randrange(top + 1), 0, top,
                        rnd.choice((255, 256, 65535, 65536))))
        rows.append(d + rnd.randbytes(fr.KEYS_REC - fr.KEY - fr.H)
                    + h.to_bytes(fr.H, "big"))
    blob = b"".join(rows)
    with open(path, "wb") as f:
        f.write(blob)
    return len(rows), hashlib.sha256(blob).hexdigest()


def test_the_firstreveal_scan_writes_what_the_record_loop_wrote(
        tmp, monkeypatch):
    rnd = random.Random(59)
    top = (1 << (8 * fr.H)) - 1
    emitted = skipped = resumed = False
    for trial in range(400):
        sealed_to = rnd.choice((0, 0, rnd.randrange(300), rnd.randrange(top),
                                255, 256, 65535, 65536, top - 1, top))
        path = os.path.join(tmp, f"k{trial}.bin")
        n, sha = _keys_file(path, rnd, rnd.randrange(0, 90), sealed_to)
        flush = rnd.choice((1, 2, 5, 1000))
        # A fresh scan, then one resumed from every state the first wrote.
        starts = [{"keys_pos": 0, "run_seq": 0, "sealed_to": sealed_to}]
        while starts:
            st = starts.pop()
            a, b = _ScanStore(dict(st)), _ScanStore(dict(st))
            _reference_firstreveal_scan(a, path, sha, flush)
            monkeypatch.setattr(fr, "SCAN_SLAB",
                                fr.KEYS_REC * rnd.choice((1, 2, 3, 7, 64)))
            fr._phase_scan(b, path, sha, flush)
            monkeypatch.undo()
            assert (b.runs, b.states, b.state) == (a.runs, a.states,
                                                   a.state), trial
            rows = sum(len(r[2]) for r in a.runs)
            emitted = emitted or rows > 0
            skipped = skipped or rows < n - st["keys_pos"]
            if st["keys_pos"] == 0:
                for mid in a.states[:-1]:
                    if 0 < mid["keys_pos"] < n:
                        starts.append({"keys_pos": mid["keys_pos"],
                                       "run_seq": mid["run_seq"],
                                       "sealed_to": sealed_to})
                        resumed = True
    assert emitted and skipped and resumed


def test_the_firstreveal_scan_still_proves_the_keys(tmp):
    path = os.path.join(tmp, "k.bin")
    n, sha = _keys_file(path, random.Random(9), 60, 1000)
    with open(path, "r+b") as f:
        f.seek(fr.KEYS_REC * 30 + 2)
        byte = f.read(1)
        f.seek(fr.KEYS_REC * 30 + 2)
        f.write(bytes([byte[0] ^ 1]))
    store = _ScanStore({"keys_pos": 0, "run_seq": 0, "sealed_to": 1000})
    with pytest.raises(fr.FirstRevealError, match="sha256"):
        fr._phase_scan(store, path, sha, 1000)


# ---------------------------------------------------------------------------
# The join of resolve: raw spends against the resolver, read by slabs.
# ---------------------------------------------------------------------------

def _reference_resolve_join(spends, resolver, tolerate_unresolved, totals):
    """outpoint_index.resolve_join's per-record loop as it was (v3.4.6):
    the resolver one record at a time."""
    r_iter = iter(resolver)
    r = next(r_iter, None)
    cached_txid = None
    first_out = n_out = 0
    for s in spends:
        ptxid = s[:32]
        if ptxid != cached_txid:
            while r is not None and r[:32] < ptxid:
                r = next(r_iter, None)
            if r is None or r[:32] > ptxid:
                totals["unresolved_spends"] += 1
                if tolerate_unresolved:
                    continue
                raise oi.OutpointError("unknown txid")
            cached_txid = ptxid
            first_out = int.from_bytes(r[32:37], "big")
            n_out = int.from_bytes(r[37:40], "big")
        vout = int.from_bytes(s[32:36], "big")
        if vout >= n_out:
            raise oi.OutpointError("vout past the output count")
        yield (first_out + vout).to_bytes(ORD, "big") + s[36:41]
    for _ in r_iter:
        pass


def _join_world(rnd):
    """A resolver and raw spends sorted as the build sorts them: spends
    of txids the resolver holds (one or many each, dense or sparse),
    and, when asked, of txids it does not: below its first, between two
    of its own, a bit apart from one, above its last."""
    n = rnd.randrange(1, 70)
    txids = sorted({rnd.randbytes(1) * rnd.choice((1, 32)) + rnd.randbytes(31)
                    for _ in range(n)})
    txids = sorted({t[:32] for t in txids})
    rows, first = [], rnd.randrange(1 << 30)
    for t in txids:
        n_out = rnd.randrange(1, 5)
        rows.append(t + o5(first) + n_out.to_bytes(3, "big"))
        first += n_out
    spends = []
    density = rnd.choice((0.05, 0.5, 3.0))
    for _ in range(int(len(rows) * density) + rnd.randrange(3)):
        r = rnd.choice(rows)
        spends.append(r[:32]
                      + rnd.randrange(int.from_bytes(r[37:40], "big"))
                      .to_bytes(4, "big") + o5(rnd.randrange(1 << 40)))
    kind = rnd.choice(("clean", "clean", "strangers", "bad vout"))
    if kind == "strangers":
        held = set(txids)
        for _ in range(rnd.randrange(1, 6)):
            t = rnd.choice((bytes(32), b"\xff" * 32, rnd.randbytes(32),
                            txids[0][:-1] + bytes([txids[0][-1] ^ 1]),
                            rnd.choice(txids)[:5] + rnd.randbytes(27)))
            if t not in held:
                for _ in range(rnd.randrange(1, 3)):
                    spends.append(t + (0).to_bytes(4, "big")
                                  + o5(rnd.randrange(1 << 40)))
    if kind == "bad vout":
        r = rnd.choice(rows)
        spends.append(r[:32] + r[37:40].rjust(4, b"\x00") + o5(7))
    spends.sort()
    return rows, spends, kind


def _join_outcome(join, spends, resolver, tolerate):
    """What a join yields before it ends or refuses, how it ended, what
    it counted, and whether it read its resolver to the end."""
    totals = {"unresolved_spends": 0}
    drained = [False]

    def source():
        yield from resolver
        drained[0] = True

    out, ended = [], "end"
    try:
        for rec in join(iter(spends), source(), tolerate, totals):
            out.append(bytes(rec))
    except oi.OutpointError as e:
        ended = "vout" if "output" in str(e) else "unknown"
    return out, ended, totals, drained[0]


def test_the_join_by_slabs_yields_what_the_record_join_yielded(monkeypatch):
    rnd = random.Random(61)
    seen = set()
    for trial in range(1500):
        rows, spends, kind = _join_world(rnd)
        tolerate = rnd.random() < 0.5
        want = _join_outcome(_reference_resolve_join, spends, rows, tolerate)
        k = rnd.choice((1, 2, 3, 7, 64, 1000))
        slabs = [b"".join(rows[i:i + k]) for i in range(0, len(rows), k)]
        if trial % 2:
            slabs = [bytearray(b) for b in slabs]
        monkeypatch.setattr(oi, "RESOLVE_WINDOW",
                            TXID * rnd.choice((1, 2, 5, 64)))
        got = _join_outcome(oi.resolve_join, spends, slabs, tolerate)
        monkeypatch.undo()
        assert got == want, (trial, kind, tolerate, k)
        seen.add((kind, want[1], tolerate))
    for case in (("clean", "end", False), ("strangers", "end", True),
                 ("strangers", "unknown", False), ("bad vout", "vout", True),
                 ("bad vout", "vout", False)):
        assert case in seen, case


def test_the_join_by_slabs_is_not_fooled_by_a_txid_across_two_records():
    # The 32 bytes a spend names, found where no record begins: the tail
    # of one record and the head of the next. It is not a txid held.
    a = b"\x01" * 32 + o5(0) + (1).to_bytes(3, "big")
    b = b"\x05" * 32 + o5(1) + (1).to_bytes(3, "big")
    slab = a + b
    ghost = slab[8:40]
    assert ghost not in (a[:32], b[:32]) and slab.find(ghost) == 8
    spend = ghost + (0).to_bytes(4, "big") + o5(9)
    totals = {"unresolved_spends": 0}
    assert list(oi.resolve_join(iter([spend]), iter([slab]), True,
                                totals)) == []
    assert totals["unresolved_spends"] == 1


# ---------------------------------------------------------------------------
# The graph's stream digest, its two hashes side by side.
# ---------------------------------------------------------------------------

def _graph_of(d, blobs):
    os.makedirs(os.path.join(d, ge.RUNS_DIR))
    runs = []
    for i, blob in enumerate(blobs):
        name = f"run_{i:06d}.bin"
        with open(os.path.join(d, ge.RUNS_DIR, name), "wb") as f:
            f.write(blob)
        runs.append({"name": name, "sha256": hashlib.sha256(blob).hexdigest()})
    with open(os.path.join(d, ge.STATE_NAME), "w") as f:
        json.dump({"format": ge.FORMAT_TAG, "runs": runs}, f)
    return runs


def test_the_stream_digest_is_the_digest_of_the_runs_end_to_end(
        tmp, monkeypatch):
    rnd = random.Random(67)
    for trial in range(60):
        chunk = rnd.choice((1, 2, 7, 64, 1 << 20))
        blobs = [rnd.randbytes(rnd.choice((0, 1, chunk, chunk + 1,
                                           rnd.randrange(400))))
                 for _ in range(rnd.randrange(1, 9))]
        d = os.path.join(tmp, f"g{trial}")
        _graph_of(d, blobs)
        monkeypatch.setattr(ge, "FP_CHUNK", chunk)
        got, state = ge.stream_digest(d)
        monkeypatch.undo()
        assert got == hashlib.sha256(b"".join(blobs)).hexdigest(), trial
        assert len(state["runs"]) == len(blobs)


@pytest.mark.parametrize("which", [0, 1, 2])
def test_the_stream_digest_still_proves_every_run(tmp, monkeypatch, which):
    blobs = [random.Random(k).randbytes(300) for k in range(3)]
    d = os.path.join(tmp, "g")
    runs = _graph_of(d, blobs)
    with open(os.path.join(d, ge.RUNS_DIR, runs[which]["name"]), "r+b") as f:
        f.seek(150)
        f.write(bytes([blobs[which][150] ^ 1]))
    monkeypatch.setattr(ge, "FP_CHUNK", 64)
    with pytest.raises(ge.GraphError, match="sha256"):
        ge.stream_digest(d)


# ---------------------------------------------------------------------------
# The scan of firstspend: the first spend of every lock of history.
# ---------------------------------------------------------------------------

def _reference_firstspend_scan(store, hist_path, hist_sha, hist_rec,
                               flush_records):
    """firstspend._phase_scan's per-record loop as it was (v3.4.6),
    without the checkpoint by the clock."""
    from nodsig.recio import read_fixed
    state = store.state
    buf = []
    consumed = state["hist_pos"]
    seen_in_group = 0
    cur_lock = None
    cur_first = None
    emit_from = state.get("emit_from", 0)

    def close_group():
        if cur_first is not None and cur_first >= emit_from:
            buf.append(cur_first.to_bytes(ORD, "big") + cur_lock)

    def flush():
        if not buf:
            return
        state["run_seq"] += 1
        name = f"run_{state['run_seq']:06d}_{fsp.LOGICAL}.bin"
        store.write_run(name, fsp.LOGICAL, buf)
        buf.clear()

    start = state["hist_pos"]
    expect = hist_sha if start == 0 else None
    for rec in read_fixed(hist_path, hist_rec, expect_sha=expect,
                          start_record=start, error=fsp.FirstSpendError):
        lock = rec[:20]
        spender = int.from_bytes(rec[20 + ORD:20 + ORD + ORD], "big")
        if lock != cur_lock:
            if cur_lock is not None:
                close_group()
            consumed += seen_in_group
            seen_in_group = 0
            cur_lock, cur_first = lock, None
            if len(buf) >= flush_records:
                flush()
                state["hist_pos"] = consumed
                store.write_state()
        seen_in_group += 1
        if spender != fsp.UNSPENT and (cur_first is None
                                       or spender < cur_first):
            cur_first = spender
    if cur_lock is not None:
        close_group()
    consumed += seen_in_group
    flush()
    state["hist_pos"] = consumed
    store.write_state()


def _history_file(path, rnd, n, emit_from, width):
    """History rows sorted by (lock, out): groups of one row and of many
    (some longer than any slab of the test), spenders that are zero, on
    both sides of `emit_from` and on it."""
    rows = []
    while len(rows) < n:
        lock = rnd.randbytes(20)
        size = rnd.choice((1, 1, 1, 2, 3, rnd.randrange(1, 12),
                           rnd.randrange(1, 150)))
        shape = rnd.choice(("any", "any", "unspent", "new", "old"))
        for out in sorted(rnd.sample(range(1 << 30), size)):
            sp = rnd.choice((0, emit_from, max(emit_from - 1, 0),
                             emit_from + 1, rnd.randrange(1, 300),
                             rnd.randrange(1, 1 << 40),
                             rnd.choice(TRICKY_CUTS)))
            if shape == "unspent":
                sp = 0
            elif shape == "new":
                sp = rnd.choice((0, emit_from + rnd.randrange(1000)))
            elif shape == "old" and emit_from > 1:
                sp = rnd.randrange(1, emit_from)
            sp = min(sp, (1 << 40) - 1)
            rows.append(lock + o5(out) + o5(sp) + rnd.randbytes(width - 30))
    rows.sort()
    blob = b"".join(rows)
    with open(path, "wb") as f:
        f.write(blob)
    return rows, hashlib.sha256(blob).hexdigest()


def _scan_rows(store, upto=None):
    runs = store.runs if upto is None else store.runs[:upto]
    return sorted(r for _, _, rows in runs for r in rows)


def test_the_firstspend_scan_emits_what_the_record_loop_emitted(
        tmp, monkeypatch):
    rnd = random.Random(71)
    emitted = silent = resumed = checkpointed = False
    for trial in range(300):
        emit_from = rnd.choice((0, 0, 1, rnd.randrange(300),
                                rnd.randrange(1 << 40),
                                rnd.choice(TRICKY_CUTS)))
        width = rnd.choice((30, 37))
        path = os.path.join(tmp, f"h{trial}.bin")
        rows, sha = _history_file(path, rnd, rnd.randrange(1, 200),
                                  emit_from, width)
        n = len(rows)
        flush = rnd.choice((1, 2, 5, 1000))
        first = {"hist_pos": 0, "run_seq": 0, "emit_from": emit_from}
        if rnd.random() < 0.1 and emit_from == 0:
            del first["emit_from"]          # a table sealed by 1.x
        starts = [first]
        while starts:
            st = starts.pop()
            a, b = _ScanStore(dict(st)), _ScanStore(dict(st))
            _reference_firstspend_scan(a, path, sha, width, flush)
            monkeypatch.setattr(fsp, "SCAN_SLAB",
                                width * rnd.choice((1, 2, 3, 7, 64)))
            fsp._phase_scan(b, path, sha, width, flush)
            monkeypatch.undo()
            assert _scan_rows(b) == _scan_rows(a), trial
            # The runs are cut elsewhere (at the end of a slab), so their
            # number is not the loop's; where the scan ends is.
            assert b.state["hist_pos"] == a.state["hist_pos"] == n, trial
            assert b.state["run_seq"] - st["run_seq"] == len(b.runs), trial
            assert all(len(r[2]) for r in b.runs), trial
            emitted = emitted or bool(_scan_rows(a))
            silent = silent or len(_scan_rows(a)) < n
            # Every state the scan wrote on the way is one a resume can
            # start from: the cursor on the first row of a lock, and in
            # the runs named so far every row of the locks before it,
            # none of the ones after.
            for mid in b.states[:-1]:
                pos = mid["hist_pos"]
                assert st["hist_pos"] <= pos <= n, trial
                assert pos in (0, n) or rows[pos][:20] != rows[pos - 1][:20]
                want = _ScanStore(dict(st))
                head = os.path.join(tmp, "head.bin")
                with open(head, "wb") as f:
                    f.write(b"".join(rows[:pos]))
                _reference_firstspend_scan(want, head, None, width, 1 << 30)
                done = mid["run_seq"] - st["run_seq"]
                assert _scan_rows(b, done) == _scan_rows(want), trial
                checkpointed = True
                if st["hist_pos"] == 0 and 0 < pos < n:
                    starts.append({"hist_pos": pos,
                                   "run_seq": mid["run_seq"],
                                   "emit_from": emit_from})
                    resumed = True
    assert emitted and silent and resumed and checkpointed


def test_the_firstspend_scan_still_proves_the_history(tmp):
    path = os.path.join(tmp, "h.bin")
    rows, sha = _history_file(path, random.Random(11), 80, 500, 37)
    with open(path, "r+b") as f:
        f.seek(37 * 40 + 33)
        byte = f.read(1)
        f.seek(37 * 40 + 33)
        f.write(bytes([byte[0] ^ 1]))
    store = _ScanStore({"hist_pos": 0, "run_seq": 0, "emit_from": 500})
    with pytest.raises(fsp.FirstSpendError, match="sha256"):
        fsp._phase_scan(store, path, sha, 37, 1000)


# ---------------------------------------------------------------------------
# What an outside review of these roads found the suite did not reach.
# ---------------------------------------------------------------------------

def test_a_floor_no_spender_reaches_emits_nothing_and_still_proves(tmp):
    # Only a corrupt manifest gives firstspend such a floor; the loop
    # emitted nothing for it, and so does the scan by slabs.
    path = os.path.join(tmp, "h.bin")
    rows, sha = _history_file(path, random.Random(13), 60, 1 << 39, 37)
    for emit_from in (1 << 40, (1 << 40) + 5, 1 << 60):
        a = _ScanStore({"hist_pos": 0, "run_seq": 0, "emit_from": emit_from})
        b = _ScanStore({"hist_pos": 0, "run_seq": 0, "emit_from": emit_from})
        _reference_firstspend_scan(a, path, sha, 37, 1000)
        fsp._phase_scan(b, path, sha, 37, 1000)
        assert a.runs == b.runs == []
        assert b.state["hist_pos"] == a.state["hist_pos"] == len(rows)
    with open(path, "r+b") as f:
        f.seek(37 * 20 + 3)
        byte = f.read(1)
        f.seek(37 * 20 + 3)
        f.write(bytes([byte[0] ^ 1]))
    store = _ScanStore({"hist_pos": 0, "run_seq": 0, "emit_from": 1 << 40})
    with pytest.raises(fsp.FirstSpendError, match="sha256"):
        fsp._phase_scan(store, path, sha, 37, 1000)


class _Clock:
    """A clock that says five minutes have gone by at every look, so the
    checkpoint by the clock is taken wherever the scan asks for it."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        self.now += 301.0
        return self.now


def test_the_checkpoints_by_the_clock_are_ones_a_resume_can_start_from(
        tmp, monkeypatch):
    rnd = random.Random(73)
    took = {"fr": False, "fs": False}
    for trial in range(120):
        slab_rows = rnd.choice((1, 2, 3, 7, 64))
        # firstreveal: the cursor counts the keys read, and the runs named
        # so far hold every row wanted among them.
        sealed_to = rnd.choice((0, rnd.randrange(300), 65535))
        kpath = os.path.join(tmp, f"ck{trial}.bin")
        n, ksha = _keys_file(kpath, rnd, rnd.randrange(1, 90), sealed_to)
        with open(kpath, "rb") as f:
            kblob = f.read()
        st = {"keys_pos": 0, "run_seq": 0, "sealed_to": sealed_to}
        whole = _ScanStore(dict(st))
        _reference_firstreveal_scan(whole, kpath, ksha, 1 << 30)
        b = _ScanStore(dict(st))
        monkeypatch.setattr(fr, "SCAN_SLAB", fr.KEYS_REC * slab_rows)
        monkeypatch.setattr(fr, "time", _Clock())
        fr._phase_scan(b, kpath, ksha, 1 << 30)
        monkeypatch.undo()
        assert _scan_rows(b) == _scan_rows(whole), trial
        assert b.state["keys_pos"] == n, trial
        for mid in b.states[:-1]:
            took["fr"] = True
            head = os.path.join(tmp, "khead.bin")
            with open(head, "wb") as f:
                f.write(kblob[:mid["keys_pos"] * fr.KEYS_REC])
            want = _ScanStore(dict(st))
            _reference_firstreveal_scan(want, head, None, 1 << 30)
            assert _scan_rows(b, mid["run_seq"]) == _scan_rows(want), trial
            # ... and the scan resumed from there ends where it ended.
            c = _ScanStore(dict(mid))
            monkeypatch.setattr(fr, "SCAN_SLAB", fr.KEYS_REC * slab_rows)
            fr._phase_scan(c, kpath, ksha, 1 << 30)
            monkeypatch.undo()
            assert sorted(_scan_rows(b, mid["run_seq"]) + _scan_rows(c)) \
                == _scan_rows(whole), trial

        # firstspend: the cursor on the first row of a lock.
        emit_from = rnd.choice((0, rnd.randrange(300), 1 << 20))
        hpath = os.path.join(tmp, f"ch{trial}.bin")
        rows, hsha = _history_file(hpath, rnd, rnd.randrange(1, 150),
                                   emit_from, 37)
        st = {"hist_pos": 0, "run_seq": 0, "emit_from": emit_from}
        whole = _ScanStore(dict(st))
        _reference_firstspend_scan(whole, hpath, hsha, 37, 1 << 30)
        b = _ScanStore(dict(st))
        monkeypatch.setattr(fsp, "SCAN_SLAB", 37 * slab_rows)
        monkeypatch.setattr(fsp, "time", _Clock())
        fsp._phase_scan(b, hpath, hsha, 37, 1 << 30)
        monkeypatch.undo()
        assert _scan_rows(b) == _scan_rows(whole), trial
        for mid in b.states[:-1]:
            took["fs"] = True
            pos = mid["hist_pos"]
            assert pos in (0, len(rows)) \
                or rows[pos][:20] != rows[pos - 1][:20], trial
            head = os.path.join(tmp, "hhead.bin")
            with open(head, "wb") as f:
                f.write(b"".join(rows[:pos]))
            want = _ScanStore(dict(st))
            _reference_firstspend_scan(want, head, None, 37, 1 << 30)
            assert _scan_rows(b, mid["run_seq"]) == _scan_rows(want), trial
            c = _ScanStore(dict(mid))
            monkeypatch.setattr(fsp, "SCAN_SLAB", 37 * slab_rows)
            fsp._phase_scan(c, hpath, hsha, 37, 1 << 30)
            monkeypatch.undo()
            assert sorted(_scan_rows(b, mid["run_seq"]) + _scan_rows(c)) \
                == _scan_rows(whole), trial
    assert took["fr"] and took["fs"]
