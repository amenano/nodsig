#!/usr/bin/env python3
"""
columns.py — questions asked of a slab of fixed-width records a BYTE
COLUMN at a time, instead of a record at a time.

WHY THIS EXISTS
===============
Several phases walk a file of billions of records to change, or to
count, a handful of them: the spender array rewritten to set the slots
of one day of spends, the same array re-read to find the edges of one
cycle, the history summed into three numbers at every seal. Written as
a loop over records, each of those is a step of Python per record, and
on the 2026 chain that was most of the cost of an append (about three
quarters of the two appends of a day, measured).

The j-th byte of every record of a slab is one strided slice,
`slab[j::rec]`, and read as one big integer it can be OR-ed, AND-ed,
masked and counted in C. So the questions are asked of columns:

    which rows have a field that is not zero         (an OR of columns)
    which rows have a field that is all 0xFF         (an AND of columns)
    which rows MAY have a field at or above a value  (two columns)
    the sum of a big-endian field over chosen rows   (bit planes)

and only the few rows a question singles out are looked at whole. The
answers are exact: a test that narrows (`AtOrAbove`) returns
CANDIDATES, a superset, and its callers compare each one in full.

Nothing here reads a file or knows a format: slabs in, integers and
flag strings out, standard library only. The equivalence of every road
built on these with the per-record loop it replaced is pinned by the
suite on random slabs, against references written the old way.

A FLAG STRING is `bytes` with one byte per row, 1 where the row
answers yes and 0 where it does not; `positions` walks its ones.
"""

import sys
from array import array
from functools import lru_cache

# translate() tables: any non-zero byte to 0xFF (a mask byte) or to 1
# (a flag byte).
NONZERO_FF = bytes([0] + [255] * 255)
NONZERO_01 = bytes([0] + [1] * 255)
ALL_FF_01 = bytes([0] * 255 + [1])


def column(slab, off, rec):
    """Byte `off` of every `rec`-byte record of `slab`, as one integer
    (the first record in the most significant byte)."""
    return int.from_bytes(slab[off::rec], "big")


def field_values(slab, off, width, rec, into=None):
    """Every row's big-endian field of `width` bytes (at most 7, so the
    values fit a signed 64-bit item), appended to `into`, an
    `array("q")`, or to a new one; the array is returned.

    The field's byte columns are laid, right-aligned, into the columns
    of an 8-byte-per-row buffer: `width` strided copies instead of a
    step of Python per row."""
    if not 1 <= width <= 7:
        raise ValueError("a field of 1 to 7 bytes")
    out = array("q") if into is None else into
    n = len(slab) // rec
    wide = bytearray(8 * n)
    for k in range(width):
        wide[8 - width + k::8] = slab[off + k::rec][:n]
    part = array("q")
    part.frombytes(bytes(wide))
    if sys.byteorder == "little":
        part.byteswap()
    out.extend(part)
    return out


def nonzero_rows(slab, off, width, rec, n):
    """Flag string: 1 where the `width`-byte field at `off` is not
    all zero."""
    acc = 0
    for c in range(off, off + width):
        acc |= column(slab, c, rec)
    return acc.to_bytes(n, "big").translate(NONZERO_01)


def all_ff_rows(slab, off, width, rec, n):
    """Flag string: 1 where the `width`-byte field at `off` is all
    0xFF (the marker of a slot with more than one spender)."""
    acc = (1 << (8 * n)) - 1
    for c in range(off, off + width):
        acc &= column(slab, c, rec)
    return acc.to_bytes(n, "big").translate(ALL_FF_01)


def flags_or(a, b):
    """The union of two flag strings of one length."""
    return (int.from_bytes(a, "big") | int.from_bytes(b, "big")).to_bytes(
        len(a), "big")


def flags_and(a, b):
    """The intersection of two flag strings of one length."""
    return (int.from_bytes(a, "big") & int.from_bytes(b, "big")).to_bytes(
        len(a), "big")


def positions(flags):
    """The row numbers of the ones of a flag string, ascending."""
    find, i = flags.find, flags.find(1)
    while i >= 0:
        yield i
        i = find(1, i + 1)


class AtOrAbove:
    """The rows whose big-endian field MAY be at or above `threshold`
    (bytes of the field's width), judged on its first two SIGNIFICANT
    bytes: a byte before them not zero, or the first significant byte
    above the threshold's, or equal with the next one at or above.

    The answer is a superset; the caller compares each candidate in
    full. Starting from the threshold's first byte that is not zero is
    what keeps the candidates few whatever the size of the numbers: on
    small ordinals a test on the first two bytes would name every row.
    A field of all 0xFF is always a candidate."""

    def __init__(self, threshold):
        width = len(threshold)
        k = next((i for i, v in enumerate(threshold) if v), width - 1)
        tk = threshold[k]
        self.width = width
        self.k = k
        self.gt = bytes(1 if v > tk else 0 for v in range(256))
        self.eq = bytes(1 if v == tk else 0 for v in range(256))
        self.ge_next = (bytes(1 if v >= threshold[k + 1] else 0
                              for v in range(256))
                        if k + 1 < width else None)

    def flags(self, slab, off, rec, n):
        k = self.k
        colk = slab[off + k::rec]
        equal = int.from_bytes(colk.translate(self.eq), "big")
        if self.ge_next is not None:
            equal &= int.from_bytes(
                slab[off + k + 1::rec].translate(self.ge_next), "big")
        acc = int.from_bytes(colk.translate(self.gt), "big") | equal
        if k:
            high = 0
            for c in range(off, off + k):
                high |= column(slab, c, rec)
            acc |= int.from_bytes(
                high.to_bytes(n, "big").translate(NONZERO_01), "big")
        return acc.to_bytes(n, "big")


@lru_cache(maxsize=4)
def _planes(n):
    """The eight bit planes of an n-byte integer: plane j has bit j set
    in every byte. Cached by size, because a pass uses one slab size
    (and one shorter last slab)."""
    return tuple(int.from_bytes(bytes([1 << j]) * n, "big")
                 for j in range(8))


def byte_column_sum(col, n):
    """The sum of the n bytes of the integer `col`: eight population
    counts, one per bit plane, and no step per byte."""
    total = 0
    for j, plane in enumerate(_planes(n)):
        total += (col & plane).bit_count() << j
    return total


def field_sum(slab, off, width, rec, n, mask=None):
    """The sum of the big-endian `width`-byte field at `off` over the n
    rows of `slab`, or over the rows whose byte in `mask` (an integer
    of n bytes, 0x00 or 0xFF per row) is 0xFF."""
    total = 0
    for c in range(width):
        col = column(slab, off + c, rec)
        if mask is not None:
            col &= mask
        if col:
            total += byte_column_sum(col, n) << (8 * (width - 1 - c))
    return total


def mask_of(flags):
    """A flag string as a mask integer (0xFF per flagged row)."""
    return int.from_bytes(flags.translate(NONZERO_FF), "big")


def adjacent_differ(slab, off, width, rec, n):
    """How many rows differ from the row before them on the `width`
    bytes at `off` (row 0 is not counted: it has no row before it in
    this slab). Each column is XOR-ed with itself moved one row down,
    so a zero byte is a pair that agrees on it."""
    if n < 2:
        return 0
    diff = 0
    for c in range(off, off + width):
        col = column(slab, c, rec)
        diff |= col ^ (col >> 8)
    # The top byte is row 0 against nothing.
    return (n - 1) - diff.to_bytes(n, "big")[1:].count(0)


ZERO_01 = bytes([1] + [0] * 255)


def same_as_before(slab, off, width, rec, n):
    """The rows that equal the row before them on the `width` bytes at
    `off`, as a flag string (row 0 answers no: it has no row before it
    in this slab, and the caller settles it against the slab before)."""
    if not n:
        return b""
    diff = 0
    for c in range(off, off + width):
        col = column(slab, c, rec)
        diff |= col ^ (col >> 8)
    return b"\x00" + diff.to_bytes(n, "big")[1:].translate(ZERO_01)


@lru_cache(maxsize=256)
def _equal_ff(value):
    return bytes(255 if v == value else 0 for v in range(256))


def field_max(slab, off, width, rec, n):
    """The largest big-endian `width`-byte field at `off` over the n
    rows of `slab` (0 for no rows): the largest first byte, then the
    largest second byte among the rows that hold it, and so on, each
    step one pass over a column and none over the rows."""
    if not n:
        return 0
    top = 0
    keep = None                 # 0xFF per row still level with the best
    for c in range(off, off + width):
        col = slab[c::rec]
        if keep is not None:
            col = (int.from_bytes(col, "big") & keep).to_bytes(n, "big")
        best = max(col)
        top = (top << 8) | best
        if c + 1 < off + width:
            level = int.from_bytes(col.translate(_equal_ff(best)), "big")
            keep = level if keep is None else level & keep
    return top
