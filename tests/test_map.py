#!/usr/bin/env python3
"""Tests that keep `docs/map.md` aligned with the code.

WHY THESE EXIST. The map is a page of diagrams and tables: which command
builds which artifact, which artifact declares which parent, which files an
artifact holds, which commands ask the node. Every one of those is a fact
about the code, written a second time in a place the code never reads. A
diagram is the easiest kind of documentation to trust and the hardest to
review, because a stale arrow looks exactly like a true one.

So the page is read back here and confronted with what it describes:

  - every command it names is one the CLI accepts, and every command the
    CLI accepts has a row on it;
  - the commands it says need the node are the ones whose parser takes a
    node option, no more and no fewer;
  - the format tags of its artifact table are the modules' own;
  - the files it marks as inside a fingerprint are the modules' `FP_ORDER`;
  - the `build.parent` arrows of its dependency diagram are the modules
    that declare a parent, in both directions;
  - the Mermaid blocks are well formed in the ways a renderer is strict
    about, since nothing in this repository draws them.

WHAT THESE TESTS ARE NOT. They do not judge whether a diagram is clear.
A failure means "the code moved and the page did not", and the fix is to
change the row or the arrow that the message names.
"""

import importlib
import os
import re
import subprocess
import sys

from test_cli import PUBLIC_SURFACE
from test_conformance import FORMAT_MATRIX

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "map.md")
SRC = os.path.join(ROOT, "src")
_ENV = dict(os.environ, PYTHONPATH=SRC)


def _page():
    with open(PAGE, encoding="utf-8") as f:
        return f.read()


def _commands():
    """Every (group, sub) of the public surface, as the CLI spells it."""
    out = set()
    for group, subs in PUBLIC_SURFACE.items():
        if subs is None:
            out.add((group, None))
        else:
            out.update((group, sub) for sub in subs)
    return out


def _as_command(text):
    """A code span or a diagram label read as a command, or None when it
    is not one. `check --archive` is `check`; `census.csv` is a file."""
    words = text.split()
    if not words or words[0] not in PUBLIC_SURFACE:
        return None
    sub = words[1] if len(words) > 1 and not words[1].startswith("-") else None
    if sub is not None and not re.fullmatch(r"[a-z][a-z0-9-]*", sub):
        return None
    return words[0], sub


# ---------------------------------------------------------------------------
# Mermaid, read the way the checks below need it
# ---------------------------------------------------------------------------

_NODE = re.compile(
    r'^\s*([a-z][a-z0-9]*)'
    r'(\[\("(?P<cyl>[^"]*)"\)\]|\["(?P<rect>[^"]*)"\]|\("(?P<round>[^"]*)"\)'
    r'|\{\{"(?P<hex>[^"]*)"\}\}|>"(?P<flag>[^"]*)"\])\s*$')
_EDGE = re.compile(
    r'^\s*([a-z][a-z0-9]*)\s+(-->|-\.->)(?:\|"([^"]*)"\|)?\s+'
    r'([a-z][a-z0-9]*)\s*$')
_SUBGRAPH = re.compile(r'^\s*subgraph\s+([a-z][a-z0-9]*)\["[^"]*"\]\s*$')
_RESERVED = {"end", "graph", "subgraph", "class", "style", "default",
             "click", "call", "linkstyle", "classdef", "direction",
             "flowchart"}


def _blocks():
    """Each Mermaid block as (first line number, nodes, edges): nodes map
    an id to (shape, label), edges are (from, arrow, label, to)."""
    blocks, current, start = [], None, 0
    for n, line in enumerate(_page().splitlines(), 1):
        if line.startswith("```mermaid"):
            current, start = [], n
        elif line.startswith("```") and current is not None:
            blocks.append((start, current))
            current = None
        elif current is not None:
            current.append((n, line))
    parsed = []
    for start, lines in blocks:
        nodes, edges = {}, []
        assert lines and re.fullmatch(r"flowchart (TD|LR)", lines[0][1].strip()), (
            f"docs/map.md:{start}: a diagram that is not a flowchart")
        open_subgraphs = 0
        for n, line in lines[1:]:
            if not line.strip():
                continue
            if _SUBGRAPH.match(line):
                open_subgraphs += 1
                continue
            if line.strip() == "end":
                open_subgraphs -= 1
                continue
            m = _NODE.match(line)
            if m:
                shape = next(k for k, v in m.groupdict().items()
                             if v is not None)
                nodes[m.group(1)] = (shape, m.group(shape))
                continue
            m = _EDGE.match(line)
            assert m, f"docs/map.md:{n}: not a node, an edge or a subgraph: {line.strip()}"
            edges.append((m.group(1), m.group(2), m.group(3), m.group(4)))
        assert open_subgraphs == 0, f"docs/map.md:{start}: unbalanced subgraph"
        parsed.append((start, nodes, edges))
    return parsed


def _plain(label):
    """A diagram label as the page's prose writes the same thing."""
    first = label.split("<br/>")[0]
    return first.replace("&lt;", "<").replace("&gt;", ">")


def test_the_diagrams_are_well_formed():
    blocks = _blocks()
    assert len(blocks) >= 9, "docs/map.md lost a diagram, or the parser did"
    for start, nodes, edges in blocks:
        assert nodes and edges, f"docs/map.md:{start}: an empty diagram"
        for ident, (_shape, label) in nodes.items():
            assert ident not in _RESERVED, (
                f"docs/map.md:{start}: `{ident}` is a Mermaid keyword")
            bare = label.replace("<br/>", "")
            assert "<" not in bare and ">" not in bare, (
                f"docs/map.md:{start}: raw angle bracket in the label of "
                f"`{ident}`; write &lt; and &gt;")
        for a, _arrow, _label, b in edges:
            for ident in (a, b):
                assert ident in nodes, (
                    f"docs/map.md:{start}: edge uses `{ident}`, which the "
                    "diagram never defines")


def test_every_command_in_a_diagram_is_real():
    for start, nodes, _edges in _blocks():
        for ident, (shape, label) in nodes.items():
            if shape != "rect":
                continue
            cmd = _as_command(_plain(label))
            if cmd is None:
                # a rectangle that is a layer, not a command
                assert label.startswith(("L1", "L2")), (
                    f"docs/map.md:{start}: the rectangle `{label}` is "
                    "neither a command nor a layer")
                continue
            assert cmd in _commands(), (
                f"docs/map.md:{start}: `{_plain(label)}` is not a command")


def test_every_command_in_a_diagram_has_a_row_under_it():
    """The table after a diagram says the same thing: a command drawn and
    not listed is a diagram nobody can read without drawing it."""
    text = _page().splitlines()
    for start, nodes, _edges in _blocks():
        rest = "\n".join(text[start:])
        # up to the next diagram
        nxt = rest.find("```mermaid")
        section = rest if nxt < 0 else rest[:nxt]
        for _ident, (shape, label) in nodes.items():
            if shape == "rect" and _as_command(_plain(label)):
                assert f"`{_plain(label)}`" in section, (
                    f"docs/map.md:{start}: `{_plain(label)}` is drawn and "
                    "has no row in the text under its diagram")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def test_every_command_on_the_map_is_real():
    known = _commands()
    for span in re.findall(r"`([^`\n]+)`", _page()):
        cmd = _as_command(span)
        if cmd is None:
            continue
        group, sub = cmd
        if PUBLIC_SURFACE[group] is None:
            continue            # single-verb group: the rest is arguments
        if sub is None:
            continue            # the bare group, named as a family
        assert cmd in known, (
            f"docs/map.md names `{span}`: `nodsig {group} {sub}` is not a "
            "subcommand")


def test_the_map_has_a_row_for_every_command():
    rows = set()
    for line in _page().splitlines():
        m = re.match(r"\|\s*`([^`]+)`\s*\|", line)
        if m and _as_command(m.group(1)):
            rows.add(_as_command(m.group(1)))
    missing = sorted(c for c in _commands() if c not in rows)
    assert not missing, (
        "docs/map.md has no table row starting with: "
        + ", ".join("`" + " ".join(x for x in c if x) + "`" for c in missing)
        + "\nA build command goes in section 1, a query in matrix 4a, a "
          "verify or maintain command in table 4c.")


def _takes_a_node(group, sub):
    argv = [sys.executable, "-m", "nodsig", group] + ([sub] if sub else [])
    r = subprocess.run(argv + ["-h"], capture_output=True, text=True,
                       env=_ENV)
    assert r.returncode == 0, r.stderr
    return "--rpc" in r.stdout


def test_the_commands_that_need_the_node_are_the_ones_the_map_lists():
    """One table on the page claims to hold EVERY command that talks to the
    node. A claim of completeness is checked both ways or not made."""
    listed = set()
    for line in _page().splitlines():
        m = re.match(r"\|\s*(yes|optional)\s*\|(.*)\|\s*$", line)
        if not m:
            continue
        for span in re.findall(r"`([^`]+)`", m.group(2)):
            cmd = _as_command(span)
            if cmd and not span.startswith("-"):
                listed.add(cmd)
    assert listed, "the table of commands that need the node was not found"
    real = {c for c in _commands() if _takes_a_node(*c)}
    assert listed == real, (
        "docs/map.md, 'All the commands that talk to the node':\n"
        f"  listed and without a node option: {sorted(listed - real)}\n"
        f"  with a node option and not listed: {sorted(real - listed)}")


# ---------------------------------------------------------------------------
# Formats and fingerprints
# ---------------------------------------------------------------------------

def test_the_artifact_table_carries_every_format_tag():
    text = _page()
    start = text.index("### Table 3a. Artifacts")
    table = text[start:text.index("### Table 3b. Files")]
    for module, label in FORMAT_MATRIX:
        tag = importlib.import_module(module).FORMAT_TAG
        assert f"| `{tag}` |" in table, (
            f"docs/map.md, table 3a: no row with the format tag `{tag}` "
            f"({label})")


# module -> the heading of its sub-table in table 3b
FINGERPRINTED = {
    "nodsig.outpoint_index": "**`<index>/`**",
    "nodsig.derivatives": "**`<derived>/`**",
    "nodsig.firstspend": "**`<firstspend>/`**",
    "nodsig.firstreveal": "**`<firstreveal>/`**",
}


def _subtable(heading):
    text = _page()
    start = text.index(heading)
    end = text.find("\n**", start + len(heading))
    return [line for line in text[start:end].splitlines()
            if line.startswith("| `")]


def test_the_files_marked_in_the_fingerprint_are_the_modules_order():
    for module, heading in FINGERPRINTED.items():
        order = importlib.import_module(module).FP_ORDER
        rows = _subtable(heading)
        inside = [r for r in rows
                  if r.rstrip().rstrip("|").split("|")[-1].strip()
                  .startswith("yes")]
        names = " ".join(r.split("|")[1] for r in inside)
        for logical in order:
            assert re.search(rf"`{logical}(\.bin|_gNNNN\.bin)`", names), (
                f"docs/map.md, table 3b, {heading}: `{logical}` is in "
                f"{module}.FP_ORDER and no file of that name is marked "
                "as inside the fingerprint")
        outside = [r for r in rows if r not in inside]
        for row in outside:
            first = row.split("|")[1]
            for logical in order:
                assert not re.search(
                    rf"`{logical}(\.bin|_gNNNN\.bin)`", first), (
                    f"docs/map.md, table 3b, {heading}: `{logical}` is in "
                    f"{module}.FP_ORDER and its row says it is outside")


# ---------------------------------------------------------------------------
# Declared parents
# ---------------------------------------------------------------------------

# child module -> (parent as the diagram labels it, child as it labels it).
# A module is here because it calls `declared_parent` for a `parent` key;
# the test below fails when a module starts or stops doing so.
DECLARED = {
    "outpoint_index": [("<graph>/", "<index>/")],
    "block_stats": [("<graph>/", "block-stats CSV + sidecar")],
    "derivatives": [("<index>/", "<derived>/"),
                    ("<derived>/", "<timeline>/")],
    "firstspend": [("<derived>/", "<firstspend>/")],
    "firstreveal": [("<archive>/", "<firstreveal>/")],
    "witness": [("<nonces>/", "<witness>/")],
    "reveal_archive": [("<archive>/", "<archive>/proof/"),
                       ("<archive>/", "archive curve CSV"),
                       ("<archive>/", "reuse curve CSV, derive road")],
    "reuse_scan": [("<checkpoint>/", "reuse curve CSV, scan road")],
}
_PARENT_LABELS = ("build.parent", "sidecar parent")


def _parent_diagram():
    for start, nodes, edges in _blocks():
        if any(label == "build.parent" for _a, _r, label, _b in edges):
            return start, nodes, edges
    raise AssertionError("docs/map.md: the diagram of declared parents "
                         "was not found")


def test_the_modules_that_declare_a_parent_are_the_ones_listed_here():
    callers = set()
    pkg = os.path.join(SRC, "nodsig")
    for name in sorted(os.listdir(pkg)):
        if not name.endswith(".py") or name == "artifact.py":
            continue
        with open(os.path.join(pkg, name), encoding="utf-8") as f:
            if re.search(r'"parent":\s*declared_parent\(|'
                         r'\["parent"\]\s*=\s*declared_parent\(|'
                         r'else declared_parent\(|'
                         r'return declared_parent\(', f.read()):
                callers.add(name[:-3])
    assert callers == set(DECLARED), (
        "the modules that declare a parent changed:\n"
        f"  declare one and are not in DECLARED: {sorted(callers - set(DECLARED))}\n"
        f"  in DECLARED and declare none: {sorted(set(DECLARED) - callers)}\n"
        "Fix DECLARED here and the arrows of the dependency diagram in "
        "docs/map.md, in the same commit.")


def test_the_parent_arrows_are_the_declared_parents():
    _start, nodes, edges = _parent_diagram()
    drawn = {(_plain(nodes[a][1]), _plain(nodes[b][1]))
             for a, arrow, label, b in edges
             if arrow == "-->" and label in _PARENT_LABELS}
    expected = {pair for pairs in DECLARED.values() for pair in pairs}
    assert drawn == expected, (
        "docs/map.md, diagram of declared parents:\n"
        f"  drawn and not declared in the code: {sorted(drawn - expected)}\n"
        f"  declared in the code and not drawn: {sorted(expected - drawn)}")
