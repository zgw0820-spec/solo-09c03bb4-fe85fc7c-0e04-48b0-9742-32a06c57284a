"""Minimum-set "fill from archive" selection.

Given the currently selected modules and the members of a GNU ar static
library, find the smallest group of members whose append (in archive order)
makes the whole module set pass preflight against the current host.

Tie breaks are exactly the required rule: first by the number of appended
members, then by the lexicographically smallest list of archive indices.

Only symbol-relevant members are ever linked: the relevance closure starts
from the names the current set leaves undefined and grows through the
undefined references of the members it pulls in.  Members outside that
closure cannot be part of any solution, so they are never linked — a 32 MiB
irrelevant member therefore costs no digest/relocation work.
"""

from __future__ import annotations

import itertools

from . import elf as E
from . import linker as L


class NoSolution(Exception):
    """No subset of the archive members makes the preflight pass."""

    def __init__(self, reason, errors=None):
        super().__init__(reason)
        self.reason = reason
        self.errors = errors or []


def _is_missing_only(result) -> bool:
    """True when every reported error is an unresolved external symbol."""
    if result.get("ok"):
        return True
    return all(e.get("kind") == "missing_symbol" for e in result["errors"])


def _missing_names(result) -> set:
    names = set()
    for err in result["errors"]:
        if err.get("kind") == "missing_symbol" and err.get("symbol"):
            names.add(err["symbol"])
    return names


def _provides(mod) -> set:
    """Global/weak names this module defines (local symbols are isolated)."""
    out = set()
    for sym in mod.symbols:
        if sym.defined and sym.bind in (E.STB_GLOBAL, E.STB_WEAK):
            out.add(sym.name)
    return out


def _undefined_refs(mod) -> set:
    """Global/weak undefined names this module itself needs."""
    out = set()
    for sym in mod.symbols:
        if not sym.defined and sym.bind in (E.STB_GLOBAL, E.STB_WEAK):
            out.add(sym.name)
    return out


def _relevant(base_modules, member_modules, host):
    """Fixed-point closure of members relevant to the missing symbols.

    Returns ``(relevant_indices, base_result)``.  When the base set fails for
    a reason that no appended member could fix (window overflow, conflicting
    strong symbols, ...), the relevant set is empty and no solution exists.
    """
    base_result = L.link(list(base_modules), host)
    if base_result["ok"]:
        return [], base_result
    if not _is_missing_only(base_result):
        return [], base_result
    needed = _missing_names(base_result)
    chosen = set()
    while True:
        providers = {}
        for i, mod in enumerate(member_modules):
            if i in chosen:
                continue
            for name in _provides(mod) & needed:
                providers.setdefault(name, set()).add(i)
        new_indices = set()
        for ids in providers.values():
            new_indices |= ids
        if not new_indices:
            break
        for i in new_indices:
            chosen.add(i)
            needed |= _undefined_refs(member_modules[i])
        # loop until no further members become relevant
        if not providers:
            break
    return sorted(chosen), base_result


def search_fill(base_modules, member_modules, host):
    """Return the chosen member indices (archive order) or raise NoSolution.

    ``base_modules`` are the already-selected modules in selection order;
    members are appended after them in archive order.
    """
    relevant, base_result = _relevant(base_modules, member_modules, host)
    if base_result["ok"]:
        return []
    if not relevant:
        raise NoSolution(
            "the current selection cannot be repaired by archive members",
            base_result["errors"],
        )
    # combinations() yields tuples in lexicographic order, so iterating k
    # ascending and each k in generation order gives minimum size first and
    # the lexicographically smallest index list on ties.
    for k in range(1, len(relevant) + 1):
        for combo in itertools.combinations(relevant, k):
            trial = list(base_modules) + [member_modules[i] for i in combo]
            result = L.link(trial, host)
            if result["ok"]:
                return list(combo)
    raise NoSolution(
        "no subset of the archive members resolves the missing symbols",
        base_result["errors"],
    )
