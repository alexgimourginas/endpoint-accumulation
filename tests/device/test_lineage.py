"""Checks lineage link resolution, root cuts, lineage accumulation and parent-preserving tiling without the dataset."""

import numpy as np

from device_research.placement import tiled
from score.device import lineage


ZERO = "{00000000-0000-0000-0000-000000000000}"


# LINKS ------

def test_guid_link_is_used_when_sysmon_recorded_it():
    """A child naming its parent's ProcessGuid links to that parent's creation row."""
    par, meth = lineage.resolve_parents([1, 1], ["{A}", "{B}"], [ZERO, "{A}"], [10, 11], [1, 10])
    assert list(par) == [-1, 0] and list(meth) == ["none", "guid"]


def test_pid_fallback_respects_termination_and_reuse():
    """With the zero GUID, the parent is the live process with that pid; a terminated pid does not match,
    and a later process reusing the pid becomes the parent instead."""
    eids = [1, 5, 1, 1, 1]
    guids = ["{A}", "{A}", "{X}", "{C}", "{D}"]
    pguids = [ZERO, None, ZERO, ZERO, ZERO]
    pids = [10, 10, 99, 10, 12]
    ppids = [1, None, 10, 1, 10]
    par, meth = lineage.resolve_parents(eids, guids, pguids, pids, ppids)
    # row 2: pid 10 terminated at row 1, so no parent; row 4: pid 10 reused by row 3
    assert par[2] == -1 and meth[2] == "none"
    assert par[4] == 3 and meth[4] == "pid"


def test_roots_stop_inheritance():
    """Children of a root, and the root itself, start new lineages."""
    images = ["C:\\W\\services.exe", "C:\\W\\svc.exe", "C:\\W\\cmd.exe"]
    cut = lineage.cut_at_roots([-1, 0, 1], images, ["services.exe"])
    assert list(cut) == [-1, -1, 1]


# ACCUMULATION ------

def test_path_sum_inherits_ancestors_without_decay():
    """A grandchild carries its parent's and grandparent's evidence; a sibling does not add to it."""
    parent = np.array([-1, 0, 0, 1])
    e = np.array([5.0, 1.0, 7.0, 2.0])
    assert list(lineage.path_sum(e, parent)) == [5.0, 6.0, 12.0, 8.0]


def test_tree_sum_pools_siblings():
    """The tree variant adds every earlier process of the same component, siblings included."""
    parent = np.array([-1, 0, 0, -1, 1])
    e = np.array([5.0, 1.0, 7.0, 3.0, 2.0])
    assert list(lineage.tree_sum(e, parent)) == [5.0, 6.0, 13.0, 3.0, 15.0]


# TILING ------

def test_tiling_keeps_links_inside_each_copy():
    """Each copy of the benign stream keeps its own parent links, shifted by the copy's offset."""
    t = np.array([0.0, 10.0, 20.0])
    e = np.zeros(3)
    tt, _, pp = tiled(t, e, 115.0, 100.0, np.array([-1, 0, 1]))
    assert list(tt) == [0.0, 10.0, 20.0, 100.0, 110.0]
    assert list(pp) == [-1, 0, 1, -1, 3]


# VARIANTS ------

def test_variants_on_one_chain():
    """On a chain, path sums everything, top_m keeps the m largest, sources keeps each source's maximum."""
    parent = np.array([-1, 0, 1])
    e = np.array([10.0, 50.0, 20.0])
    pts = np.array([[0.0, 10.0, 0.0], [40.0, 0.0, 10.0], [0.0, 5.0, 15.0]])
    assert list(lineage.variant_scores("path", e, pts, [parent])) == [10.0, 60.0, 80.0]
    assert list(lineage.variant_scores("top_m", e, pts, [parent], m=2)) == [10.0, 60.0, 70.0]
    assert list(lineage.variant_scores("sources", e, pts, [parent])) == [10.0, 60.0, 65.0]


def test_variants_take_the_best_of_two_parents():
    """A process with a local and a cross-host parent inherits from the higher-scoring one (sources: from both)."""
    local = np.array([-1, -1, 0])
    cross = np.array([-1, -1, 1])
    e = np.array([5.0, 40.0, 1.0])
    pts = np.array([[5.0, 0.0, 0.0], [0.0, 40.0, 0.0], [0.0, 0.0, 1.0]])
    assert lineage.variant_scores("path", e, pts, [local, cross])[2] == 41.0
    assert lineage.variant_scores("sources", e, pts, [local, cross])[2] == 46.0


def test_path_variant_matches_path_sum():
    """With one parent array the path variant equals the original path_sum."""
    parent = np.array([-1, 0, 0, 1, -1])
    e = np.array([3.0, 1.0, 7.0, 2.0, 4.0])
    assert list(lineage.variant_scores("path", e, None, [parent])) == list(lineage.path_sum(e, parent))
