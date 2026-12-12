"""Checks that the streaming accumulators reproduce the batch ones on random streams."""

import numpy as np

from score.device import accumulators, lineage, online


def stream(n=400, seed=0):
    """Return times, evidence and per-source points of a random stream."""
    rng = np.random.default_rng(seed)
    t = np.sort(rng.uniform(0, 20000, n))
    pts = np.where(rng.random((n, 3)) < 0.2, rng.uniform(0, 30, (n, 3)), 0.0)
    return t, np.minimum(pts.sum(axis=1), 100.0), pts


def test_scalar_and_windowed_match_batch():
    """Event-only, CUSUM, fixed window and v1 chain give the batch scores event by event."""
    t, e, _ = stream()
    pairs = [(online.EventOnly(), accumulators.none(t, e)), (online.Cusum(3.0), accumulators.cusum(e, 3.0)),
             (online.FixedWindow(3600), accumulators.fixed_window(t, e, 3600)),
             (online.V1Chain(100.0), accumulators.v1_decay(t, e, 100.0))]
    for acc, batch in pairs:
        got = np.array([acc.create(ti, ei) for ti, ei in zip(t, e)])
        assert np.allclose(got, batch)


def test_lineage_matches_batch_and_keeps_only_scored_non_roots():
    """Online path and sources lineage equal the batch variants; roots and zero scores keep no state."""
    t, e, pts = stream(200, 1)
    rng = np.random.default_rng(2)
    parent = np.array([rng.integers(-1, i) if i else -1 for i in range(len(t))])
    images = ["explorer.exe" if i % 17 == 0 else "app.exe" for i in range(len(t))]
    cut = lineage.cut_at_roots(parent, images, ["explorer.exe"])
    for variant in ("path", "sources"):
        acc = online.Lineage(variant, ["explorer.exe"])
        got = [acc.create(t[i], e[i], guid=i, parent_guid=parent[i] if parent[i] >= 0 else None, image=images[i],
                          points=pts[i]) for i in range(len(t))]
        assert np.allclose(got, lineage.variant_scores(variant, e, pts, [cut]))
        assert acc.state_size() == sum(1 for x, img in zip(got, images) if x > 0 and img != "explorer.exe")


def test_lineage_keeps_exited_state_for_the_grace_then_drops_it():
    """A child logged within the grace after its parent's exit still inherits; after the grace it does not."""
    acc = online.Lineage("path", [], exit_grace_s=100)
    acc.create(0, 10.0, guid="a", pid=1)
    acc.terminate("a", 50, pid=1)
    assert acc.create(140, 1.0, guid="b", parent_guid="a", pid=2) == 11.0
    acc.terminate("b", 150, pid=2)
    assert acc.create(251, 1.0, guid="c", parent_guid="a", pid=3) == 1.0
    assert acc.evicted["exit"] == 2 and acc.state_size() == 1


def test_lineage_drops_states_untouched_for_the_stale_limit():
    """A state that no child used for longer than the stale limit is dropped; a child's use renews it."""
    acc = online.Lineage("path", [], stale_after_days=1)
    acc.create(0, 10.0, guid="a")
    assert acc.create(80000, 1.0, guid="b", parent_guid="a") == 11.0
    assert acc.create(80000 + 86000, 1.0, guid="c", parent_guid="a") == 11.0
    assert acc.create(80000 + 86000 + 86401, 1.0, guid="d", parent_guid="a") == 1.0
    assert acc.evicted["stale"] >= 1


def test_lineage_links_zero_guid_parents_by_live_pid_and_handles_guid_reuse():
    """With the zero parent GUID the live process with that pid is the parent; a reused GUID starts afresh."""
    zero = "{00000000-0000-0000-0000-000000000000}"
    acc = online.Lineage("path", [])
    acc.create(0, 10.0, guid="{AA}", pid=7)
    assert acc.create(1, 1.0, guid="{BB}", parent_guid=zero, pid=8, parent_pid=7) == 11.0
    acc.terminate("{AA}", 2, pid=7)
    assert acc.create(3, 1.0, guid="{CC}", parent_guid=zero, pid=9, parent_pid=7) == 1.0
    acc.create(4, 0.0, guid="{bb}", pid=10)
    assert acc.create(5, 1.0, guid="{DD}", parent_guid="{BB}", pid=11) == 1.0
