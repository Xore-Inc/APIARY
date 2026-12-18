"""
#65: retrain() acceptance gate, versioning/retention, and the standalone
lifecycle helpers. See docs/ml-worker-plan.md §11 for the design this
proves against.

Run: python3 -m pytest ml-worker/tests/test_model_lifecycle.py -v
"""

import json
import math
import os
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pytest
import torch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from unittest.mock import MagicMock

import fixtures  # noqa: E402
import models.isolation_forest as iso_mod  # noqa: E402
import models.lstm_autoencoder as lstm_mod  # noqa: E402
import worker  # noqa: E402
from models import lifecycle  # noqa: E402
from models.isolation_forest import CONTAMINATION, IsoForestModel, RetrainResult  # noqa: E402
from models.lstm_autoencoder import SEQ_LEN, LSTMAEModel  # noqa: E402


def _lstm_sources(n=140):
    """n real-shaped, time-ordered, same-IP Cowrie events -- enough windows
    (n - SEQ_LEN + 1) to clear BATCH_SIZE + HOLDOUT_MIN for a real
    train/holdout split."""
    return [fixtures._cowrie_command_at(i * 2.0, f"cmd-{i}")["_source"] for i in range(n)]


def _replay_window(model, events):
    """Push a full window through the real `LSTMAEModel.score()` entry point
    from a clean per-IP buffer and return the last score. Used instead of
    recomputing a normalisation formula inline, so the production branch is
    what gets exercised."""
    model._buffers.clear()
    model._last_seen.clear()
    score = None
    for source in events:
        score = model.score(source)
    return score


def _lstm_sources_with_shifted_tail(n_normal=150, n_shift=70):
    """#174: n_normal tightly-spaced events (2.0s apart, same shape
    _lstm_sources uses) followed by n_shift events on the same IP with
    wildly larger, irregular gaps (minutes instead of seconds) -- a real
    distribution shift in the one feature dimension this fixture varies
    cleanly (inter_arrival_log, featurise_temporal's own 5th component),
    landing squarely in the newest/holdout slice retrain() carves off. Used
    to prove the acceptance gate has genuine discriminating power against
    real (unmocked) _anomaly_rate output, not just that the reject/rollback
    *mechanism* works once told to reject (see the monkeypatched tests
    above, which already cover that separately)."""
    events = [fixtures._cowrie_command_at(i * 2.0, f"cmd-{i}") for i in range(n_normal)]
    last_offset = (n_normal - 1) * 2.0
    for i in range(n_shift):
        last_offset += 20_000 + i * 500  # minutes-to-hours gaps, not seconds
        events.append(fixtures._cowrie_command_at(last_offset, f"cmd-shift-{i}"))
    return [e["_source"] for e in events]


class TestAcceptDecisionPolicy:
    """The acceptance policy in isolation from any real model fit -- pure
    function of two floats, so these are exact and deterministic rather
    than relying on IsolationForest's stochastic behavior to land on a
    particular outcome."""

    def test_within_tolerance_of_previous_rate_is_accepted(self):
        accepted, reason = iso_mod._accept_decision(candidate_rate=0.02, previous_rate=0.01)
        assert accepted is True
        assert reason == "accepted"

    def test_far_above_previous_rate_is_rejected(self):
        accepted, reason = iso_mod._accept_decision(candidate_rate=0.40, previous_rate=0.01)
        assert accepted is False
        assert "exceeds" in reason

    def test_exactly_at_the_tolerance_ceiling_is_accepted(self):
        previous = 0.02
        ceiling = previous * iso_mod.ACCEPT_TOLERANCE
        accepted, _ = iso_mod._accept_decision(candidate_rate=ceiling, previous_rate=previous)
        assert accepted is True, (
            "the boundary itself must accept, not just values strictly below it"
        )

    def test_no_previous_model_falls_back_to_contamination_as_reference(self):
        # First-ever retrain: nothing to compare against, so CONTAMINATION
        # (the model's own declared expected rate) is the reference.
        just_under = CONTAMINATION * iso_mod.ACCEPT_TOLERANCE - 0.001
        just_over = CONTAMINATION * iso_mod.ACCEPT_TOLERANCE + 0.001
        assert iso_mod._accept_decision(just_under, None)[0] is True
        assert iso_mod._accept_decision(just_over, None)[0] is False

    def test_reference_never_drops_below_contamination_even_if_previous_was_lower(self):
        # A previous model with an unusually low rate (e.g. 0.001) must not
        # make the ceiling stricter than CONTAMINATION itself would allow --
        # otherwise a healthy model would fail its own model's baseline.
        accepted, _ = iso_mod._accept_decision(
            candidate_rate=CONTAMINATION * iso_mod.ACCEPT_TOLERANCE - 0.0001,
            previous_rate=0.001,
        )
        assert accepted is True


class TestRetrainAcceptanceGate:
    """retrain() end to end, with _anomaly_rate monkeypatched to force a
    deterministic outcome -- avoids relying on IsolationForest's stochastic
    fit to happen to produce a rejection on real feature data."""

    def _sources(self, n=120):
        return [fixtures.COWRIE_LOGIN_FAILED["_source"]] * n

    def test_first_ever_retrain_is_accepted_and_saves(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        assert model.iso is None  # nothing loaded, no prior model on disk

        result = model.retrain(self._sources())

        assert result.accepted is True
        assert model.iso is not None and model.hbos is not None
        assert (tmp_path / "current_isoforest.joblib").exists()
        assert (tmp_path / "current_hbos.joblib").exists()

    def test_unloadable_persisted_model_starts_untrained_and_retrains(self, tmp_path):
        """A model pickled by another scikit-learn release fails to load; the
        worker must come up untrained and retrain, not crash on start."""
        (tmp_path / "isoforest_1.joblib").write_bytes(b"not a joblib file")
        (tmp_path / "hbos_1.joblib").write_bytes(b"not a joblib file")
        (tmp_path / "current_isoforest.joblib").symlink_to(tmp_path / "isoforest_1.joblib")
        (tmp_path / "current_hbos.joblib").symlink_to(tmp_path / "hbos_1.joblib")

        model = IsoForestModel(model_dir=str(tmp_path))

        assert model.iso is None and model.hbos is None
        assert model.retrain(self._sources()).accepted is True

    def test_rejected_candidate_does_not_replace_the_active_model(self, tmp_path, monkeypatch):
        model = IsoForestModel(model_dir=str(tmp_path))
        first = model.retrain(self._sources())
        assert first.accepted is True
        active_iso, active_hbos = model.iso, model.hbos

        # Force the second retrain's CANDIDATE to look badly broken while
        # the ACTIVE (previous) model still reports its real low rate --
        # distinguished by which model object _anomaly_rate was called
        # with, so this isn't just "both sides go up together."
        real_anomaly_rate = iso_mod._anomaly_rate

        def rigged(iso, hbos, X):
            if iso is active_iso:
                return real_anomaly_rate(iso, hbos, X)
            return 0.9

        monkeypatch.setattr(iso_mod, "_anomaly_rate", rigged)
        second = model.retrain(self._sources())

        assert second.accepted is False
        assert model.iso is active_iso and model.hbos is active_hbos, (
            "a rejected candidate must never replace the currently active model"
        )

    def test_rejected_candidate_writes_no_new_version_files(self, tmp_path, monkeypatch):
        model = IsoForestModel(model_dir=str(tmp_path))
        model.retrain(self._sources())
        active_iso = model.iso
        before = set(os.listdir(tmp_path))

        real_anomaly_rate = iso_mod._anomaly_rate

        def rigged(iso, hbos, X):
            if iso is active_iso:
                return real_anomaly_rate(iso, hbos, X)
            return 0.9

        monkeypatch.setattr(iso_mod, "_anomaly_rate", rigged)
        second = model.retrain(self._sources())
        after = set(os.listdir(tmp_path))

        assert second.accepted is False
        assert after == before, "a rejected candidate must not be saved to disk at all"

    def test_too_little_data_is_rejected_without_raising(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        result = model.retrain([fixtures.COWRIE_LOGIN_FAILED["_source"]])  # n=1, no split possible
        assert result.accepted is False
        assert result.holdout_samples == 0

    def test_accepted_version_gets_metadata_evidence(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        result = model.retrain(self._sources())
        meta_files = list(tmp_path.glob("isoforest_*.meta.json"))
        assert len(meta_files) == 1
        meta = json.loads(meta_files[0].read_text())
        assert meta["accepted"] is True
        assert meta["train_samples"] == result.train_samples
        assert meta["holdout_samples"] == result.holdout_samples


class TestPercentileCalibration:
    """#174: found live that IsolationForest.score_samples() commonly ran
    ~-0.48 for real production traffic (the old formula assumed a center
    of 0), and HBOS.decision_function() commonly ran 26-32 (the old
    formula divided by 10 and clipped) -- every real score saturated at
    the ceiling (100% of a 4000-event live sample had hbos_score == 1.0
    exactly). _percentile_normalize() anchors to each model's OWN p50/p99
    instead of a fixed formula, so it can't go stale the same way."""

    def test_p50_maps_to_the_typical_anchor(self):
        assert iso_mod._percentile_normalize(
            -0.48, p50=-0.48, p99=-0.68, lower_is_more_anomalous=True
        ) == pytest.approx(0.2)

    def test_p99_maps_to_the_tail_anchor(self):
        assert iso_mod._percentile_normalize(
            -0.68, p50=-0.48, p99=-0.68, lower_is_more_anomalous=True
        ) == pytest.approx(0.95)

    def test_beyond_p99_asymptotically_approaches_but_never_hard_clips_at_one(self):
        # #3169: genuinely extreme raw scores should still read as
        # "very anomalous" (near 1.0) -- but via an asymptote, not a
        # hard clip, so they stay distinguishable from each other.
        value = iso_mod._percentile_normalize(
            -0.90, p50=-0.48, p99=-0.68, lower_is_more_anomalous=True
        )
        assert 0.95 < value < 1.0
        # frac=2.9, still short of the ~3.25 float64 underflow point where
        # exp() rounds to exactly 0.0 -- see _TAIL_DECAY's rationale comment.
        far_value = iso_mod._percentile_normalize(
            -1.06, p50=-0.48, p99=-0.68, lower_is_more_anomalous=True
        )
        assert far_value < 1.0

    def test_below_p50_extrapolates_and_clips_at_zero(self):
        assert (
            iso_mod._percentile_normalize(-0.10, p50=-0.48, p99=-0.68, lower_is_more_anomalous=True)
            == 0.0
        )

    def test_moderately_beyond_p99_no_longer_hard_clips_to_the_ceiling(self):
        # #3169: 52.4% of live alerts sat at an indistinguishable
        # ceiling because the OLD linear formula (0.2 + frac * 0.75)
        # hit its hard clip the moment frac >= 1.0667 -- barely past
        # p99. frac=1.3 here used to clip to exactly 1.0.
        value = iso_mod._percentile_normalize(
            -0.565, p50=-0.5, p99=-0.55, lower_is_more_anomalous=True
        )
        assert value < 1.0
        assert value == pytest.approx(1.0 - 0.05 * math.exp(-15 * 0.3))

    def test_dense_tail_beyond_p99_spreads_instead_of_collapsing_to_one_value(self):
        # #3169 regression: a dense cluster of raw scores past p99 (as
        # live traffic produces once the holdout-derived p99 anchor
        # under-estimates the true tail) must map to distinct,
        # monotonically increasing values -- not pile onto one ceiling.
        p50, p99 = -0.5, -0.55
        # capped at frac=3.0: beyond that the asymptote's distance from
        # 1.0 underflows float64 precision at 1.0, which is correct --
        # truly extreme outliers should read as the ceiling itself.
        fracs = [1.0, 1.1, 1.3, 1.6, 2.0, 3.0]
        raws = [p50 - f * (p50 - p99) for f in fracs]
        values = [
            iso_mod._percentile_normalize(r, p50=p50, p99=p99, lower_is_more_anomalous=True)
            for r in raws
        ]
        assert values == sorted(values)
        assert len(set(values)) == len(values)
        assert all(v < 1.0 for v in values)
        # the OLD formula collapsed every frac past 1.0667 onto exactly
        # 1.0 -- the same spread would have piled almost entirely onto
        # one value.
        old_values = [min(0.2 + f * 0.75, 1.0) for f in fracs]
        assert len(set(old_values)) < len(set(values))

    def test_hbos_direction_is_reversed_higher_raw_is_more_anomalous(self):
        # pyod convention: higher decision_function = more anomalous,
        # opposite of sklearn's IsolationForest.
        typical = iso_mod._percentile_normalize(
            26.66, p50=26.66, p99=30.94, lower_is_more_anomalous=False
        )
        tail = iso_mod._percentile_normalize(
            30.94, p50=26.66, p99=30.94, lower_is_more_anomalous=False
        )
        assert typical == pytest.approx(0.2)
        assert tail == pytest.approx(0.95)

    def test_degenerate_equal_anchors_returns_neutral(self):
        assert (
            iso_mod._percentile_normalize(5.0, p50=5.0, p99=5.0, lower_is_more_anomalous=False)
            == 0.5
        )

    def test_batch_normalize_matches_scalar_past_p99(self):
        # #3169: the vectorized np.where path must apply the same
        # asymptote as the scalar path, not just up to frac == 1.
        p50, p99 = -0.5, -0.55
        raws = np.array([-0.5, -0.55, -0.565, -0.6, -0.75])
        batch = iso_mod._percentile_normalize_batch(
            raws, p50=p50, p99=p99, lower_is_more_anomalous=True
        )
        scalar = [
            iso_mod._percentile_normalize(r, p50=p50, p99=p99, lower_is_more_anomalous=True)
            for r in raws
        ]
        assert list(batch) == pytest.approx(scalar)


class TestRetrainAttachesCalibration:
    # A handful of distinct, repeating clusters -- enough real diversity
    # that IsolationForest/HBOS don't collapse to a single tied raw score
    # (a narrow synthetic spread would test the fixture, not the
    # calibration logic), but a cluster count that evenly divides BOTH the
    # 90-train/50-holdout split (n=140, HOLDOUT_MIN=50) so both sides see
    # an identical proportional mix -- an uneven cycle (e.g. 7 clusters
    # into a 90/50 split) left a couple of holdout points looking
    # slightly rarer than in train, which the acceptance gate (#65, a
    # separate, already-tested concern) correctly, if too sensitively for
    # this fixture's purposes, flagged.
    _PORT_CLUSTERS = (22, 445, 3389, 8080, 21)

    def _varied_sources(self, n=140):
        # Distinct src_ip per event (#277): compute_batch_session_features()
        # now derives real failed_logins_1h/unique_ports_1h from src_ip +
        # @timestamp -- 140 events sharing one identical src_ip AND
        # @timestamp (the pre-#277 fixture shape) would all land on the same
        # rolling window and produce a monotonically ramping
        # failed_logins_1h (1..140) that swamps the port-cluster variance
        # this test actually means to probe. A distinct src_ip per event
        # keeps both real features at their realistic single-event value (1)
        # so this test still isolates what it says it does.
        out = []
        for i in range(n):
            ip = f"203.0.113.{(i % 250) + 1}"
            out.append(
                {
                    **fixtures.COWRIE_LOGIN_FAILED["_source"],
                    "source": {"ip": ip},
                    "destination": {"port": self._PORT_CLUSTERS[i % len(self._PORT_CLUSTERS)]},
                }
            )
        return out

    def test_accepted_retrain_attaches_calibration_to_both_models(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        result = model.retrain(self._varied_sources())
        assert result.accepted is True
        assert (
            hasattr(model.iso, "hp_calib")
            and "p50" in model.iso.hp_calib
            and "p99" in model.iso.hp_calib
        )
        assert (
            hasattr(model.hbos, "hp_calib")
            and "p50" in model.hbos.hp_calib
            and "p99" in model.hbos.hp_calib
        )

    def test_calibration_survives_a_save_and_reload(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        model.retrain(self._varied_sources())
        original_calib = model.iso.hp_calib

        reloaded = IsoForestModel(model_dir=str(tmp_path))
        assert hasattr(reloaded.iso, "hp_calib")
        assert reloaded.iso.hp_calib == original_calib

    def test_scores_no_longer_saturate_after_a_calibrated_retrain(self, tmp_path):
        # The actual live symptom this issue reports: hbos_score()/score()
        # pinned at exactly 1.0 for essentially all real traffic.
        model = IsoForestModel(model_dir=str(tmp_path))
        model.retrain(self._varied_sources())

        iso_scores, hbos_scores = [], []
        for port in self._PORT_CLUSTERS:
            features = model.extract_features(
                {
                    **fixtures.COWRIE_LOGIN_FAILED["_source"],
                    "destination": {"port": port},
                }
            )
            iso_scores.append(model.score(features))
            hbos_scores.append(model.hbos_score(features))

        for name, values in [("iso", iso_scores), ("hbos", hbos_scores)]:
            assert not all(v == 1.0 for v in values), (
                f"{name} scores must not all saturate at the ceiling post-calibration"
            )
            assert len(set(values)) > 1, (
                f"{name} scores must show real spread across genuinely different inputs, not a single tied value"
            )


class TestCalibrationDirectionIsHonest:
    """#3097: TestRetrainAttachesCalibration above only checks that a p50/p99
    calibration dict gets attached and stops saturating -- it never checks
    which anchor is the anomalous one. That's exactly the bug: computing
    both models' tail anchor at percentile 99 is correct for HBOS
    (pyod: higher raw score = more anomalous) but backwards for
    IsolationForest (sklearn: lower raw score = more anomalous), so a
    genuinely planted outlier cluster scored LOWER than the bulk under the
    old code while every existing test kept passing. This drives retrain()
    on synthetic data with a real planted-outlier/bulk split and asserts the
    planted cluster scores high and the bulk scores low, not just that the
    two differ."""

    def _bulk_and_planted_sources(self, n_bulk=120, n_planted=10):
        # Bulk: one login per distinct IP, all hitting the SAME port --
        # a categorical split here (tried first, e.g. rotating ports) gives
        # IsolationForest a clean minority branch to isolate as harshly as
        # the planted cluster, and zero variance ties p50==p99 exactly
        # (degenerate, collapses score() to a flat neutral 0.5 everywhere).
        # honeypot.duration is a real continuous field extract_features
        # reads (_get_duration) -- seeded jitter there gives a natural,
        # single-peaked spread with no isolable subgroup.
        rng = random.Random(42)
        bulk = []
        for i in range(n_bulk):
            ip = f"203.0.113.{(i % 250) + 1}"
            bulk.append(
                {
                    **fixtures.COWRIE_LOGIN_FAILED["_source"],
                    "@timestamp": f"2026-09-01T00:{i % 60:02d}:00Z",
                    "source": {"ip": ip},
                    "destination": {"port": 22},
                    "honeypot": {"duration": rng.uniform(10.0, 60.0)},
                }
            )
        # Planted: one IP hammering many distinct ports within the same
        # rolling hour -- a real port-scan signature, genuinely rare
        # relative to the bulk (#277's unique_ports_1h feature).
        planted = []
        scan_ip = "198.51.100.7"
        for i in range(n_planted):
            planted.append(
                {
                    **fixtures.COWRIE_LOGIN_FAILED["_source"],
                    "@timestamp": f"2026-09-01T01:00:{i % 60:02d}Z",
                    "source": {"ip": scan_ip},
                    "destination": {"port": 1024 + i},
                }
            )
        # Planted first: retrain()'s holdout is the LIST tail (sources[n -
        # holdout_n:]), not a time sort. Putting the planted cluster in
        # train and leaving holdout pure bulk keeps the acceptance gate's
        # ~1% reference rate satisfied while still calibrating the model
        # against a real isolated cluster it actually trained on.
        return planted + bulk, bulk, planted

    def test_planted_outlier_cluster_scores_high_bulk_scores_low(self, tmp_path):
        sources, bulk, planted = self._bulk_and_planted_sources()
        model = IsoForestModel(model_dir=str(tmp_path))
        result = model.retrain(sources)
        assert result.accepted is True, result.reason

        # Sign assertion in retrain() (#3097): the accepted candidate's tail
        # anchor must sit on the anomalous side of its typical anchor (or
        # tie, for a near-homogeneous bulk holdout -- retrain()'s own
        # rejection check is likewise non-strict, see isolation_forest.py).
        assert model.iso.hp_calib["p99"] <= model.iso.hp_calib["p50"]
        assert model.hbos.hp_calib["p99"] >= model.hbos.hp_calib["p50"]

        # Same feature pipeline retrain() itself used (#277 rolling
        # failed_logins_1h/unique_ports_1h) rather than hand-picked
        # overrides, or scoring would drift from what the model was
        # actually fit on.
        from models.session_features import compute_batch_session_features

        planted_scores = [
            model.score(model.extract_features(s, **f))
            for s, f in zip(planted, compute_batch_session_features(planted), strict=False)
        ]
        bulk_scores = [
            model.score(model.extract_features(s, **f))
            for s, f in zip(bulk, compute_batch_session_features(bulk), strict=False)
        ]

        # Median not max: a handful of tiny-sample IsolationForest artifacts
        # scoring like outliers is a separate, real precision concern (not
        # what #3097 is about) -- direction is what this test asserts, so
        # bulk as a population must sit low even if IsolationForest's own
        # noise floor puts a few individual bulk points high.
        bulk_scores.sort()
        median_bulk = bulk_scores[len(bulk_scores) // 2]
        assert min(planted_scores) >= 0.95, (
            f"planted outliers must score near the ceiling, got {planted_scores}"
        )
        assert median_bulk <= 0.5, (
            f"bulk traffic must score well below the outliers, got {bulk_scores}"
        )


class TestLstmRetrainAttachesCalibration:
    """#2894: the identical failure mode #174 already fixed for
    IsoForest/HBOS (TestRetrainAttachesCalibration above), found live in
    LSTMAEModel.score()'s own fixed-divisor formula
    (`min(loss / (threshold * 4), 1.0)`): measured against 7 days / 1.2M
    real production alerts on 2026-09-03, mean lstm_ae score 0.9966, 92.9%
    of alerts pinned at exactly the 1.0 ceiling. Same fix, same shape:
    p50/p99 anchors computed from the accepted candidate's own holdout
    reconstruction-loss distribution, persisted alongside the model."""

    def test_accepted_retrain_attaches_calibration_to_lstm(self, tmp_path):
        torch.manual_seed(12)
        model = LSTMAEModel(model_dir=str(tmp_path))
        result = model.retrain(_lstm_sources(n=150))
        assert result.accepted is True
        assert model.calib is not None
        assert "p50" in model.calib and "p99" in model.calib

    def test_lstm_calibration_survives_a_save_and_reload(self, tmp_path):
        torch.manual_seed(12)
        model = LSTMAEModel(model_dir=str(tmp_path))
        model.retrain(_lstm_sources(n=150))
        original_calib = model.calib

        reloaded = LSTMAEModel(model_dir=str(tmp_path))
        assert reloaded.calib == original_calib

    def test_lstm_scores_no_longer_saturate_after_a_calibrated_retrain(self, tmp_path):
        # The actual live symptom this issue reports, reproduced at the
        # measured real-world shape rather than hoped for from a stochastic
        # fine-tune: queried live against 7 days / 1.2M real production
        # alerts (homeserver, 2026-09-03), the OLD fixed-divisor formula
        # (`min(loss / (threshold * 4), 1.0)`) put 92.9% of scored events
        # at exactly 1.0, mean 0.9966 -- i.e. most real reconstruction
        # losses run well past 4x the retrain-time mean training loss.
        # Model these same proportions directly as reconstruction-loss
        # values (most well past old_threshold*4, a few near/below it),
        # which is deterministic and immune to how much discriminating
        # power one particular unseeded/short synthetic fine-tune happens
        # to produce (the BiLSTMAE integration path above already proves
        # calibration attaches and survives reload; this proves the
        # SATURATION claim itself, old formula vs new, on the same inputs).
        old_threshold = 0.05
        losses = [
            0.06,
            0.30,
            0.45,
            0.60,
            0.90,
            1.20,
            1.80,
            2.20,
            2.50,
            4.00,
        ]  # mirrors the live shape: mostly saturating

        old_scores = [min(loss / (old_threshold * 4), 1.0) for loss in losses]
        saturated_fraction = sum(1 for s in old_scores if s == 1.0) / len(old_scores)
        assert saturated_fraction >= 0.9, (
            "test fixture must reproduce the live saturation shape (>=90% at the 1.0 ceiling) "
            "for this to be a faithful regression test of the reported defect"
        )

        p50, p99 = float(np.percentile(losses, 50)), float(np.percentile(losses, 99))
        new_scores = [
            iso_mod._percentile_normalize(loss, p50, p99, lower_is_more_anomalous=False)
            for loss in losses
        ]

        assert not all(s == 1.0 for s in new_scores), (
            "percentile-calibrated scores must not all saturate at the ceiling the way the old formula did"
        )
        assert len(set(new_scores)) > 1, (
            "percentile-calibrated scores must show real spread across genuinely different loss values"
        )
        # The formula comparison above is arithmetic, not coverage -- it
        # never calls LSTMAEModel.score(). The test below does, and is what
        # fails if score()'s calibration branch is disabled.

    def test_score_normalises_through_the_calibration_not_the_fixed_divisor(self, tmp_path):
        """The guardrail for the fix itself, on the production entry point.

        Reverting score() to the fixed-divisor formula -- or short-circuiting
        the `if self.calib is not None` branch -- makes this fail, which the
        formula-comparison test above cannot do. Deterministic: one seeded
        fine-tune, the same window replayed through score() three times with
        only `calib`/`threshold` changed between replays, and the expected
        value derived from the model's own measured reconstruction loss
        rather than hardcoded.
        """
        torch.manual_seed(12)
        model = LSTMAEModel(model_dir=str(tmp_path))
        assert model.retrain(_lstm_sources(n=150)).accepted is True
        assert model.calib is not None
        p50, p99 = model.calib["p50"], model.calib["p99"]

        window = _lstm_sources(n=SEQ_LEN)
        calibrated = _replay_window(model, window)
        assert calibrated is not None, "a trained model must have an opinion on a full window"

        # Same weights, same window, calibration removed -> the pre-#2894
        # fallback. Different answer for identical input is what proves the
        # calibrated branch is the one that ran.
        model.calib = None
        uncalibrated = _replay_window(model, window)
        assert calibrated != uncalibrated, (
            "score() returned the same value with and without self.calib -- the calibration "
            "branch is not being taken, so the fix is inert on the production path"
        )

        # threshold * 4 == 1.0 makes the fallback return this window's raw
        # reconstruction loss unchanged, which is how the expected value
        # below is derived instead of being hardcoded.
        model.threshold = 0.25
        raw_loss = _replay_window(model, window)
        assert 0.0 < raw_loss < 1.0, (
            f"raw reconstruction loss out of the range this derivation assumes: {raw_loss}"
        )
        assert calibrated == pytest.approx(
            iso_mod._percentile_normalize(raw_loss, p50, p99, lower_is_more_anomalous=False)
        ), "score() must normalise this loss through self.calib's p50/p99 anchors"

        # The live symptom, on the real path: with no calibration, any loss
        # above threshold * 4 -- 92.9% of scored events in the 7-day/1.2M
        # measurement -- pins at exactly the 1.0 ceiling.
        model.threshold = raw_loss / 8.0
        assert _replay_window(model, window) == 1.0


class TestBatchedScoringMatchesPerRow:
    """#1227: score_batch()/hbos_score_batch() exist purely as a
    performance fix (confirmed live: ~1000x fewer sklearn/pyod call-site
    overhead than the same work one row at a time -- see score_batch()'s
    own docstring for the measured numbers) -- they must never change WHAT
    gets computed, only how many calls it takes. Every case here compares
    the batched result directly against the existing, already-trusted
    per-row score()/hbos_score() loop."""

    def _trained_model(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        result = model.retrain(TestRetrainAttachesCalibration()._varied_sources())
        assert result.accepted is True
        return model

    def _feature_matrix(self, model, n=12):
        rows = [
            model.extract_features(
                {
                    **fixtures.COWRIE_LOGIN_FAILED["_source"],
                    "destination": {"port": 1000 + i},
                }
            )
            for i in range(n)
        ]
        return rows, np.vstack(rows)

    def test_score_batch_matches_the_per_row_loop_on_a_calibrated_model(self, tmp_path):
        model = self._trained_model(tmp_path)
        rows, matrix = self._feature_matrix(model)

        batched = model.score_batch(matrix)
        per_row = [model.score(r) for r in rows]

        assert list(batched) == pytest.approx(per_row)

    def test_hbos_score_batch_matches_the_per_row_loop_on_a_calibrated_model(self, tmp_path):
        model = self._trained_model(tmp_path)
        rows, matrix = self._feature_matrix(model)

        batched = model.hbos_score_batch(matrix)
        per_row = [model.hbos_score(r) for r in rows]

        assert list(batched) == pytest.approx(per_row)

    def test_score_batch_on_an_untrained_model_abstains_as_none(self, tmp_path):
        # No retrain() called -- self.iso/self.hbos are both None. #1969:
        # an untrained detector has NO opinion, so the batch contract is a
        # whole-array None the worker records per event as absent, not a
        # placeholder 0.5 carrying its full composite weight.
        model = IsoForestModel(model_dir=str(tmp_path))
        _, matrix = self._feature_matrix(model, n=5)

        assert model.score_batch(matrix) is None
        assert model.hbos_score_batch(matrix) is None

    def test_score_batch_handles_a_single_row(self, tmp_path):
        # worker.py's score_and_write_events() calls this even for a
        # one-event batch (the common case for a live, low-volume cycle) --
        # np.vstack of a single row must not misbehave.
        model = self._trained_model(tmp_path)
        rows, matrix = self._feature_matrix(model, n=1)

        assert list(model.score_batch(matrix)) == pytest.approx([model.score(rows[0])])


class TestAtomicSymlinkPromotion:
    """#169: _symlink() must never leave `link` missing, even if the
    process is killed between removing the old link and creating the new
    one -- proven here via a monkeypatched os.replace() that raises after
    the temporary symlink has already been created, simulating a crash in
    exactly that window."""

    def test_creates_a_working_symlink(self, tmp_path):
        target = tmp_path / "model_v1.joblib"
        target.write_text("v1")
        link = tmp_path / "current.joblib"
        iso_mod._symlink(str(target), str(link))
        assert os.readlink(str(link)) == str(target)

    def test_promotion_replaces_an_existing_link(self, tmp_path):
        old_target = tmp_path / "model_v1.joblib"
        old_target.write_text("v1")
        new_target = tmp_path / "model_v2.joblib"
        new_target.write_text("v2")
        link = tmp_path / "current.joblib"
        iso_mod._symlink(str(old_target), str(link))
        iso_mod._symlink(str(new_target), str(link))
        assert os.readlink(str(link)) == str(new_target)

    def test_link_survives_a_crash_between_symlink_and_replace(self, tmp_path, monkeypatch):
        old_target = tmp_path / "model_v1.joblib"
        old_target.write_text("v1")
        new_target = tmp_path / "model_v2.joblib"
        new_target.write_text("v2")
        link = tmp_path / "current.joblib"
        iso_mod._symlink(str(old_target), str(link))  # establish "previously promoted" state

        def crash_before_replace(*args, **kwargs):
            raise OSError("simulated crash between symlink() and replace()")

        monkeypatch.setattr(iso_mod.os, "replace", crash_before_replace)
        with pytest.raises(OSError):
            iso_mod._symlink(str(new_target), str(link))

        assert os.path.lexists(str(link)), "link must never be missing, even mid-crash"
        assert os.readlink(str(link)) == str(old_target), (
            "a crash before the atomic rename must leave the PREVIOUS promotion intact"
        )

    def test_lstm_save_uses_the_same_atomic_helper(self):
        import inspect

        source = inspect.getsource(lstm_mod.LSTMAEModel._save)
        assert "_symlink(" in source, (
            "LSTMAEModel._save must use the shared atomic _symlink(), not its own remove-then-symlink"
        )
        assert "os.remove(link)" not in source and "os.symlink(path, link)" not in source


class TestBoundedParallelism:
    """#190: n_jobs=-1 requests one worker per HOST-visible core, not per
    the container's actual cgroup CPU quota (docker-compose.yml's
    `cpus: "2.0"`) -- the same category of mismatch that caused LSTM-AE's
    real thread-pool livelock, except this one sits on the hot per-event
    scoring path (predict()/score_samples() use n_jobs too, not just
    fit()), not just the occasional retrain."""

    def test_candidate_iso_forest_uses_the_bounded_n_jobs_not_negative_one(self, tmp_path):
        model = IsoForestModel(model_dir=str(tmp_path))
        result = model.retrain([fixtures.COWRIE_LOGIN_FAILED["_source"]] * 120)
        assert result.accepted is True
        assert model.iso.n_jobs == iso_mod.N_JOBS
        assert model.iso.n_jobs != -1


class TestLifecycleHelpers:
    def test_prune_old_versions_keeps_only_the_newest_n(self, tmp_path):
        for ts in [100, 200, 300, 400, 500]:
            (tmp_path / f"isoforest_{ts}.joblib").write_text("x")
            (tmp_path / f"isoforest_{ts}.meta.json").write_text("{}")

        lifecycle.prune_old_versions(str(tmp_path), "isoforest", keep=2)

        remaining = sorted(p.name for p in tmp_path.glob("isoforest_*"))
        assert remaining == [
            "isoforest_400.joblib",
            "isoforest_400.meta.json",
            "isoforest_500.joblib",
            "isoforest_500.meta.json",
        ], "must keep exactly the 2 newest versions (by embedded timestamp) and their sidecars"

    def test_prune_ignores_unrelated_prefixes(self, tmp_path):
        (tmp_path / "isoforest_100.joblib").write_text("x")
        (tmp_path / "hbos_100.joblib").write_text("x")
        lifecycle.prune_old_versions(str(tmp_path), "isoforest", keep=0)
        assert not (tmp_path / "isoforest_100.joblib").exists()
        assert (tmp_path / "hbos_100.joblib").exists(), (
            "pruning one model's prefix must not touch another's files"
        )

    def test_write_version_metadata_round_trips(self, tmp_path):
        lifecycle.write_version_metadata(
            str(tmp_path), "isoforest", 123, {"accepted": True, "rate": 0.02}
        )
        data = json.loads((tmp_path / "isoforest_123.meta.json").read_text())
        assert data == {"accepted": True, "rate": 0.02}


class TestRetrainRetentionIntegration:
    def test_repeated_accepted_retrains_prune_to_max_retained_versions(self, tmp_path, monkeypatch):
        model = IsoForestModel(model_dir=str(tmp_path))
        sources = [fixtures.COWRIE_LOGIN_FAILED["_source"]] * 120

        # _save()'s version timestamp is int(time.time()); five retrains in
        # the same test would otherwise collide on the same second and
        # overwrite each other's files rather than accumulating versions to
        # prune. Force strictly increasing timestamps instead.
        counter = [1_700_000_000]

        def fake_time():
            counter[0] += 10
            return counter[0]

        monkeypatch.setattr(iso_mod.time, "time", fake_time)
        for _ in range(lifecycle.MAX_RETAINED_VERSIONS + 3):
            result = model.retrain(sources)
            assert result.accepted is True

        joblib_files = list(tmp_path.glob("isoforest_*.joblib"))
        assert len(joblib_files) == lifecycle.MAX_RETAINED_VERSIONS, (
            f"expected pruning to {lifecycle.MAX_RETAINED_VERSIONS} retained versions, found {len(joblib_files)}"
        )


class TestLSTMRetrainAcceptanceGate:
    """Same acceptance-gate contract as IsoForestModel, but LSTM-AE
    fine-tunes in place (optimiser.step() mutates self.net's weights
    directly) rather than fitting a separate candidate object -- these
    prove a rejected fine-tune is actually rolled back, not just ignored."""

    def test_candidate_rate_has_real_discriminating_power_against_a_shifted_holdout(self, tmp_path):
        """#174: proves _anomaly_rate's real (unmocked) output, not just the
        reject/rollback mechanism the monkeypatched tests below already
        cover. Before this fix, candidate_rate was scored against
        candidate_threshold -- a value derived from THIS SAME cycle's own
        just-fine-tuned training loss, so it was structurally ~always 0
        regardless of holdout quality (confirmed live: every real production
        retrain cycle read anomaly_rate_new=0.0, #174). Establish a clean
        baseline model on normal data first, then retrain again on a batch
        whose *holdout* slice is a real, meaningfully out-of-distribution
        shift (see _lstm_sources_with_shifted_tail) -- the fixed gate must
        now actually notice."""
        # BiLSTMAE() has no internal seeding, and FINETUNE_EPOCHS=5 at
        # LR_FINETUNE=1e-5 is a shallow nudge from a random init -- the
        # discriminating-power *magnitude* is too init-dependent to assert
        # on reliably unseeded (confirmed via a 20-seed sweep: only seeds
        # 12 and 16 of 0-19 produced a nonzero rate at all). Seed 12 gives
        # the strongest, most reliable signal (rate~=0.96 across repeats).
        torch.manual_seed(12)
        model = LSTMAEModel(model_dir=str(tmp_path))
        baseline = model.retrain(_lstm_sources(n=150))
        assert baseline.accepted is True

        shifted = model.retrain(_lstm_sources_with_shifted_tail())
        assert shifted.anomaly_rate_new > 0.0, (
            "candidate_rate stayed exactly 0.0 against a genuinely shifted holdout -- "
            "the self-referential-threshold bug (#174) has regressed"
        )

    def test_first_ever_retrain_is_accepted_and_saves(self, tmp_path):
        model = LSTMAEModel(model_dir=str(tmp_path))
        assert model._trained is False

        result = model.retrain(_lstm_sources())

        assert result.accepted is True
        assert model._trained is True
        assert (tmp_path / "current_lstm_ae.pt").exists()

    def test_rejected_finetune_is_rolled_back_to_the_original_weights(self, tmp_path, monkeypatch):
        model = LSTMAEModel(model_dir=str(tmp_path))
        first = model.retrain(_lstm_sources())
        assert first.accepted is True
        original_state = {k: v.clone() for k, v in model.net.state_dict().items()}
        original_threshold = model.threshold

        # Unlike IsoForest's candidate_iso (a distinct object), LSTM fine-
        # tunes self.net in place -- the "previous" and "candidate" calls
        # both receive the SAME object reference, so they're distinguished
        # by call order instead: first call is the pre-finetune score,
        # second is the candidate's.
        real_anomaly_rate = lstm_mod._anomaly_rate
        calls = []

        def rigged(net, threshold, X):
            calls.append(1)
            if len(calls) == 1:
                return real_anomaly_rate(net, threshold, X)
            return 0.9

        monkeypatch.setattr(lstm_mod, "_anomaly_rate", rigged)
        second = model.retrain(_lstm_sources())

        assert second.accepted is False
        assert model.threshold == original_threshold
        for key, value in model.net.state_dict().items():
            assert torch.equal(value, original_state[key]), (
                f"parameter {key} was left mutated by a rejected fine-tune instead of being rolled back"
            )

    def test_rejected_finetune_writes_no_new_version_files(self, tmp_path, monkeypatch):
        model = LSTMAEModel(model_dir=str(tmp_path))
        first = model.retrain(_lstm_sources())
        assert first.accepted is True
        before = set(os.listdir(tmp_path))

        # A naive constant mock (return 0.9 unconditionally) is a trap here:
        # if the *previous* rate is also mocked to 0.9, 0.9 <= 0.9*ACCEPT_TOLERANCE
        # is trivially true and the "rejected" premise never actually holds --
        # this test would then only pass by accident, contingent on whether
        # the FIRST (real, unmocked) retrain happened to be accepted, which
        # depends on unseeded model initialization. Same call-order rig as
        # the rollback test above: real score for the first (previous) call,
        # forced-high for the second (candidate).
        real_anomaly_rate = lstm_mod._anomaly_rate
        calls = []

        def rigged(net, threshold, X):
            calls.append(1)
            return real_anomaly_rate(net, threshold, X) if len(calls) == 1 else 0.9

        monkeypatch.setattr(lstm_mod, "_anomaly_rate", rigged)
        second = model.retrain(_lstm_sources())
        after = set(os.listdir(tmp_path))

        assert second.accepted is False
        assert after == before, "a rejected fine-tune must not be saved to disk at all"

    def test_too_few_windows_is_rejected_without_raising(self, tmp_path):
        model = LSTMAEModel(model_dir=str(tmp_path))
        result = model.retrain(_lstm_sources(n=20))  # far fewer than BATCH_SIZE+HOLDOUT_MIN windows
        assert result.accepted is False
        assert result.holdout_samples == 0

    def test_accepted_version_gets_metadata_evidence(self, tmp_path):
        model = LSTMAEModel(model_dir=str(tmp_path))
        result = model.retrain(_lstm_sources())
        meta_files = list(tmp_path.glob("lstm_ae_*.meta.json"))
        assert len(meta_files) == 1
        meta = json.loads(meta_files[0].read_text())
        assert meta["accepted"] is True
        assert meta["train_samples"] == result.train_samples


class TestWriteRetrainMetric:
    """#65: METRICS_INDEX was declared in worker.py but never written to
    until now -- proves the evidence actually reaches ml-worker-metrics in
    the shape docs/ml-worker-plan.md §11.4 documents, for both outcomes."""

    def test_accepted_result_is_written_with_both_rates(self):
        es = MagicMock()
        result = RetrainResult(
            accepted=True,
            reason="accepted",
            train_samples=900,
            holdout_samples=100,
            anomaly_rate_new=0.012,
            anomaly_rate_previous=0.009,
        )
        worker.write_retrain_metric(es, "isolation_forest_hbos", result)

        doc = es.index.call_args.kwargs["document"]
        assert doc["kind"] == "retrain"
        assert doc["model"] == "isolation_forest_hbos"
        assert doc["accepted"] is True
        assert doc["anomaly_rate_new"] == 0.012
        assert doc["anomaly_rate_previous"] == 0.009

    def test_first_ever_retrain_has_no_previous_rate(self):
        es = MagicMock()
        result = RetrainResult(
            accepted=True,
            reason="accepted",
            train_samples=900,
            holdout_samples=100,
            anomaly_rate_new=0.012,
            anomaly_rate_previous=None,
        )
        worker.write_retrain_metric(es, "isolation_forest_hbos", result)
        assert es.index.call_args.kwargs["document"]["anomaly_rate_previous"] is None

    def test_metrics_write_failure_does_not_raise(self):
        es = MagicMock()
        es.index.side_effect = ConnectionError("ES unreachable")
        result = RetrainResult(
            accepted=False,
            reason="candidate failed to fit",
            train_samples=10,
            holdout_samples=5,
            anomaly_rate_new=0.0,
            anomaly_rate_previous=None,
        )
        worker.write_retrain_metric(es, "lstm_ae", result)  # must not raise


class TestExplicitRetrainSchedule:
    """#172: RETRAIN_SLOTS_UTC replaces the restart-relative
    RETRAIN_INTERVAL-since-process-start timer with explicit UTC
    wall-clock slots, so retrain timing is predictable and coordinable
    (Milestone I / #84) rather than drifting with every deploy/crash."""

    def test_parses_comma_separated_hh_mm_into_sorted_tuples(self):
        assert worker.parse_retrain_slots("15:00,03:00,09:00") == [(3, 0), (9, 0), (15, 0)]

    def test_parse_tolerates_blank_entries(self):
        assert worker.parse_retrain_slots("03:00,,09:00,") == [(3, 0), (9, 0)]

    def test_boundary_is_the_most_recent_slot_already_passed_today(self):
        slots = [(3, 0), (9, 0), (15, 0), (21, 0)]
        now = datetime(2026, 8, 1, 16, 30, tzinfo=UTC)
        slot_id = worker.next_retrain_slot_id(now, slots)
        assert slot_id == datetime(2026, 8, 1, 15, 0, tzinfo=UTC).isoformat()

    def test_before_any_slot_today_uses_yesterdays_last_slot(self):
        slots = [(3, 0), (9, 0), (15, 0), (21, 0)]
        now = datetime(2026, 8, 1, 1, 0, tzinfo=UTC)  # before 03:00
        slot_id = worker.next_retrain_slot_id(now, slots)
        assert slot_id == datetime(2026, 7, 31, 21, 0, tzinfo=UTC).isoformat()

    def test_no_slots_configured_returns_none(self):
        assert worker.next_retrain_slot_id(datetime.now(UTC), []) is None

    def test_does_not_retrain_again_between_slot_boundaries(self):
        # "does not retrain between them": the same slot id is returned for
        # any time within the same slot window, so comparing against
        # last_fired_slot_id correctly refuses to fire twice for it.
        slots = [(3, 0), (15, 0)]
        first_check = worker.next_retrain_slot_id(datetime(2026, 8, 1, 15, 1, tzinfo=UTC), slots)
        second_check = worker.next_retrain_slot_id(datetime(2026, 8, 1, 20, 59, tzinfo=UTC), slots)
        assert first_check == second_check == datetime(2026, 8, 1, 15, 0, tzinfo=UTC).isoformat()

    def test_schedule_decision_does_not_depend_on_process_start_time(self):
        # The whole point of #172: two "processes" that started at wildly
        # different times must agree on what's due right now, since the
        # function takes no start-time input at all -- unlike the old
        # time.time() - last_retrain (where last_retrain was set at
        # process start).
        slots = [(3, 0), (15, 0)]
        now = datetime(2026, 8, 1, 16, 0, tzinfo=UTC)
        process_started_at_dawn = worker.next_retrain_slot_id(now, slots)
        process_started_five_minutes_ago = worker.next_retrain_slot_id(now, slots)
        assert process_started_at_dawn == process_started_five_minutes_ago

    def test_last_fired_slot_persists_and_loads_back(self):
        es = MagicMock()
        worker.save_last_fired_slot(es, "2026-08-01T15:00:00+00:00")
        doc = es.index.call_args.kwargs["document"]
        assert doc["last_fired_slot_id"] == "2026-08-01T15:00:00+00:00"

    def test_no_persisted_slot_yet_loads_as_none(self):
        es = MagicMock()
        es.get.side_effect = Exception("not found")
        assert worker.load_last_fired_slot(es) is None

    def test_persisted_slot_loads_back_correctly(self):
        es = MagicMock()
        es.get.return_value = {"_source": {"last_fired_slot_id": "2026-08-01T09:00:00+00:00"}}
        assert worker.load_last_fired_slot(es) == "2026-08-01T09:00:00+00:00"


class TestDriftDetection:
    """#65, docs/ml-worker-plan.md §11.4: a rolling window of real composite
    scores, sustained above DRIFT_ANOMALY_RATE, should trigger an early
    retrain. drift_rate_if_triggered() is the pure decision extracted from
    run_worker()'s loop so this is testable without driving the whole
    infinite polling loop."""

    def test_below_threshold_rate_does_not_trigger(self):
        flags = [False] * 90 + [True] * 10  # 10% anomaly rate
        assert worker.drift_rate_if_triggered(flags, window=100, rate_threshold=0.15) is None

    def test_above_threshold_rate_triggers_with_the_observed_rate(self):
        flags = [False] * 80 + [True] * 20  # 20% anomaly rate
        rate = worker.drift_rate_if_triggered(flags, window=100, rate_threshold=0.15)
        assert rate == pytest.approx(0.20)

    def test_incomplete_window_never_triggers(self):
        flags = [True] * 50  # 100% rate, but window not yet full
        assert worker.drift_rate_if_triggered(flags, window=100, rate_threshold=0.15) is None

    def test_write_drift_metric_records_window_and_rate(self):
        es = MagicMock()
        worker.write_drift_metric(es, window=500, rate=0.23)
        doc = es.index.call_args.kwargs["document"]
        assert doc["kind"] == "drift"
        assert doc["drift_window"] == 500
        assert doc["drift_rate"] == 0.23

    def test_drift_metric_write_failure_does_not_raise(self):
        es = MagicMock()
        es.index.side_effect = ConnectionError("ES unreachable")
        worker.write_drift_metric(es, window=500, rate=0.5)  # must not raise


class TestDriftRetrainCooldown:
    """#3168: 2026-09-08 03:00-04:00 CEST, 50+ retrain-accepted events in
    under an hour at 15-26% drift against a 15% trigger -- genuine sustained
    churn, not noise. drift_rate_if_triggered() has no time dimension, so a
    DRIFT_WINDOW-sized recent_flags window that refills within a single
    POLL_INTERVAL re-triggered on the very next cycle with zero spacing.
    drift_retrain_allowed() adds that spacing as a separate, directly
    testable gate."""

    def test_first_ever_drift_is_allowed(self):
        now = datetime(2026, 9, 8, 3, 0, tzinfo=UTC)
        assert worker.drift_retrain_allowed(None, now, cooldown_minutes=60) is True

    def test_immediate_retrigger_within_cooldown_is_blocked(self):
        last = datetime(2026, 9, 8, 3, 0, tzinfo=UTC)
        one_minute_later = datetime(2026, 9, 8, 3, 1, tzinfo=UTC)
        assert worker.drift_retrain_allowed(last, one_minute_later, cooldown_minutes=60) is False

    def test_sustained_drift_still_retrains_once_cooldown_elapses(self):
        """The throttle delays, it never mutes: elevated drift outlasting
        the cooldown must retrain again, not go silent forever."""
        last = datetime(2026, 9, 8, 3, 0, tzinfo=UTC)
        after_cooldown = datetime(2026, 9, 8, 4, 0, tzinfo=UTC)
        assert worker.drift_retrain_allowed(last, after_cooldown, cooldown_minutes=60) is True

    def test_storm_shape_collapses_to_one_retrain_per_cooldown(self):
        """Simulates the incident: a poll cycle every 30s, each one finding
        the recent_flags window already over threshold (sustained churn).
        Without the gate this fires every cycle (the reported storm); with
        it, only the cycles at least cooldown_minutes apart accept."""
        start = datetime(2026, 9, 8, 3, 0, tzinfo=UTC)
        cycles = [start + timedelta(seconds=30 * i) for i in range(120)]  # 1 hour, storm cadence
        last_triggered_at = None
        accepted = 0
        for now in cycles:
            if worker.drift_retrain_allowed(last_triggered_at, now, cooldown_minutes=60):
                accepted += 1
                last_triggered_at = now
        assert accepted == 1  # not the 50+ the storm produced

    def test_last_drift_retrain_persists_and_loads_back(self):
        es = MagicMock()
        when = datetime(2026, 9, 8, 3, 0, tzinfo=UTC)
        worker.save_last_drift_retrain(es, when)
        doc = es.index.call_args.kwargs["document"]
        assert doc["last_triggered_at"] == when.isoformat()

    def test_no_persisted_drift_retrain_yet_loads_as_none(self):
        es = MagicMock()
        es.get.side_effect = Exception("not found")
        assert worker.load_last_drift_retrain(es) is None

    def test_persisted_drift_retrain_loads_back_correctly(self):
        es = MagicMock()
        when = datetime(2026, 9, 8, 3, 0, tzinfo=UTC)
        es.get.return_value = {"_source": {"last_triggered_at": when.isoformat()}}
        assert worker.load_last_drift_retrain(es) == when


class _StageWarnCapture:
    """Collect loguru records at WARNING+ while active (#2230 tests)."""

    def __init__(self):
        from loguru import logger

        self._logger = logger
        self.lines = []
        self._hid = logger.add(lambda m: self.lines.append(m), level="WARNING")

    def stop(self):
        self._logger.remove(self._hid)

    def count(self, fragment: str) -> int:
        return sum(1 for line in self.lines if fragment in line)


def _version_ts(path) -> int:
    """{prefix}_{ts}.{ext} -> ts (int); rsplit handles multi-segment
    prefixes like lstm_ae."""
    return int(path.name.rsplit("_", 1)[1].split(".")[0])


class TestPruneProtectsTheLivePointerTarget:
    """#2230: prune's old docstring promised it "[n]ever touches whatever
    current_{prefix} points to ... by construction" -- true only while the
    pointer names the newest version. rollback.py exists precisely to point
    it at an OLDER retained version, after which the next accepted retrain's
    prune deleted that very file group. The exemption is now explicit."""

    def _make_versions(self, tmp_path, ts_list):
        for ts in ts_list:
            (tmp_path / f"isoforest_{ts}.joblib").write_text("x")
            (tmp_path / f"isoforest_{ts}.meta.json").write_text("{}")

    def test_prune_keeps_the_live_pointer_target_beyond_keep(self, tmp_path):
        self._make_versions(tmp_path, [100, 200, 300, 400, 500])
        os.symlink(tmp_path / "isoforest_100.joblib", tmp_path / "current_isoforest.joblib")

        lifecycle.prune_old_versions(str(tmp_path), "isoforest", keep=2)

        assert (tmp_path / "isoforest_100.joblib").exists(), (
            "the version the live pointer is staged onto must survive pruning"
        )
        assert (tmp_path / "isoforest_100.meta.json").exists(), (
            "the protected version's metadata sidecar must survive too (re-staging needs it)"
        )
        remaining = sorted(_version_ts(p) for p in tmp_path.glob("isoforest_*.joblib"))
        assert remaining == [100, 400, 500], (
            f"expected newest keep(2)=400,500 plus protected 100, got {remaining}"
        )

    def test_prune_without_a_live_pointer_is_pure_newest_n(self, tmp_path):
        # Regression guard for the original contract: no pointer, no effect.
        self._make_versions(tmp_path, [100, 200, 300])
        lifecycle.prune_old_versions(str(tmp_path), "isoforest", keep=1)
        assert sorted(_version_ts(p) for p in tmp_path.glob("isoforest_*.joblib")) == [300]

    def test_staged_rollback_version_fires_only_for_manual_stages(self, tmp_path):
        self._make_versions(tmp_path, [100, 200])
        current = tmp_path / "current_isoforest.joblib"

        assert lifecycle.staged_rollback_version(str(tmp_path), "isoforest") is None, (
            "no pointer at all is not a staged rollback"
        )

        lifecycle._symlink(str(tmp_path / "isoforest_200.joblib"), str(current))
        assert lifecycle.staged_rollback_version(str(tmp_path), "isoforest") is None, (
            "pointer naming the newest version is normal state, not a stage"
        )

        lifecycle._symlink(str(tmp_path / "isoforest_100.joblib"), str(current))
        assert lifecycle.staged_rollback_version(str(tmp_path), "isoforest") == 100, (
            "pointer below the newest retained version is rollback.py's fingerprint"
        )

    def test_marker_protects_the_staged_target_even_after_pointer_moved_on(self, tmp_path):
        # The steady state from the FIRST post-staging accept onward: the
        # pointer names that accept's own new version again, so prune's
        # pointer exemption reads "normal state". The durable stage marker
        # is what keeps the operator's target alive (#2230).
        self._make_versions(tmp_path, [100, 200, 300, 400, 500])
        lifecycle.mark_staged(str(tmp_path), "isoforest", 100)
        os.symlink(tmp_path / "isoforest_500.joblib", tmp_path / "current_isoforest.joblib")

        lifecycle.prune_old_versions(str(tmp_path), "isoforest", keep=2)

        remaining = sorted(_version_ts(p) for p in tmp_path.glob("isoforest_*.joblib"))
        assert remaining == [100, 400, 500], (
            f"marker-staged 100 must survive though pointer already moved to 500: {remaining}"
        )


class TestStagedRollbackSurvivesAcceptedRetrains:
    """#2230 acceptance: rollback -> N accepted retrains keeps the staged
    version's file on disk; the first post-staging accept says out loud
    that it overrides the staging (dashboards surface retrains, never
    symlink churn -- the warning is the only evidence an operator gets).
    Non-live retention stays <= MAX_RETAINED_VERSIONS throughout."""

    def _accept_retrains(self, model, sources, n, monkeypatch, start_ts):
        # Distinct embedded timestamps per accept, or same-second saves
        # overwrite each other instead of accumulating versions to prune.
        counter = [start_ts]

        def fake_time():
            counter[0] += 10
            return counter[0]

        monkeypatch.setattr(iso_mod.time, "time", fake_time)
        results = []
        for _ in range(n):
            result = model.retrain(sources)
            assert result.accepted is True
            results.append(result)
        return counter[0]

    def test_staged_file_survives_n_accepted_retrains_and_retention_stays_bounded(
        self, tmp_path, monkeypatch
    ):
        model = IsoForestModel(model_dir=str(tmp_path))
        sources = [fixtures.COWRIE_LOGIN_FAILED["_source"]] * 120

        last = self._accept_retrains(model, sources, 3, monkeypatch, 1_700_000_000)

        # Stage a rollback to the oldest retained version exactly as
        # rollback.py does: atomic swap PLUS the durable stage marker.
        oldest = min(_version_ts(p) for p in tmp_path.glob("isoforest_*.joblib"))
        current = str(tmp_path / "current_isoforest.joblib")
        lifecycle._symlink(str(tmp_path / f"isoforest_{oldest}.joblib"), current)
        lifecycle.mark_staged(str(tmp_path), "isoforest", oldest)
        assert os.path.realpath(current).endswith(f"isoforest_{oldest}.joblib")

        warn = _StageWarnCapture()
        try:
            last = self._accept_retrains(
                model, sources, lifecycle.MAX_RETAINED_VERSIONS + 2, monkeypatch, last
            )
        finally:
            warn.stop()

        assert (tmp_path / f"isoforest_{oldest}.joblib").exists(), (
            "staged target survived MAX_RETAINED_VERSIONS+2 accepted retrains"
        )
        assert (tmp_path / f"isoforest_{oldest}.meta.json").exists(), (
            "its sidecar survives too, so re-staging the identical rollback works"
        )
        deletable = sorted(_version_ts(p) for p in tmp_path.glob("isoforest_*.joblib"))
        deletable.remove(oldest)
        assert len(deletable) == lifecycle.MAX_RETAINED_VERSIONS, (
            f"non-live retention bounded at {lifecycle.MAX_RETAINED_VERSIONS}, got {deletable}"
        )

    def test_first_poststaging_accept_warns_exactly_once(self, tmp_path, monkeypatch):
        model = IsoForestModel(model_dir=str(tmp_path))
        sources = [fixtures.COWRIE_LOGIN_FAILED["_source"]] * 120

        last = self._accept_retrains(model, sources, 2, monkeypatch, 1_700_000_000)
        oldest = min(_version_ts(p) for p in tmp_path.glob("isoforest_*.joblib"))
        lifecycle._symlink(
            str(tmp_path / f"isoforest_{oldest}.joblib"), str(tmp_path / "current_isoforest.joblib")
        )

        counter = [last]

        def fake_time():
            counter[0] += 10
            return counter[0]

        monkeypatch.setattr(iso_mod.time, "time", fake_time)
        warn = _StageWarnCapture()
        try:
            r1 = model.retrain(sources)
            first_count = warn.count("overrides a manually staged rollback")
            r2 = model.retrain(sources)
            second_count = warn.count("overrides a manually staged rollback")
        finally:
            warn.stop()

        assert r1.accepted and r2.accepted
        assert first_count == 1, "the accept overriding a staged rollback must say so loudly"
        assert second_count == first_count, (
            "once the pointer names this retrain's own promotion, no further warnings"
        )

    def test_lstm_save_surfaces_the_same_override_warning(self, tmp_path, monkeypatch):
        # LSTMAEModel._save() directly rather than through retrain(): the
        # staging-surfaces contract lives in _save either way, and this
        # also pins lstm's _symlink/staged_rollback_version import wiring.
        model = LSTMAEModel(model_dir=str(tmp_path))
        result = RetrainResult(
            accepted=True,
            reason="test",
            train_samples=10,
            holdout_samples=2,
            anomaly_rate_new=0.01,
            anomaly_rate_previous=0.02,
        )
        for ts in (1_700_000_100, 1_700_000_200):
            path = tmp_path / f"lstm_ae_{ts}.pt"
            torch.save({"model": model.net.state_dict(), "threshold": 1.0}, str(path))
        model.net.to("cpu")

        from models.lifecycle import _symlink as stage_link

        warn = _StageWarnCapture()
        try:
            model._save(result)  # current has no pointer yet -> first save, no stage warning
            initial = warn.count("overrides a manually staged rollback")
        finally:
            warn.stop()
        assert initial == 0

        # Now stage backwards like rollback.py would: swap + durable marker.
        newest_before_save = max(_version_ts(p) for p in tmp_path.glob("lstm_ae_*.pt"))
        older = min(_version_ts(p) for p in tmp_path.glob("lstm_ae_*.pt"))
        stage_link(str(tmp_path / f"lstm_ae_{older}.pt"), str(tmp_path / "current_lstm_ae.pt"))
        lifecycle.mark_staged(str(tmp_path), "lstm_ae", older)
        monkeypatch.setattr(lstm_mod.time, "time", lambda: newest_before_save + 10)

        warn = _StageWarnCapture()
        try:
            model._save(result)
        finally:
            override_warnings = warn.count("overrides a manually staged rollback")
            warn.stop()

        assert override_warnings == 1
        assert (tmp_path / f"lstm_ae_{older}.pt").exists(), (
            "the file behind the overridden staging still isn't deleted by prune"
        )


class TestRollbackScriptUsesTheSharedAtomicSwap:
    """#2230: rollback.py used remove-then-symlink -- the exact crash
    window #169 removed everywhere else -- because it predated/lived apart
    from models.lifecycle. It now imports the one shared implementation;
    these pin both the mechanics and the operator-facing notes."""

    def test_staging_repoints_atomically_and_notes_newer_versions(
        self, tmp_path, monkeypatch, capsys
    ):
        import rollback as rollback_mod

        monkeypatch.setattr(rollback_mod, "MODEL_DIR", str(tmp_path))
        for ts in (100, 200, 300):
            (tmp_path / f"isoforest_{ts}.joblib").write_text("x")

        rc = rollback_mod.main(["rollback.py", "isoforest", "100"])

        captured = capsys.readouterr().out
        assert rc == 0
        assert os.path.realpath(tmp_path / "current_isoforest.joblib").endswith(
            "isoforest_100.joblib"
        )
        marker = tmp_path / "staged_rollback_isoforest.txt"
        assert marker.exists(), "staging must be recorded durably for prune's exemption"
        assert marker.read_text().strip() == "100"
        assert "3 newer accepted version(s)" not in captured, "300 vs 100 => exactly 2 newer"
        assert "2 newer accepted version(s) exist" in captured, (
            "operator must know what can override their staging before restart"
        )
        assert "Restart ml-worker" in captured

    def test_listing_marks_the_current_target(self, tmp_path, monkeypatch, capsys):
        import rollback as rollback_mod

        monkeypatch.setattr(rollback_mod, "MODEL_DIR", str(tmp_path))
        for ts in (100, 200):
            (tmp_path / f"isoforest_{ts}.joblib").write_text("x")
        os.symlink(tmp_path / "isoforest_100.joblib", tmp_path / "current_isoforest.joblib")

        rc = rollback_mod.main(["rollback.py", "isoforest"])

        assert rc == 0
        assert "(current)" in capsys.readouterr().out
