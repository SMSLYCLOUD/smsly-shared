"""Hardening tests for smsly_core.trust_engine (GATE-020/021/022).

Covers:
- TrustSignal confidence validation (0.0..1.0, ValueError outside;
  re-validated at compute_trust consumption, never clamped).
- Empty signals / no provider telemetry -> step_up (email), never the
  neutral base-50 "allow", and never sms_otp.
- SIM_SWAP detected -> never sms_otp (step_up via email).
- Strong positive signals -> allow at/above the 75 threshold.
"""

import math
import os

import pytest

import smsly_core.trust_engine as trust_engine_module
from smsly_core.trust_engine import (
    SignalType,
    TrustScoreEngine,
    TrustSignal,
    assess_trust,
)


def _norm(path):
    return os.path.normpath(str(path)).replace("\\", "/").lower()


class TestCanonicalPathSanity:
    def test_module_resolves_under_shared_canonical(self):
        # This test file lives in SHARED/.../smsly-core/tests/; the
        # loaded module must be the canonical sibling, not a vendor
        # copy shadowing it via a stale editable install.
        expected = _norm(
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "smsly_core",
                "trust_engine.py",
            )
        )
        assert _norm(trust_engine_module.__file__) == expected


class _FakeDeviceDB:
    async def is_known_device(self, phone_hash, fingerprint):
        return True


class _FakePhoneDB:
    def __init__(self, history):
        self._history = history

    async def get_ip_history(self, phone_hash):
        return self._history


def _signal(confidence=0.9, contribution=10, signal_type=SignalType.CARRIER):
    return TrustSignal(
        source="test",
        signal_type=signal_type,
        score_contribution=contribution,
        confidence=confidence,
        reason="test signal",
    )


class TestConfidenceValidation:
    @pytest.mark.parametrize("bad", [-0.1, -1.0, 1.1, 2.0, math.nan, math.inf, -math.inf])
    def test_out_of_range_confidence_raises_value_error(self, bad):
        with pytest.raises(ValueError):
            _signal(confidence=bad)

    @pytest.mark.parametrize("bad", ["0.9", None, True, object()])
    def test_non_numeric_confidence_raises_value_error(self, bad):
        with pytest.raises(ValueError):
            _signal(confidence=bad)

    @pytest.mark.parametrize("good", [0.0, 1.0, 0, 1, 0.5])
    def test_boundary_confidences_accepted(self, good):
        sig = _signal(confidence=good)
        assert 0.0 <= sig.confidence <= 1.0

    def test_negative_confidence_does_not_flip_penalty(self):
        # -50 * -0.1 would have been +5 pre-hardening; it must raise.
        with pytest.raises(ValueError):
            _signal(confidence=-0.1, contribution=-50, signal_type=SignalType.SIM_SWAP)

    @pytest.mark.asyncio
    async def test_compute_trust_revalidates_mutated_confidence(self, monkeypatch):
        # Signals are mutable dataclasses: a confidence mutated out of
        # range after construction must raise at consumption, not clamp.
        sig = _signal(confidence=0.95, contribution=-50, signal_type=SignalType.SIM_SWAP)
        sig.confidence = -0.5
        engine = TrustScoreEngine()
        monkeypatch.setattr(
            engine, "_process_provider_results", lambda results: [sig]
        )
        with pytest.raises(ValueError):
            await engine.compute_trust(
                phone="+14155551234", provider_results={"sim_swap": {}}
            )


class TestEmptySignalsFailClosed:
    @pytest.mark.asyncio
    async def test_no_telemetry_is_step_up_never_allow(self):
        engine = TrustScoreEngine()
        score = await engine.compute_trust(phone="+14155551234")
        assert score.signals == []
        assert score.recommendation == "step_up"
        assert score.recommendation != "allow"
        assert score.step_up_method in ("email", "biometric")
        assert score.step_up_method != "sms_otp"

    @pytest.mark.asyncio
    async def test_empty_provider_results_is_step_up(self):
        score = await assess_trust(phone="+14155551234", provider_results={})
        assert score.recommendation == "step_up"
        assert score.step_up_method != "sms_otp"

    @pytest.mark.asyncio
    async def test_provider_results_yielding_no_signals_is_step_up(self):
        # silent_auth present but only an error -> no signal emitted.
        score = await assess_trust(
            phone="+14155551234",
            provider_results={"silent_auth": {"error": "provider down"}},
        )
        assert score.signals == []
        assert score.recommendation == "step_up"
        assert score.step_up_method != "sms_otp"


class TestSimSwapNeverSmsOtp:
    @pytest.mark.asyncio
    async def test_sim_swap_recent_is_non_sms_step_up(self):
        score = await assess_trust(
            phone="+14155551234",
            provider_results={
                "sim_swap": {"sim_swap_detected": True, "days_since_swap": 0}
            },
        )
        assert score.sim_swap_detected is True
        assert score.recommendation == "step_up"
        assert score.step_up_method in ("email", "biometric")
        assert score.step_up_method != "sms_otp"

    def test_determine_outcome_sim_swap_never_sms_even_at_high_score(self):
        engine = TrustScoreEngine()
        # Even at a trusted-range score, a SIM swap must not allow/sms.
        risk, rec, method = engine._determine_outcome(
            95, True, False, False
        )
        assert (risk, rec) == ("suspicious", "step_up")
        assert method != "sms_otp"
        assert method in ("email", "biometric")

    @pytest.mark.parametrize(
        "score,sim_swap,device,location,exp_rec,exp_method",
        [
            (100, False, False, False, "allow", None),
            (75, False, False, False, "allow", None),
            (74, False, False, False, "step_up", "email"),
            (50, False, False, False, "step_up", "email"),  # base-50: never allow
            (40, False, True, False, "step_up", "email"),
            (39, False, False, False, "step_up", "email"),
            (20, False, False, False, "step_up", "email"),
            (19, False, False, False, "block", None),
            (0, False, False, False, "block", None),
            (90, True, False, False, "step_up", "email"),
        ],
    )
    def test_determine_outcome_thresholds_preserved_never_sms(
        self, score, sim_swap, device, location, exp_rec, exp_method
    ):
        engine = TrustScoreEngine()
        _risk, rec, method = engine._determine_outcome(
            score, sim_swap, device, location
        )
        assert rec == exp_rec
        assert method == exp_method
        assert method != "sms_otp"


class TestStrongSignalsAllow:
    @pytest.mark.asyncio
    async def test_strong_positive_signals_allow(self):
        score = await assess_trust(
            phone="+14155551234",
            provider_results={
                "silent_auth": {"verified": True, "provider": "test"},
                "sim_swap": {"sim_swap_detected": False, "provider": "test"},
                "line_type": {"type": "mobile", "provider": "test"},
            },
        )
        assert score.overall_score >= 75
        assert score.recommendation == "allow"
        assert score.step_up_method is None
        assert score.sim_swap_detected is False


_STRONG_PROVIDER = {
    "silent_auth": {"verified": True, "provider": "test"},
    "sim_swap": {"sim_swap_detected": False, "provider": "test"},
    "line_type": {"type": "mobile", "provider": "test"},
}


class TestUnverifiedCoveragePenalty:
    @pytest.mark.asyncio
    async def test_db_missing_all_checks_strong_provider_not_allow(self):
        # No DBs: device/location/session all attempted, all unverified.
        # Provider math: 50+40(silent)+13(sim_no 15*0.9)+4(line 5*0.9)=107
        # penalty capped -30 => 77 (>=75) but coverage gate must force
        # step_up/email and cap risk at neutral. No fake signals added.
        engine = TrustScoreEngine()
        score = await engine.compute_trust(
            phone="+14155551234",
            device_fingerprint="fp-1",
            ip_address="8.8.8.8",
            session_id="sess-1",
            provider_results=dict(_STRONG_PROVIDER),
        )
        assert score.overall_score == 77
        assert score.recommendation == "step_up"
        assert score.recommendation != "allow"
        assert score.step_up_method == "email"
        assert score.risk_level == "neutral"
        assert len(score.signals) == 3

    @pytest.mark.asyncio
    async def test_partial_verified_penalty_math(self):
        # device known (+12 = int(15*0.85)) and location new-range
        # (-9 = int(-15*0.6), negative still counts verified) are
        # verified; session attempted with no session_db is not.
        # 50+40(silent)+12-9=93, penalty -10 (1 unverified) => 83.
        engine = TrustScoreEngine(
            device_db=_FakeDeviceDB(),
            phone_reputation_db=_FakePhoneDB([{"ip": "8.8.8.8"}]),
        )
        score = await engine.compute_trust(
            phone="+14155551234",
            device_fingerprint="fp-1",
            ip_address="1.2.3.4",
            session_id="sess-1",
            provider_results={"silent_auth": {"verified": True, "provider": "test"}},
        )
        assert score.overall_score == 83
        assert score.recommendation == "step_up"
        assert score.step_up_method == "email"
        assert score.risk_level == "neutral"
        assert len(score.signals) == 3
        assert score.device_change_detected is False
        assert score.location_anomaly_detected is True

    @pytest.mark.asyncio
    async def test_private_ip_location_unverified_penalty(self):
        # Private IP returns None from _check_location even with a DB
        # present: attempted=1, verified=0 => -10.
        # 50+40(silent)=90-10=80 (>=75) but gate forces step_up.
        engine = TrustScoreEngine(phone_reputation_db=_FakePhoneDB([{"ip": "8.8.8.8"}]))
        score = await engine.compute_trust(
            phone="+14155551234",
            ip_address="10.0.0.5",
            provider_results={"silent_auth": {"verified": True, "provider": "test"}},
        )
        assert score.overall_score == 80
        assert score.recommendation == "step_up"
        assert score.step_up_method == "email"
        assert score.risk_level == "neutral"
        assert all(s.signal_type != SignalType.LOCATION for s in score.signals)

    @pytest.mark.asyncio
    async def test_attempted_zero_provider_only_allow_unchanged(self):
        # Provider-only compat: no device/ip/session attempted =>
        # no penalty, no gate; strong provider still allows.
        score = await assess_trust(
            phone="+14155551234", provider_results=dict(_STRONG_PROVIDER)
        )
        assert score.overall_score == 100
        assert score.risk_level == "trusted"
        assert score.recommendation == "allow"
        assert score.step_up_method is None
