"""Wave C (ANLY-028, GATE-012, GATE-016, E2E-05) metrics percentile & histogram export tests."""

import asyncio
import importlib.util
from pathlib import Path

import pytest

from smsly_core.inter_service_metrics.simple_metrics import SimpleInterServiceMetrics
from smsly_core.metrics import MetricLabels, SimpleMetrics


def _load_legacy_inter_service_metrics():
    legacy_path = (
        Path(__file__).resolve().parent.parent / "smsly_core" / "inter_service_metrics.py"
    )
    spec = importlib.util.spec_from_file_location("smsly_core_legacy_ism_test", legacy_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestSimpleMetricsPercentile:
    def test_empty_returns_zero(self):
        m = SimpleMetrics()
        assert m._percentile([], 50) == 0.0
        assert isinstance(m._percentile([], 50), float)

    @pytest.mark.parametrize(
        "p,expected",
        [
            (0, 1.0),
            (14, 14.0),
            (14.0, 14.0),
            (50, 50.0),
            (55, 55.0),
            (55.0, 55.0),
            (95, 95.0),
            (99, 99.0),
            (99.9, 100.0),
            (100, 100.0),
        ],
    )
    def test_one_to_hundred_exact_nearest_rank(self, p, expected):
        m = SimpleMetrics()
        values = list(range(1, 101))
        assert m._percentile(values, p) == expected

    def test_one_to_thousand_p99(self):
        m = SimpleMetrics()
        assert m._percentile(list(range(1, 1001)), 99) == 990.0

    def test_outlier_at_hundredth_slot(self):
        m = SimpleMetrics()
        values = [10] * 99 + [1000]
        assert m._percentile(values, 50) == 10.0
        assert m._percentile(values, 95) == 10.0
        assert m._percentile(values, 99) == 10.0
        assert m._percentile(values, 100) == 1000.0

    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), True, False])
    def test_non_finite_or_bool_raises_value_error(self, bad):
        m = SimpleMetrics()
        with pytest.raises(ValueError):
            m._percentile([1, 2, 3], bad)
        with pytest.raises(ValueError):
            m._percentile([], bad)

    def test_get_histogram_stats_keys_and_percentiles(self):
        m = SimpleMetrics()
        assert m.get_histogram_stats("missing") == {
            "count": 0,
            "sum": 0,
            "avg": 0,
            "p50": 0,
            "p95": 0,
            "p99": 0,
        }
        for v in range(1, 101):
            m.observe("lat", v, {"route": "/v1"})
        stats = m.get_histogram_stats("lat", {"route": "/v1"})
        assert set(stats.keys()) == {"count", "sum", "avg", "p50", "p95", "p99"}
        assert stats["count"] == 100
        assert stats["sum"] == 5050
        assert stats["avg"] == 50.5
        assert stats["p50"] == 50.0
        assert stats["p95"] == 95.0
        assert stats["p99"] == 99.0


class TestExportPrometheusHistograms:
    def test_preserves_distinct_label_sets_and_values(self):
        m = SimpleMetrics(MetricLabels(service="gw", environment="prod"))
        m.observe("req_ms", 10, {"method": "GET", "status": "200"})
        m.observe("req_ms", 20, {"method": "GET", "status": "200"})
        m.observe("req_ms", 100, {"method": "POST", "status": "500"})
        m.observe("plain_ms", 7)
        m.observe("plain_ms", 8)

        lines = [ln for ln in m.export_prometheus().splitlines() if ln.strip()]

        # No duplicated lines
        assert len(lines) == len(set(lines))

        expected = {
            'req_ms_count{service="gw",env="prod",method="GET",status="200"} 2',
            'req_ms_sum{service="gw",env="prod",method="GET",status="200"} 30',
            'req_ms_count{service="gw",env="prod",method="POST",status="500"} 1',
            'req_ms_sum{service="gw",env="prod",method="POST",status="500"} 100',
            'plain_ms_count{service="gw",env="prod"} 2',
            'plain_ms_sum{service="gw",env="prod"} 15',
        }
        assert set(lines) == expected

    def test_unlabeled_and_labeled_same_metric_name_do_not_collide(self):
        m = SimpleMetrics(MetricLabels(service="gw", environment="prod"))
        m.observe("req_ms", 5)
        m.observe("req_ms", 10, {"method": "GET"})
        m.observe("req_ms", 20, {"method": "GET"})

        lines = set(m.export_prometheus().splitlines())
        assert 'req_ms_count{service="gw",env="prod"} 1' in lines
        assert 'req_ms_sum{service="gw",env="prod"} 5' in lines
        assert 'req_ms_count{service="gw",env="prod",method="GET"} 2' in lines
        assert 'req_ms_sum{service="gw",env="prod",method="GET"} 30' in lines


@pytest.mark.parametrize(
    "metrics_cls",
    [
        SimpleInterServiceMetrics,
        _load_legacy_inter_service_metrics().SimpleInterServiceMetrics,
    ],
    ids=["package_simple_metrics", "legacy_inter_service_metrics"],
)
class TestSimpleInterServiceMetricsPercentiles:
    def test_one_to_hundred(self, metrics_cls):
        async def _run():
            m = metrics_cls()
            for i in range(1, 101):
                await m.record_latency("a", "b", "GET", "/x", "200", i / 1000.0)
            return m.get_stats()["a:b:GET:/x:200"]

        s = asyncio.run(_run())
        assert s["count"] == 100
        assert s["p50_ms"] == 50.0
        assert s["p95_ms"] == 95.0
        assert s["p99_ms"] == 99.0

    def test_one_to_thousand(self, metrics_cls):
        async def _run():
            m = metrics_cls()
            for i in range(1, 1001):
                await m.record_latency("a", "b", "GET", "/x", "200", i / 1000.0)
            return m.get_stats()["a:b:GET:/x:200"]

        s = asyncio.run(_run())
        assert s["count"] == 1000
        assert s["p99_ms"] == 990.0

    def test_single_sample(self, metrics_cls):
        async def _run():
            m = metrics_cls()
            await m.record_latency("a", "b", "GET", "/x", "200", 0.042)
            return m.get_stats()["a:b:GET:/x:200"]

        s = asyncio.run(_run())
        assert s["count"] == 1
        assert s["p50_ms"] == 42.0
        assert s["p95_ms"] == 42.0
        assert s["p99_ms"] == 42.0
