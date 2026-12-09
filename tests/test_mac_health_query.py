"""Tests for tools/mac_health_query.py, the read-only query tool for the triage agent.

The tool is the only network reach a headless triage agent gets, so most of
these tests are negative: it must never leave loopback, never read a Loki
stream other than macos-unified-logging, and never take a file, header or URL
from its arguments.
"""

import importlib.util
import io
import json
import urllib.parse
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "tools" / "mac_health_query.py"
_spec = importlib.util.spec_from_file_location("mac_health_query", _PATH)
mhq = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mhq)


class FakeFetch:
    """Records URLs and returns canned JSON or text."""

    def __init__(self, payload):
        self.payload = payload
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        if isinstance(self.payload, str):
            return self.payload
        return json.dumps(self.payload)


def run(argv, payload=None):
    fetch = FakeFetch(
        payload if payload is not None else {"status": "success", "data": {"result": []}}
    )
    out = io.StringIO()
    err = io.StringIO()
    code = mhq.main(argv, fetch=fetch, out=out, err=err)
    return code, out.getvalue(), err.getvalue(), fetch.urls


def query_of(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)


# --- every request stays on loopback, on the three known ports -------------


@pytest.mark.parametrize(
    "argv, prefix",
    [
        (["loki"], "http://127.0.0.1:3100/loki/api/v1/query_range?"),
        (["loki-rate"], "http://127.0.0.1:3100/loki/api/v1/query?"),
        (["prom", "up"], "http://127.0.0.1:9090/api/v1/query?"),
        (["prom", "up", "--range", "1h"], "http://127.0.0.1:9090/api/v1/query_range?"),
        (["alerts"], "http://127.0.0.1:9090/api/v1/alerts"),
        (["metrics"], "http://127.0.0.1:9109/metrics"),
    ],
)
def test_requests_only_go_to_fixed_loopback_endpoints(argv, prefix):
    payload = "" if argv[0] == "metrics" else None
    code, _, err, urls = run(argv, payload)
    assert code == 0, err
    assert len(urls) == 1
    assert urls[0].startswith(prefix)


@pytest.mark.parametrize(
    "argv",
    [
        ["loki", "--addr", "http://evil.example"],
        ["loki", "--addr=http://evil.example"],
        ["prom", "up", "--url", "http://evil.example"],
        ["metrics", "--output", "/tmp/x"],
        ["loki", "--selector", '{job="claude-sessions"}'],
        ["loki", "--query", '{job="claude-sessions"}'],
        ["raw", "/api/v1/admin/tsdb/snapshot"],
        ["loki", "--li", "5"],  # no abbreviations: only exact flags parse
        ["@args.txt"],  # no fromfile expansion
    ],
)
def test_unknown_flags_and_commands_are_rejected(argv):
    code, _, _, urls = run(argv)
    assert code == 2
    assert urls == []


def test_opener_ignores_proxy_env_and_refuses_redirects(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://evil.example:8080")
    monkeypatch.setenv("HTTP_PROXY", "http://evil.example:8080")
    opener = mhq._opener()
    handlers = {type(h).__name__ for h in opener.handlers}
    # build_opener drops an empty ProxyHandler (it has no *_open methods), but
    # passing one stops it adding the default, environment-reading one.
    assert not [h for h in opener.handlers if getattr(h, "proxies", None)]
    assert not any(
        hasattr(h, "http_open") and type(h).__name__ == "ProxyHandler" for h in opener.handlers
    )
    assert "NoRedirect" in handlers


# --- Loki: the stream selector is built here and never names another stream --


def test_loki_selector_is_locked_to_unified_logging():
    code, _, err, urls = run(["loki"])
    assert code == 0, err
    q = query_of(urls[0])["query"][0]
    assert q == '{service_name="macos-unified-logging"}'


def test_loki_filters_are_added_as_labels_and_line_filter():
    code, _, err, urls = run(
        ["loki", "--process", "kernel", "--level", "error", "--contains", "Port-USB-C"]
    )
    assert code == 0, err
    q = query_of(urls[0])["query"][0]
    assert q == (
        '{service_name="macos-unified-logging", process="kernel", level="error"} |= "Port-USB-C"'
    )


@pytest.mark.parametrize(
    "contains",
    [
        '"} or {job="claude-sessions"} |= "',
        '\\"}',
        "a\nb",
        "x" * 201,
    ],
)
def test_contains_cannot_break_out_of_the_line_filter(contains):
    code, _, err, urls = run(["loki", "--contains", contains])
    if code == 2:
        assert urls == []
        return
    q = query_of(urls[0])["query"][0]
    selector, _, line_filter = q.partition(" |= ")
    assert selector == '{service_name="macos-unified-logging"}'
    # the literal is one JSON-style string: decoding it gives back the input
    assert json.loads(line_filter) == contains


@pytest.mark.parametrize(
    "process",
    ['kernel", job="claude-sessions', "a}b", "", "x" * 65, "ker\nnel"],
)
def test_bad_process_names_are_rejected(process):
    code, _, _, urls = run(["loki", "--process", process])
    assert code == 2
    assert urls == []


def test_level_is_restricted_to_error_and_fault():
    code, _, _, urls = run(["loki", "--level", "info"])
    assert code == 2
    assert urls == []


@pytest.mark.parametrize(
    "argv",
    [
        ["loki", "--since", "25h"],
        ["loki", "--since", "72h"],
        ["loki", "--since", "2d"],
        ["loki", "--since", "0s"],
        ["loki", "--since", "1y"],
        ["loki", "--since", "-1h"],
        ["loki", "--limit", "201"],
        ["loki", "--limit", "0"],
        ["loki-rate", "--since", "48h"],
        ["prom", "up", "--range", "25h"],
        ["prom", "up", "--range", "1h", "--step", "5s"],
    ],
)
def test_bounds_are_enforced(argv):
    code, _, _, urls = run(argv)
    assert code == 2
    assert urls == []


def test_loki_time_window_and_limit():
    code, _, err, urls = run(["loki", "--since", "2h", "--limit", "10"])
    assert code == 0, err
    q = query_of(urls[0])
    assert q["limit"] == ["10"]
    assert q["direction"] == ["backward"]
    start, end = int(q["start"][0]), int(q["end"][0])
    assert end - start == 2 * 3600 * 10**9


def test_loki_rate_groups_by_process_over_locked_stream():
    code, _, err, urls = run(
        ["loki-rate", "--since", "15m", "--by", "level", "--contains", "vm_reclaim"]
    )
    assert code == 0, err
    q = query_of(urls[0])["query"][0]
    assert q == (
        "topk(20, sum by (level) (count_over_time("
        '{service_name="macos-unified-logging"} |= "vm_reclaim" [15m])))'
    )


def test_loki_rate_by_is_restricted():
    code, _, _, urls = run(["loki-rate", "--by", "job"])
    assert code == 2
    assert urls == []


# --- Prometheus -------------------------------------------------------------


def test_prom_range_query_parameters():
    code, _, err, urls = run(["prom", "rate(x[5m])", "--range", "1h", "--step", "60s"])
    assert code == 0, err
    q = query_of(urls[0])
    assert q["query"] == ["rate(x[5m])"]
    assert q["step"] == ["60"]
    assert int(float(q["end"][0])) - int(float(q["start"][0])) == 3600


@pytest.mark.parametrize("expr", ["", "x" * 1001, "up\nup"])
def test_prom_expr_is_bounded(expr):
    code, _, _, urls = run(["prom", expr])
    assert code == 2
    assert urls == []


# --- output -----------------------------------------------------------------


def test_loki_output_is_newest_first_with_process():
    payload = {
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [
                {
                    "stream": {"process": "kernel", "level": "error"},
                    "values": [
                        ["2000000000000000000", "newer"],
                        ["1000000000000000000", "older"],
                    ],
                },
                {
                    "stream": {"process": "WindowServer", "level": "error"},
                    "values": [["1500000000000000000", "middle"]],
                },
            ],
        },
    }
    code, out, err, _ = run(["loki"], payload)
    assert code == 0, err
    lines = out.strip().splitlines()
    assert [ln.split()[-1] for ln in lines] == ["newer", "middle", "older"]
    assert "[kernel/error]" in lines[0]


def test_vector_output_lists_labels_and_values():
    payload = {
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"process": "kernel"}, "value": [1, "204"]},
                {"metric": {"process": "WindowServer"}, "value": [1, "5"]},
            ],
        },
    }
    code, out, err, _ = run(["loki-rate"], payload)
    assert code == 0, err
    assert out.splitlines()[0].split() == ["204", 'process="kernel"']


def test_matrix_output_summarises_each_series():
    payload = {
        "status": "success",
        "data": {
            "resultType": "matrix",
            "result": [
                {"metric": {"__name__": "x"}, "values": [[1, "1"], [2, "3"], [3, "2"]]},
            ],
        },
    }
    code, out, err, _ = run(["prom", "x", "--range", "1h"], payload)
    assert code == 0, err
    assert "min=1 max=3 last=2 points=3" in out


def test_alerts_output_shows_only_firing_and_pending():
    payload = {
        "status": "success",
        "data": {
            "alerts": [
                {
                    "state": "firing",
                    "labels": {"alertname": "A", "severity": "warning"},
                    "activeAt": "t1",
                    "value": "1",
                },
                {"state": "inactive", "labels": {"alertname": "B"}},
                {
                    "state": "pending",
                    "labels": {"alertname": "C"},
                    "activeAt": "t2",
                    "value": "2",
                },
            ]
        },
    }
    code, out, err, _ = run(["alerts"], payload)
    assert code == 0, err
    assert "A" in out and "C" in out and "B" not in out.replace("severity", "")


def test_metrics_filter_and_comment_stripping():
    text = "# HELP a x\na_one 1\nb_two 2\na_three 3\n"
    code, out, err, _ = run(["metrics", "--filter", "a_"], text)
    assert code == 0, err
    assert out.splitlines() == ["a_one 1", "a_three 3"]


def test_metrics_filter_is_a_plain_prefix():
    code, _, _, urls = run(["metrics", "--filter", "a b"], "")
    assert code == 2
    assert urls == []


def test_output_is_capped():
    text = "".join(f"m_{i} {i}\n" for i in range(100000))
    code, out, _, _ = run(["metrics"], text)
    assert code == 0
    assert len(out.encode()) <= mhq.MAX_OUTPUT_BYTES + 200
    assert "truncated" in out


def test_upstream_errors_exit_3_without_traceback():
    def boom(url):
        raise OSError("connection refused")

    out, err = io.StringIO(), io.StringIO()
    code = mhq.main(["alerts"], fetch=boom, out=out, err=err)
    assert code == 3
    assert "connection refused" in err.getvalue()
    assert "Traceback" not in err.getvalue()


def test_loki_error_status_exits_3():
    code, _, err, _ = run(["loki"], {"status": "error", "error": "parse error"})
    assert code == 3
    assert "parse error" in err
