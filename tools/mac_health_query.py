#!/usr/bin/python3 -I
"""mac-health-query: read-only Loki and Prometheus queries for the triage agent.

The headless macOS triage agent (agy) gets this one tool for follow-up queries
in place of curl. It is deliberately narrow:

- requests go only to 127.0.0.1 on three fixed ports (Loki 3100, Prometheus
  9090, the health exporter 9109), GET only, ignoring proxy settings and
  refusing redirects;
- Loki queries always read the macos-unified-logging stream. The selector is
  built here, so a query can't reach the Claude session transcripts or the
  phlegyas guard log that share the same Loki;
- arguments are structured flags with bounds (time ranges up to 24h, at most
  200 lines). No argument names a URL, header, file or output path;
- output is capped at 16 KiB.

Usage:
  mac-health-query loki [--since 1h] [--process NAME] [--level error|fault]
                        [--contains TEXT] [--limit 50]
  mac-health-query loki-rate [--since 5m] [--by process|level] [--contains TEXT]
  mac-health-query prom EXPR [--range 1h [--step 60s]]
  mac-health-query alerts
  mac-health-query metrics [--filter PREFIX]

Exit codes: 0 ok, 2 usage or a bound was exceeded, 3 upstream error.

Install root-owned, in a directory root owns all the way down (see
deploy/mac-health-query.md); runs on the system /usr/bin/python3 (3.9+),
standard library only.
"""

import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime

LOKI = "http://127.0.0.1:3100"
PROM = "http://127.0.0.1:9090"
EXPORTER = "http://127.0.0.1:9109"
STREAM = 'service_name="macos-unified-logging"'

MAX_WINDOW_S = 24 * 3600
MIN_STEP_S = 15
MAX_LIMIT = 200
MAX_OUTPUT_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
TIMEOUT_S = 5

_DURATION = re.compile(r"^([1-9][0-9]{0,5})([smhd])$")
_UNIT_S = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_PROCESS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
_METRIC_PREFIX = re.compile(r"^[A-Za-z_:][A-Za-z0-9_:]{0,99}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class UsageError(Exception):
    pass


class UpstreamError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UpstreamError(f"refusing redirect ({code}) to {newurl}")


def _opener():
    # An empty ProxyHandler overrides http_proxy/HTTP_PROXY from the environment.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def _http_fetch(url):
    with _opener().open(url, timeout=TIMEOUT_S) as resp:
        return resp.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")


# --- argument types ---------------------------------------------------------


def _duration(text):
    m = _DURATION.match(text)
    if not m:
        raise argparse.ArgumentTypeError(f"bad duration {text!r} (use e.g. 30s, 15m, 2h)")
    return text, int(m.group(1)) * _UNIT_S[m.group(2)]


def _window(text):
    d = _duration(text)
    if d[1] > MAX_WINDOW_S:
        raise argparse.ArgumentTypeError(f"{text} is longer than 24h")
    return d


def _step(text):
    d = _duration(text)
    if d[1] < MIN_STEP_S:
        raise argparse.ArgumentTypeError(f"step {text} is shorter than {MIN_STEP_S}s")
    return d


def _limit(text):
    if not text.isdigit() or not 1 <= int(text) <= MAX_LIMIT:
        raise argparse.ArgumentTypeError(f"limit must be 1-{MAX_LIMIT}")
    return int(text)


def _process(text):
    if not _PROCESS.match(text):
        raise argparse.ArgumentTypeError(f"bad process name {text!r}")
    return text


def _contains(text):
    if not text or len(text) > 200 or _CONTROL.search(text):
        raise argparse.ArgumentTypeError("--contains must be 1-200 printable characters")
    return text


def _expr(text):
    if not text or len(text) > 1000 or _CONTROL.search(text):
        raise argparse.ArgumentTypeError("PromQL expression must be 1-1000 printable characters")
    return text


def _metric_prefix(text):
    if not _METRIC_PREFIX.match(text):
        raise argparse.ArgumentTypeError(f"bad metric prefix {text!r}")
    return text


def _build_parser():
    p = _Parser(
        prog="mac-health-query",
        allow_abbrev=False,
        add_help=True,
        description="Read-only Loki/Prometheus queries for macOS health triage.",
    )
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    lk = sub.add_parser("loki", allow_abbrev=False, help="recent unified-log error/fault lines")
    lk.add_argument("--since", type=_window, default=_window("1h"))
    lk.add_argument("--process", type=_process)
    lk.add_argument("--level", choices=["error", "fault"])
    lk.add_argument("--contains", type=_contains)
    lk.add_argument("--limit", type=_limit, default=50)

    lr = sub.add_parser("loki-rate", allow_abbrev=False, help="top senders of unified-log lines")
    lr.add_argument("--since", type=_window, default=_window("5m"))
    lr.add_argument("--by", choices=["process", "level"], default="process")
    lr.add_argument("--contains", type=_contains)

    pr = sub.add_parser("prom", allow_abbrev=False, help="PromQL instant or range query")
    pr.add_argument("expr", type=_expr)
    pr.add_argument("--range", type=_window)
    pr.add_argument("--step", type=_step)

    sub.add_parser("alerts", allow_abbrev=False, help="firing and pending Prometheus alerts")

    mt = sub.add_parser("metrics", allow_abbrev=False, help="health exporter metrics")
    mt.add_argument("--filter", type=_metric_prefix)
    return p


# --- query building ---------------------------------------------------------


def _selector(process=None, level=None):
    parts = [STREAM]
    if process:
        parts.append(f"process={json.dumps(process)}")
    if level:
        parts.append(f"level={json.dumps(level)}")
    return "{" + ", ".join(parts) + "}"


def _line_filter(contains):
    # json.dumps gives a double-quoted literal with \" and \\ escaped, which
    # LogQL (Go strconv.Unquote) reads back as the same text.
    return f" |= {json.dumps(contains)}" if contains else ""


def _url(base, path, params=None):
    return base + path + ("?" + urllib.parse.urlencode(params) if params else "")


def build_url(args, now=None):
    now = time.time() if now is None else now
    if args.cmd == "loki":
        end_ns = int(now * 1e9)
        q = _selector(args.process, args.level) + _line_filter(args.contains)
        return _url(
            LOKI,
            "/loki/api/v1/query_range",
            {
                "query": q,
                "start": str(end_ns - args.since[1] * 10**9),
                "end": str(end_ns),
                "limit": str(args.limit),
                "direction": "backward",
            },
        )
    if args.cmd == "loki-rate":
        inner = _selector() + _line_filter(args.contains)
        q = f"topk(20, sum by ({args.by}) (count_over_time({inner} [{args.since[0]}])))"
        return _url(LOKI, "/loki/api/v1/query", {"query": q})
    if args.cmd == "prom":
        if args.range is None:
            if args.step is not None:
                raise UsageError("--step needs --range")
            return _url(PROM, "/api/v1/query", {"query": args.expr})
        span = args.range[1]
        step = args.step[1] if args.step else max(MIN_STEP_S, span // 250)
        return _url(
            PROM,
            "/api/v1/query_range",
            {
                "query": args.expr,
                "start": f"{now - span:.3f}",
                "end": f"{now:.3f}",
                "step": str(step),
            },
        )
    if args.cmd == "alerts":
        return _url(PROM, "/api/v1/alerts")
    if args.cmd == "metrics":
        return _url(EXPORTER, "/metrics")
    raise UsageError(f"unknown command {args.cmd}")


# --- output -----------------------------------------------------------------


def _num(v):
    try:
        return f"{float(v):g}"
    except (TypeError, ValueError):
        return str(v)


def _labels(metric):
    return " ".join(f"{k}={json.dumps(v)}" for k, v in sorted(metric.items()))


def _message(line):
    try:
        obj = json.loads(line)
        if isinstance(obj, dict) and "message" in obj:
            return str(obj["message"])
    except ValueError:
        pass
    return line


def _data(body):
    try:
        doc = json.loads(body)
    except ValueError as e:
        raise UpstreamError(f"not JSON: {e}") from e
    if doc.get("status") != "success":
        raise UpstreamError(doc.get("error") or f"status {doc.get('status')}")
    return doc.get("data") or {}


def _format_streams(data):
    rows = []
    for s in data.get("result", []):
        st = s.get("stream", {})
        tag = f"[{st.get('process', '?')}/{st.get('level', '?')}]"
        for ts, line in s.get("values", []):
            rows.append((int(ts), tag, _message(line)[:400]))
    rows.sort(reverse=True)
    return [
        f"{datetime.fromtimestamp(ts / 1e9).isoformat(timespec='seconds')} {tag} {msg}"
        for ts, tag, msg in rows
    ]


def _format_vector(data):
    res = sorted(
        data.get("result", []),
        key=lambda r: float(r.get("value", [0, "0"])[1]),
        reverse=True,
    )
    return [f"{_num(r['value'][1])} {_labels(r.get('metric', {}))}".rstrip() for r in res]


def _format_matrix(data):
    out = []
    for r in data.get("result", []):
        vals = [float(v) for _, v in r.get("values", [])]
        if not vals:
            continue
        out.append(
            f"{_labels(r.get('metric', {})) or '{}'}  min={_num(min(vals))} max={_num(max(vals))}"
            f" last={_num(vals[-1])} points={len(vals)}"
        )
    return out


def format_response(args, body):
    if args.cmd == "metrics":
        keep = [ln for ln in body.splitlines() if ln and not ln.startswith("#")]
        if args.filter:
            keep = [ln for ln in keep if ln.startswith(args.filter)]
        return keep
    data = _data(body)
    if args.cmd == "alerts":
        return [
            f"{a.get('state')}  {a.get('labels', {}).get('alertname')}"
            f"  severity={a.get('labels', {}).get('severity', '-')}"
            f"  value={a.get('value')}  since={a.get('activeAt')}"
            for a in data.get("alerts", [])
            if a.get("state") in ("firing", "pending")
        ] or ["no firing or pending alerts"]
    kind = data.get("resultType")
    if kind == "streams":
        return _format_streams(data) or ["no matching lines"]
    if kind == "matrix":
        return _format_matrix(data) or ["no series"]
    if kind == "vector":
        return _format_vector(data) or ["no series"]
    if kind == "scalar":
        return [_num(data.get("result", [0, ""])[1])]
    return ["no results"] if not data.get("result") else [json.dumps(data.get("result"))[:2000]]


def _cap(lines):
    text = "\n".join(lines) + "\n"
    raw = text.encode("utf-8")
    if len(raw) <= MAX_OUTPUT_BYTES:
        return text
    cut = raw[:MAX_OUTPUT_BYTES].decode("utf-8", "ignore").rsplit("\n", 1)[0]
    return cut + "\n... [truncated at 16 KiB; narrow the query]\n"


def main(argv=None, fetch=None, out=None, err=None):
    out = out or sys.stdout
    err = err or sys.stderr
    fetch = fetch or _http_fetch
    try:
        args = _build_parser().parse_args(sys.argv[1:] if argv is None else argv)
        url = build_url(args)
    except UsageError as e:
        print(f"mac-health-query: {e}", file=err)
        return 2
    except SystemExit as e:  # --help
        return int(e.code or 0)
    try:
        lines = format_response(args, fetch(url))
    except (UpstreamError, OSError, ValueError) as e:
        print(f"mac-health-query: upstream error: {e}", file=err)
        return 3
    out.write(_cap(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
