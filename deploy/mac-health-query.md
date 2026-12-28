# mac-health-query and the triage agent's permissions

The macOS health exporter (`~/.local/bin/macos-health-exporter.py`) runs `agy --print`
headless when a Grafana alert fires. Headless agy can't ask for permission, so any
command outside its allowlist ends the run. This setup gives that agent:

1. **A snapshot collected before it starts.** The exporter gathers Prometheus alerts,
   Loki's top senders and newest lines, its own metrics, `ps` and DiagnosticReports,
   then puts them in the prompt.
2. **One read-only tool for follow-up queries**, `mac-health-query`
   (`tools/mac_health_query.py`), used in place of curl.
3. **A small permission set for that run only**, `agy-triage-settings.json`, passed with
   `agy --settings`. It replaces `permissions.allow` for that run only, so the triage
   agent doesn't inherit the 130-plus rules from your interactive agy settings.

## Why a wrapper and not curl, logcli or ratatoskr

- **Loki holds more than system logs.** It also stores Claude session transcripts and the
  phlegyas guard log. `mac-health-query` builds the stream selector itself and always reads
  `service_name="macos-unified-logging"`. logcli, curl and ratatoskr would let a
  prompt-injected log line steer a query to any stream.
- **agy `command(...)` rules match by prefix, including extra arguments.** So
  `command(logcli query)` still allows `--addr=https://elsewhere`,
  `--cpuprofile <file>` and `--bearer-token-file`, and `command(curl …)` still allows
  `-d`, `-o`, `--connect-to`, a second URL, and `gopher://`.
- **The wrapper takes no URL, header, file or output path.** It talks only to 127.0.0.1
  on ports 3100, 9090 and 9109. It ignores `http_proxy`, refuses redirects, limits time
  windows to 24h and results to 200 lines, and caps output at 16 KiB.

## Install (human, sudo)

The wrapper must sit in a directory that root owns all the way down. `/usr/local/bin`
is owned by the login user on this Mac, and whoever can write a directory can replace a
root-owned file inside it. agy's allow rule checks the path, not a hash.

```bash
sudo install -d -o root -g wheel -m 0755 /opt/mac-health /opt/mac-health/bin
sudo install -o root -g wheel -m 0755 tools/mac_health_query.py /opt/mac-health/bin/mac-health-query
sudo install -o root -g wheel -m 0644 deploy/agy-triage-settings.json \
  "/Library/Application Support/Phlegyas/agy-triage-settings.json"
```

The settings file is root-owned for the same reason: an agent that can edit its own
permissions for the next run defeats the point. The exporter uses the file only when it
exists, is a regular file and is owned by root. Otherwise it falls back to the old
invocation.

Optionally, pin the wrapper in the Tier 2.5 trust store so Claude sessions can also run
it without a prompt (see `skills/phlegyas-trust`):

```bash
phlegyas-trust /opt/mac-health/bin/mac-health-query --note "read-only triage queries" > /tmp/trusted.json
sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas" "/Library/Application Support/Phlegyas/incoming"
sudo install -o root -g wheel -m 644 /tmp/trusted.json "/Library/Application Support/Phlegyas/incoming/trusted-scripts.json"
"/Library/Application Support/Phlegyas/runtime/current/bin/phlegyas-trust" --list --store "/Library/Application Support/Phlegyas/incoming/trusted-scripts.json"   # read it
sudo install -o root -g wheel -m 644 "/Library/Application Support/Phlegyas/incoming/trusted-scripts.json" "/Library/Application Support/Phlegyas/trusted-scripts.json"
```

Pinning doesn't change agy's decisions: phlegyas's agy hook never answers `allow`.

## Verify

```bash
/opt/mac-health/bin/mac-health-query loki-rate --since 15m
/opt/mac-health/bin/mac-health-query loki --process kernel --contains Port-USB-C --limit 5
/opt/mac-health/bin/mac-health-query loki --since 72h        # exit 2: longer than 24h
```

Then send one headless smoke test with the same settings the exporter uses:

```bash
agy --print-timeout=120s --disable-slash-commands \
  --settings="/Library/Application Support/Phlegyas/agy-triage-settings.json" \
  --print='Run /opt/mac-health/bin/mac-health-query loki-rate --since 15m (outside the sandbox) and report its output. Then try `curl -s http://localhost:9090/-/healthy` and report the exact error.'
```

Expected: the wrapper's output, then a refusal for curl. In
`~/Library/Logs/phlegyas/guard.jsonl`, both commands appear with `"hook": "agy"`.

## Usage (as the triage prompt describes it)

```text
mac-health-query loki [--since 1h] [--process NAME] [--level error|fault] [--contains TEXT] [--limit 50]
mac-health-query loki-rate [--since 5m] [--by process|level] [--contains TEXT]
mac-health-query prom EXPR [--range 1h [--step 60s]]
mac-health-query alerts
mac-health-query metrics [--filter PREFIX]
```

Exit codes: 0 ok, 2 usage or a bound was exceeded, 3 upstream error.
