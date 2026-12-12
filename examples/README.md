# Examples

## demo_run.py

A complete fake agent run, end to end. It logs four events (a web
search, an approved file write with a diff, a denied destructive shell
command, and an API call whose key gets redacted), pins the head hash,
verifies the chain against the pin, queries the denied actions, and
exports everything to CSV.

Run it:

```bash
python examples/demo_run.py
```

It writes to `/tmp/agent-audit-demo/` so it never touches your real
logs. Read it top to bottom if you want the fastest tour of the API;
every public call the library offers shows up in about sixty lines.

## verify_demo.py

Builds a small clean log, then makes three damaged copies (one event
altered, one dropped, two swapped) and runs each through the
standalone verifier in fail-fast mode. Every damaged copy fails at
the first broken link, with the line and the reason.

```bash
python examples/verify_demo.py
```

It writes to `/tmp/agent-audit-verify-demo/`.

## siem_export_demo.py

Logs a small fake run (an allowed search, a denied shell command, an
approved write), exports it in all three SIEM formats (Splunk HEC
envelopes, Elastic ECS bulk NDJSON, Datadog log records), and writes
the Grafana dashboard JSON. Output lands in `/tmp/agent-audit-siem-demo/`.

```bash
python examples/siem_export_demo.py
```

## receipt_chain_demo.py

Mints three agent-policy-kit style receipts (an allowed read, a
denied big payment, an email send paused for approval), chains them
into a hash-linked log, verifies the chain, then damages copies three
ways: a deny flipped to an allow, the middle receipt dropped, and two
receipts swapped. Every damaged copy fails, with the reason named.

```bash
python examples/receipt_chain_demo.py
```

It writes to `/tmp/agent-audit-receipt-demo/`.
