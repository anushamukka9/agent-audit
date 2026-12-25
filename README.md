# agent-audit

Tamper-evident audit logging for AI agent runs. An append-only,
hash-chained event log: every entry commits to the SHA-256 hash of the
entry before it, so you can re-verify the whole chain later and find
out exactly where it was altered. Zero runtime dependencies.

## Why this exists

I run agents that call tools, write files, and occasionally try things
they should not. When something goes wrong I want to answer two
questions: what did it actually do, and can I prove nobody edited the
log afterwards? Most agent frameworks either log to a plain text file
anyone can rewrite, or ship a heavy observability platform I do not
want to operate.

So I built the boring version. JSONL on disk, one event per line, each
line chained to the last with SHA-256. A `verify` command that replays
the chain and tells you the exact line where it breaks. A pin file you
keep somewhere the writer cannot reach, which is what actually catches
tail truncation. Nothing clever, nothing to operate, and the whole
thing fits in your head in an afternoon.

## Quickstart

```bash
pip install agent-audit
```

```bash
agent-audit init audit.jsonl

agent-audit log audit.jsonl \
  --run-id run-123 \
  --actor anusha \
  --agent planner-1 \
  --action web.search \
  --params '{"query": "hash chain audit log"}' \
  --decision allow \
  --policy-id read-only-tools

agent-audit verify audit.jsonl
# events: 1
# valid: True
# detail: chain intact
```

In Python:

```python
from agent_audit import AuditStore

store = AuditStore("audit.jsonl")

store.append(
    run_id="run-123",
    actor="anusha",
    agent_id="planner-1",
    action="file.write",
    parameters={"path": "/tmp/notes.txt"},
    policy_decision="allow",
    policy_id="writes-need-approval",
    human_approval="approved",
    diff="--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-old\n+new\n",
)

result = store.verify()
assert result.valid
```

Thirty seconds, start to finish. See
[docs/quickstart.md](docs/quickstart.md) for more, and
[examples/demo_run.py](examples/demo_run.py) for a full fake agent run
with a denied action and a human approval.

## What gets logged

Each event records the run id, actor (who initiated: a user id or a
service), agent identity, action (tool name or operation), sanitized
parameters, the policy decision (`allow`/`deny` plus which policy made
the call), human approval state (`approved`/`skipped`/`pending`), and
an optional before/after diff for write operations. Secret-looking
parameter values are redacted before anything hits the disk. The full
field list is in [docs/event-schema.md](docs/event-schema.md).

## CLI

```bash
agent-audit init audit.jsonl                        # create an empty store
agent-audit log audit.jsonl --run-id r --actor u --agent a --action tool.call
agent-audit verify audit.jsonl                      # re-hash the chain
agent-audit verify audit.jsonl --strict             # fail at the first broken link
agent-audit verify audit.jsonl --format json        # machine-readable report for CI
agent-audit verify audit.jsonl --pin-out head.pin   # pin the head hash
agent-audit verify audit.jsonl --pin head.pin       # verify against the pin
agent-audit export audit.jsonl -o out.csv --format csv
agent-audit export audit.jsonl -o splunk.jsonl --format splunk
agent-audit query audit.jsonl --decision deny       # JSONL of denied actions
agent-audit receipts receipt-chain.jsonl            # verify policy decision receipts
agent-audit dashboard -o agent-activity.json        # Grafana dashboard JSON
```

## Python API

```python
from agent_audit import AuditStore, filter_events, export_events

store = AuditStore("audit.jsonl")

# Query: exact-match filters, combinable
denied = filter_events(store, run_id="run-123", decision="deny")
approved_writes = filter_events(store, approval="approved")

# Export
export_events(store, "audit.csv", format="csv")   # or "jsonl"

# Pin the head hash somewhere the writer cannot reach, then verify
# against it later. This is what catches tail truncation.
store.pin_head("/secure/vault/run-123.pin")
result = store.verify_with_pin("/secure/vault/run-123.pin")
```

How verification works and why the pin matters:
[docs/verification.md](docs/verification.md).

## Log verification CLI

The verify command also runs standalone, on any agent-audit log file,
with no store object involved. That is the mode for a log someone
hands you: a run artifact out of CI, a file attached to a bug report,
a log from another host.

```bash
agent-audit verify audit.jsonl --strict
# stops at the first broken link, prints it as a FAIL line on
# stderr, and exits 1; a clean log exits 0

agent-audit verify audit.jsonl --format json --pin head.pin
# one JSON report: valid, first_failure, every problem with its line
```

The walk proves no event was altered (hash recomputation), dropped
(sequence gaps and broken links), reordered (the first swapped event
carries the wrong sequence and previous hash), or replayed (a repeated
`event_id`). In Python: `verify_file(path)` for the full report,
`first_broken_link(path)` for just the first problem. The one thing a
walk cannot see is a cut tail, which is what the pin is for. Modes,
exit codes, and a CI gate example:
[docs/log-verification.md](docs/log-verification.md), and
[examples/verify_demo.py](examples/verify_demo.py) shows all three
tamper kinds getting caught.

## Decision receipts

agent-policy-kit signs every policy decision it makes, and this repo
is where those receipts get chained and checked. A receipt on its own
proves it was not edited after signing. Chained into this log, the
set also proves its order and its completeness: a receipt dropped
from the middle, swapped with its neighbour, replayed, or edited
after chaining breaks the chain, with the line and the reason named.

```bash
export POLICY_RECEIPT_KEY="..."   # the key agent-policy-kit signed with
agent-audit receipts receipt-chain.jsonl
# receipts: 3
# valid: True
# detail: receipt chain intact
```

In Python: `verify_receipt` for one receipt, `chain_receipts` and
`verify_receipt_file` for a chained set, and `expected_ids` when you
need to prove a receipt is not missing from the tail. The format is
the one in agent-policy-kit's docs/receipts.md, verified here with no
dependency on that library. Walkthrough and honest limits (HMAC is
symmetric, a receipt signs the decision not the execution):
[docs/receipts.md](docs/receipts.md), and
[examples/receipt_chain_demo.py](examples/receipt_chain_demo.py)
shows a flipped deny, a dropped receipt, and a swap all failing.

## SIEM export

A JSONL file on my disk does not help a security team that lives in
Splunk, Elastic, or Datadog, so the exporter speaks their languages:

```bash
agent-audit export audit.jsonl -o splunk.jsonl --format splunk     # HEC envelopes
agent-audit export audit.jsonl -o bulk.ndjson --format elastic     # ECS, _bulk NDJSON
agent-audit export audit.jsonl -o datadog.jsonl --format datadog   # log records
agent-audit dashboard -o agent-activity.json                       # Grafana dashboard
```

Every format carries the full original event, hashes included, so an
alert in the SIEM can be traced back to a line in the chain and
re-verified there. The Grafana dashboard (also shipped at
`dashboards/agent-activity.json`) panels events over time, denials,
pending approvals, and the busiest agents and actions against the
Elastic export. Field mappings, ingest commands, and the honest
limits (export, not a shipper; the SIEM copy is only as trustworthy
as the SIEM): [docs/siem-export.md](docs/siem-export.md).

## Benchmarks

Measured on this machine (see [benchmarks/results.md](benchmarks/results.md)
for the setup). Appends are single-threaded with fsync per event, which
is the default durability setting.

| Benchmark | Result |
|---|---|
| Append throughput (1,000 events, single-threaded, fsync) | 49 events/sec |
| Append throughput (10,000 events, single-threaded, fsync) | 56 events/sec |
| Full-chain verification (10,000 events) | 31,875 events/sec |
| Standalone verification, verify_file (10,000 events) | 36,825 events/sec |
| Average bytes per event | 480 |
| CSV export (50,000 events) | 1.15 s |
| SIEM export, Splunk (10,000 events, in-memory) | 45,720 events/sec |
| SIEM export, Elastic ECS (10,000 events, in-memory) | 32,217 events/sec |
| SIEM export, Datadog (10,000 events, in-memory) | 45,708 events/sec |

## Honest limitations

- A hash chain detects tampering only if the head hash is pinned
  somewhere the attacker cannot reach. Without a pin, anyone who can
  rewrite the file can rebuild a valid chain from scratch.
- It cannot protect against a compromised logger process writing lies.
  The chain proves the log was not altered after writing, not that
  what was written was true.
- Verification is O(n): it re-hashes every entry.
- Timestamps come from the writer's clock; clock skew across hosts is
  real.
- Parameter sanitization redacts secret-looking keys, but a secret
  under an innocent key name lands in the log in the clear.

The full list, with the reasoning: [docs/limitations.md](docs/limitations.md).

## Part of a small suite

This is one of a small suite of agent security tools I build and maintain. Each one covers a different part of an agent system, and they are designed to work on their own or together:

- [llm-sentinel](https://github.com/anushamukka9/llm-sentinel) guards prompts going in.
- [mcp-audit](https://github.com/anushamukka9/mcp-audit) audits MCP server surfaces.
- [rag-canary](https://github.com/anushamukka9/rag-canary) plants canary tokens in RAG corpora and watches retrieval for leaks.
- [agent-policy-kit](https://github.com/anushamukka9/agent-policy-kit) decides what agents may do, as policy you can test.
- [output-contracts](https://github.com/anushamukka9/output-contracts) guards tool outputs coming out.
- [agent-scopes](https://github.com/anushamukka9/agent-scopes) issues short-lived, task-scoped credentials.
- [agent-redteam](https://github.com/anushamukka9/agent-redteam) runs adversarial checks against agents.
- [ai-bom](https://github.com/anushamukka9/ai-bom) inventories what an agent is made of.
- [agent-threat-model](https://github.com/anushamukka9/agent-threat-model) threat-models an agent system before you build it.
- [mcp-trust-console](https://github.com/anushamukka9/mcp-trust-console) inventories the agent configs on your own machine, snapshots them, and flags what changed, including remote endpoints and pre-approved hooks.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Small and focused stays small
and focused: chain behavior needs adversarial tests, every feature
documents what it cannot do, and there are no em-dashes in this repo.

## License

MIT. See [LICENSE](LICENSE).
