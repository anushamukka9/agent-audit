"""Chain agent-policy-kit decision receipts and watch tampering fail.

Mints three receipts in the agent-policy-kit format (a read allowed, a
big payment denied, an email send paused for approval), chains them
into a hash-linked log, verifies the chain, then damages a copy three
ways: a deny flipped to an allow, the middle receipt dropped, and two
receipts swapped. Every damaged copy fails, with the reason named.

Run it:

    python examples/receipt_chain_demo.py

It writes to /tmp/agent-audit-receipt-demo/ so it never touches your
real logs. In a real setup the key lives in a secrets manager, not in
the script; the demo key below is a demo key.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agent_audit import (  # noqa: E402
    chain_receipts,
    sign_receipt,
    verify_receipt_chain,
    verify_receipt_file,
    write_receipt_chain,
)

KEY = "demo-key-do-not-use-in-production"
OUT = Path("/tmp/agent-audit-receipt-demo")


def receipt(tool, decision, rule, reason, stamp, args=None):
    return sign_receipt(
        {
            "policy": "support-bot-policy",
            "rule": rule,
            "decision": decision,
            "reason": reason,
            "action": {"agent": "support-bot", "tool": tool, "args": args or {}},
            "issued_at": stamp,
        },
        KEY,
    )


def main() -> int:
    receipts = [
        receipt(
            "file.read",
            "allow",
            "reads-are-fine",
            "reads are allowed",
            "2026-12-10T14:30:00+00:00",
            {"path": "notes.txt"},
        ),
        receipt(
            "payment.pay",
            "deny",
            "no-big-payments",
            "amount is over the limit",
            "2026-12-10T14:31:00+00:00",
            {"amount": 5000, "currency": "USD"},
        ),
        receipt(
            "email.send",
            "approve",
            "sends-need-a-human",
            "a human confirms sends",
            "2026-12-10T14:32:00+00:00",
            {"to": "customer@example.com"},
        ),
    ]
    chained = chain_receipts(receipts, KEY)
    path = write_receipt_chain(OUT / "receipt-chain.jsonl", chained)
    report = verify_receipt_file(path, KEY)
    print(f"clean chain: valid={report.valid} receipts={report.receipt_count}")

    entries = [entry.to_dict() for entry in chained]

    altered = copy.deepcopy(entries)
    altered[1]["receipt"]["decision"] = "allow"
    report = verify_receipt_chain(altered, KEY)
    print(f"deny flipped to allow: valid={report.valid} ({report.detail})")

    dropped = copy.deepcopy(entries)
    del dropped[1]
    report = verify_receipt_chain(dropped, KEY)
    print(f"middle receipt dropped: valid={report.valid} ({report.detail})")

    swapped = copy.deepcopy(entries)
    swapped[0], swapped[1] = swapped[1], swapped[0]
    report = verify_receipt_chain(swapped, KEY)
    print(f"two receipts swapped: valid={report.valid} ({report.detail})")

    ids = [r["receipt_id"] for r in receipts]
    report = verify_receipt_chain(entries[:2], KEY, expected_ids=ids)
    print(f"tail dropped, expected list given: valid={report.valid} ({report.detail})")
    print(f"chain file: {path}")
    print("receipt ids:", ", ".join(ids))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
