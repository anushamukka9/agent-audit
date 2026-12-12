"""Tests for agent-policy-kit receipt verification and chaining."""

import copy
import json

import pytest

from agent_audit import (
    chain_receipts,
    read_receipt_chain,
    sign_receipt,
    verify_receipt,
    verify_receipt_chain,
    verify_receipt_file,
    write_receipt_chain,
)

KEY = "test-key-that-is-long-enough-1234"
WRONG_KEY = "wrong-key-that-is-long-enough-99"


def make_receipt(
    tool="file.read", decision="allow", amount=None, stamp="2026-12-10T14:30:00+00:00"
):
    action = {"agent": "support-bot", "tool": tool, "args": {}, "resource": None}
    if amount is not None:
        action["args"] = {"amount": amount}
    return sign_receipt(
        {
            "policy": "support-bot-policy",
            "rule": "reads-are-fine" if decision == "allow" else "no-big-payments",
            "decision": decision,
            "reason": f"decision for {tool}",
            "action": action,
            "issued_at": stamp,
        },
        KEY,
    )


def three_receipts():
    return [
        make_receipt(),
        make_receipt("payment.pay", "deny", 5000, "2026-12-10T14:31:00+00:00"),
        make_receipt("email.send", "approve", None, "2026-12-10T14:32:00+00:00"),
    ]


def test_sign_and_verify_round_trip():
    receipt = make_receipt()
    result = verify_receipt(receipt, KEY)
    assert result.ok and result.errors == []
    assert verify_receipt(json.dumps(receipt), KEY).ok


def test_verify_matches_policy_kit_signature_shape():
    # A receipt minted with the spec's canonical rendering verifies;
    # the id is rcpt- plus 16 hex chars.
    receipt = make_receipt()
    assert receipt["receipt_id"].startswith("rcpt-")
    assert len(receipt["receipt_id"]) == 21
    assert len(receipt["signature"]) == 64


def test_altered_decision_fails():
    receipt = make_receipt("payment.pay", "deny", 5000)
    receipt["decision"] = "allow"
    result = verify_receipt(receipt, KEY)
    assert not result.ok
    assert any("signature" in e for e in result.errors)
    assert any("receipt_id" in e for e in result.errors)


def test_altered_amount_fails():
    receipt = make_receipt("payment.pay", "deny", 5000)
    receipt["action"]["args"]["amount"] = 5
    assert not verify_receipt(receipt, KEY).ok


def test_wrong_key_fails_and_short_key_raises():
    assert not verify_receipt(make_receipt(), WRONG_KEY).ok
    with pytest.raises(ValueError):
        verify_receipt(make_receipt(), "short")


def test_malformed_receipts_do_not_raise():
    assert not verify_receipt("not json", KEY).ok
    assert not verify_receipt({"policy": "x"}, KEY).ok
    bad = make_receipt()
    bad["version"] = 99
    result = verify_receipt(bad, KEY)
    assert not result.ok and any("version" in e for e in result.errors)


def test_chain_round_trip_and_file(tmp_path):
    chained = chain_receipts(three_receipts(), KEY)
    report = verify_receipt_chain([e.to_dict() for e in chained], KEY)
    assert report.valid and report.receipt_count == 3
    path = write_receipt_chain(tmp_path / "chain.jsonl", chained)
    loaded = read_receipt_chain(path)
    assert verify_receipt_chain(loaded, KEY).valid
    assert verify_receipt_file(path, KEY).valid


def test_chain_rejects_unverifiable_receipt():
    receipts = three_receipts()
    receipts[1]["decision"] = "allow"
    with pytest.raises(ValueError):
        chain_receipts(receipts, KEY)


def test_missing_middle_receipt_breaks_chain():
    chained = [e.to_dict() for e in chain_receipts(three_receipts(), KEY)]
    del chained[1]
    report = verify_receipt_chain(chained, KEY)
    assert not report.valid
    reasons = {p.reason for p in report.problems}
    assert "seq_gap" in reasons and "broken_link" in reasons


def test_reordered_receipts_break_chain():
    chained = [e.to_dict() for e in chain_receipts(three_receipts(), KEY)]
    chained[0], chained[1] = chained[1], chained[0]
    report = verify_receipt_chain(chained, KEY)
    assert not report.valid
    assert report.first_failure is not None


def test_altered_chained_receipt_fails():
    chained = [e.to_dict() for e in chain_receipts(three_receipts(), KEY)]
    chained[1]["receipt"] = copy.deepcopy(chained[1]["receipt"])
    chained[1]["receipt"]["decision"] = "allow"
    report = verify_receipt_chain(chained, KEY)
    assert not report.valid
    reasons = {p.reason for p in report.problems}
    assert "receipt_invalid" in reasons and "hash_mismatch" in reasons


def test_replayed_receipt_is_flagged():
    chained = [e.to_dict() for e in chain_receipts(three_receipts(), KEY)]
    chained.append(copy.deepcopy(chained[0]))
    report = verify_receipt_chain(chained, KEY)
    assert not report.valid
    assert "duplicate_id" in {p.reason for p in report.problems}
    with pytest.raises(ValueError):
        chain_receipts(three_receipts() + [three_receipts()[0]], KEY)


def test_missing_tail_caught_by_expected_ids():
    receipts = three_receipts()
    chained = [e.to_dict() for e in chain_receipts(receipts[:2], KEY)]
    # On its own the shortened chain verifies; the expected list is
    # what proves the third receipt is missing.
    assert verify_receipt_chain(chained, KEY).valid
    report = verify_receipt_chain(chained, KEY, expected_ids=[r["receipt_id"] for r in receipts])
    assert not report.valid
    assert "missing_receipt" in {p.reason for p in report.problems}


def test_plain_receipt_file_mode(tmp_path):
    path = tmp_path / "receipts.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in three_receipts()) + "\n")
    report = verify_receipt_file(path, KEY, chained=False)
    assert report.valid and report.receipt_count == 3
    bad = tmp_path / "bad.jsonl"
    rows = three_receipts()
    rows[0]["decision"] = "deny"
    bad.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    assert not verify_receipt_file(bad, KEY, chained=False).valid


def test_missing_file_is_empty_and_valid(tmp_path):
    report = verify_receipt_file(tmp_path / "nope.jsonl", KEY)
    assert report.valid and report.receipt_count == 0
