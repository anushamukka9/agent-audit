"""Verification and chaining for agent-policy-kit decision receipts.

A receipt is one policy decision, signed when it was made. The format
is the one documented in agent-policy-kit's docs/receipts.md: an
HMAC-SHA256 signature over a canonical rendering of the decision, the
deciding rule, and the time. This module verifies receipts without
that library in the loop, following the same spec, and then does the
job a single receipt cannot do on its own: it chains receipts into a
hash-linked log, in order, so a receipt that goes missing, is altered
after chaining, or is moved out of order breaks the chain loudly.

What the chain adds over single-receipt verification:

- Altered: a receipt whose signature or receipt_id no longer matches
  its contents fails verification, and a chained entry whose receipt
  was swapped or edited fails its entry hash.
- Missing: a gap in the chain sequence, a broken previous-hash link,
  or a receipt_id named in ``expected_ids`` that never shows up.
- Reordered: two receipts swapped in the chain file no longer match
  the sequence and previous-hash links recorded when they were
  chained.
- Replayed: the same receipt_id appearing twice is flagged.

Honest limits, stated up front:

- HMAC is symmetric. Anyone holding the key can verify receipts and
  can also forge them, exactly as in agent-policy-kit. The key is a
  caller bug when it is too short, so a short key raises instead of
  returning a failed report.
- The chain proves the set and order of receipts you hand it. A
  receipt dropped from the very end leaves a chain that still
  verifies on its own; pass ``expected_ids`` (or keep the head hash
  somewhere safe) when you need to prove nothing is missing from the
  tail, the same pin idea the audit log itself uses.
- A receipt proves the decision record has not changed since it was
  signed. It does not prove the action ran.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import GENESIS_PREV_HASH
from .store import VerificationProblem

RECEIPT_VERSION = 1
RECEIPT_ALGORITHM = "HMAC-SHA256"
MIN_KEY_BYTES = 16

_SIGNED_FIELDS = (
    "version",
    "algorithm",
    "policy",
    "rule",
    "decision",
    "reason",
    "action",
    "issued_at",
)
_RECEIPT_FIELDS = (*_SIGNED_FIELDS, "receipt_id", "signature")


def _normalize_key(key: str | bytes) -> bytes:
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise TypeError(f"receipt key must be str or bytes, got {type(key).__name__}")
    if len(raw) < MIN_KEY_BYTES:
        raise ValueError(
            f"receipt key is too short ({len(raw)} bytes); use at least {MIN_KEY_BYTES} bytes"
        )
    return raw


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _payload_of(data: dict[str, Any]) -> dict[str, Any]:
    return {name: data.get(name) for name in _SIGNED_FIELDS}


def _expected_id(payload: dict[str, Any]) -> str:
    return f"rcpt-{hashlib.sha256(_canonical(payload)).hexdigest()[:16]}"


def _expected_signature(payload: dict[str, Any], raw_key: bytes) -> str:
    return hmac.new(raw_key, _canonical(payload), hashlib.sha256).hexdigest()


def sign_receipt(data: dict[str, Any], key: str | bytes) -> dict[str, Any]:
    """Return a signed receipt dict for an unsigned decision record.

    ``data`` carries the signed fields (policy, rule, decision, reason,
    action, issued_at); version and algorithm default to the current
    format. This exists so a tool that follows the receipt spec can
    mint receipts that any spec-following verifier accepts.
    """
    raw_key = _normalize_key(key)
    payload = {
        "version": data.get("version", RECEIPT_VERSION),
        "algorithm": data.get("algorithm", RECEIPT_ALGORITHM),
        "policy": data["policy"],
        "rule": data.get("rule"),
        "decision": data["decision"],
        "reason": data["reason"],
        "action": data["action"],
        "issued_at": data["issued_at"],
    }
    return {
        **payload,
        "receipt_id": _expected_id(payload),
        "signature": _expected_signature(payload, raw_key),
    }


@dataclass
class ReceiptResult:
    """The outcome of checking one receipt."""

    ok: bool
    errors: list[str] = field(default_factory=list)
    receipt: dict[str, Any] | None = None


def verify_receipt(receipt: dict[str, Any] | str, key: str | bytes) -> ReceiptResult:
    """Check one receipt (dict or JSON line) against the key.

    Never raises over a bad receipt: a malformed, altered, or
    wrong-key receipt comes back with ``ok`` False and plain-word
    errors. A bad key still raises, as in agent-policy-kit.
    """
    raw_key = _normalize_key(key)
    if isinstance(receipt, str):
        try:
            receipt = json.loads(receipt)
        except json.JSONDecodeError as exc:
            return ReceiptResult(ok=False, errors=[f"receipt is not valid JSON: {exc}"])
    if not isinstance(receipt, dict):
        return ReceiptResult(
            ok=False, errors=[f"receipt must be a dict, got {type(receipt).__name__}"]
        )
    missing = [name for name in _RECEIPT_FIELDS if name not in receipt]
    if missing:
        return ReceiptResult(ok=False, errors=[f"receipt is missing fields: {', '.join(missing)}"])
    if not isinstance(receipt["action"], dict):
        return ReceiptResult(ok=False, errors=["receipt 'action' must be a dict"])
    errors: list[str] = []
    if receipt["version"] != RECEIPT_VERSION:
        errors.append(f"unsupported receipt version {receipt['version']!r}")
    if receipt["algorithm"] != RECEIPT_ALGORITHM:
        errors.append(f"unsupported receipt algorithm {receipt['algorithm']!r}")
    try:
        datetime.fromisoformat(str(receipt["issued_at"]))
    except ValueError:
        errors.append(f"issued_at {receipt['issued_at']!r} is not an ISO-8601 timestamp")
    payload = _payload_of(receipt)
    if receipt["receipt_id"] != _expected_id(payload):
        errors.append("receipt_id does not match the receipt contents")
    expected = _expected_signature(payload, raw_key)
    if not isinstance(receipt["signature"], str) or not hmac.compare_digest(
        expected, receipt["signature"]
    ):
        errors.append("signature does not match the receipt contents under this key")
    return ReceiptResult(ok=not errors, errors=errors, receipt=receipt)


@dataclass
class ChainedReceipt:
    """One receipt placed in the hash-linked chain."""

    seq: int
    receipt: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "receipt": self.receipt,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    def compute_hash(self) -> str:
        payload = {
            "seq": self.seq,
            "receipt": self.receipt,
            "prev_hash": self.prev_hash,
        }
        return hashlib.sha256(_canonical(payload)).hexdigest()


def chain_receipts(
    receipts: Iterable[dict[str, Any] | str], key: str | bytes
) -> list[ChainedReceipt]:
    """Verify receipts and link them, in the order given, into a chain.

    Raises ``ValueError`` on the first receipt that does not verify:
    chaining a receipt you cannot trust would launder it into a log
    that looks sound. Duplicate receipt_ids also raise.
    """
    chained: list[ChainedReceipt] = []
    seen: set[str] = set()
    prev = GENESIS_PREV_HASH
    for index, item in enumerate(receipts):
        result = verify_receipt(item, key)
        if not result.ok or result.receipt is None:
            raise ValueError(f"receipt {index} does not verify: {'; '.join(result.errors)}")
        receipt = result.receipt
        if receipt["receipt_id"] in seen:
            raise ValueError(f"receipt {receipt['receipt_id']} appears more than once")
        seen.add(receipt["receipt_id"])
        entry = ChainedReceipt(seq=index, receipt=receipt, prev_hash=prev, entry_hash="")
        entry.entry_hash = entry.compute_hash()
        chained.append(entry)
        prev = entry.entry_hash
    return chained


def write_receipt_chain(path: str | Path, chained: Iterable[ChainedReceipt]) -> Path:
    """Write a receipt chain as JSONL, one chained entry per line."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for entry in chained:
            fh.write(json.dumps(entry.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
    return path


def read_receipt_chain(path: str | Path) -> list[dict[str, Any]]:
    """Read a chain file back as plain dicts, for verification."""
    entries = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            entries.append(json.loads(line))
    return entries


@dataclass
class ReceiptChainReport:
    """Outcome of :func:`verify_receipt_chain` or :func:`verify_receipt_file`."""

    valid: bool
    receipt_count: int
    problems: tuple[VerificationProblem, ...] = ()
    head_hash: str | None = None
    detail: str = ""

    @property
    def first_failure(self) -> VerificationProblem | None:
        return self.problems[0] if self.problems else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "receipt_count": self.receipt_count,
            "head_hash": self.head_hash,
            "detail": self.detail,
            "problems": [
                {"index": p.index, "reason": p.reason, "detail": p.detail} for p in self.problems
            ],
        }


def verify_receipt_chain(
    entries: Iterable[dict[str, Any]],
    key: str | bytes,
    *,
    expected_ids: Iterable[str] | None = None,
) -> ReceiptChainReport:
    """Verify a chained receipt log and fail loudly on any break.

    Per entry: the receipt signature verifies, the sequence continues
    the count (a gap means a receipt is missing from the middle), the
    previous-hash link matches (a mismatch means entries were
    reordered, dropped, or swapped), the entry hash recomputes (a
    mismatch means the chained entry was altered), and no receipt_id
    repeats (a repeat means a receipt was replayed). When
    ``expected_ids`` is given, every named receipt must be present,
    which is the check that catches a receipt dropped from the tail.
    """
    problems: list[VerificationProblem] = []
    expected_seq = 0
    expected_prev = GENESIS_PREV_HASH
    seen: set[str] = set()
    head_hash: str | None = None
    count = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not all(
            name in entry for name in ("seq", "receipt", "prev_hash", "entry_hash")
        ):
            problems.append(
                VerificationProblem(index, "malformed", "chained entry is missing fields")
            )
            continue
        receipt = entry["receipt"]
        result = verify_receipt(receipt, key)
        if not result.ok:
            problems.append(
                VerificationProblem(
                    index, "receipt_invalid", f"receipt does not verify: {'; '.join(result.errors)}"
                )
            )
        if isinstance(receipt, dict):
            rid = receipt.get("receipt_id")
            if rid in seen:
                problems.append(
                    VerificationProblem(
                        index, "duplicate_id", f"receipt_id {rid} appears more than once"
                    )
                )
            seen.add(rid)
        if entry["seq"] != expected_seq:
            problems.append(
                VerificationProblem(
                    index,
                    "seq_gap",
                    f"expected seq {expected_seq}, found {entry['seq']}; "
                    "a receipt is missing or entries were reordered",
                )
            )
            expected_seq = entry["seq"]
        if entry["prev_hash"] != expected_prev:
            problems.append(
                VerificationProblem(
                    index, "broken_link", "prev_hash does not match the previous entry hash"
                )
            )
        rebuilt = ChainedReceipt(
            seq=entry["seq"], receipt=receipt, prev_hash=entry["prev_hash"], entry_hash=""
        )
        if entry["entry_hash"] != rebuilt.compute_hash():
            problems.append(
                VerificationProblem(
                    index, "hash_mismatch", "entry_hash does not match; this entry was altered"
                )
            )
        expected_prev = rebuilt.compute_hash()
        head_hash = entry["entry_hash"]
        expected_seq += 1
        count += 1
    if expected_ids is not None:
        for rid in expected_ids:
            if rid not in seen:
                problems.append(
                    VerificationProblem(
                        max(count - 1, 0), "missing_receipt", f"expected receipt {rid} is missing"
                    )
                )
    valid = not problems
    return ReceiptChainReport(
        valid=valid,
        receipt_count=count,
        problems=tuple(problems),
        head_hash=head_hash,
        detail="receipt chain intact" if valid else f"{len(problems)} problem(s) found",
    )


def verify_receipt_file(
    path: str | Path,
    key: str | bytes,
    *,
    chained: bool = True,
    expected_ids: Iterable[str] | None = None,
) -> ReceiptChainReport:
    """Verify a receipt file on disk.

    With ``chained=True`` (the default) the file is a chain written by
    :func:`write_receipt_chain`. With ``chained=False`` the file is a
    plain JSONL receipt file: each receipt is verified, duplicates are
    flagged, and ``expected_ids`` still catches a missing receipt, but
    order and middle drops cannot be proven from a plain file, which
    is exactly why the chained form exists.
    """
    path = Path(path)
    if not path.exists():
        return ReceiptChainReport(
            valid=True, receipt_count=0, detail="receipt file does not exist yet"
        )
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if chained:
        entries: list[dict[str, Any]] = []
        problems: list[VerificationProblem] = []
        for index, line in enumerate(lines):
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as exc:
                problems.append(VerificationProblem(index, "malformed", f"not valid JSON: {exc}"))
        if problems:
            return ReceiptChainReport(
                valid=False,
                receipt_count=len(entries),
                problems=tuple(problems),
                detail=f"{len(problems)} problem(s) found",
            )
        return verify_receipt_chain(entries, key, expected_ids=expected_ids)
    problems = []
    seen: set[str] = set()
    count = 0
    for index, line in enumerate(lines):
        result = verify_receipt(line, key)
        if not result.ok:
            problems.append(
                VerificationProblem(
                    index, "receipt_invalid", f"receipt does not verify: {'; '.join(result.errors)}"
                )
            )
        elif result.receipt is not None:
            rid = result.receipt["receipt_id"]
            if rid in seen:
                problems.append(
                    VerificationProblem(
                        index, "duplicate_id", f"receipt_id {rid} appears more than once"
                    )
                )
            seen.add(rid)
        count += 1
    if expected_ids is not None:
        for rid in expected_ids:
            if rid not in seen:
                problems.append(
                    VerificationProblem(
                        max(count - 1, 0), "missing_receipt", f"expected receipt {rid} is missing"
                    )
                )
    return ReceiptChainReport(
        valid=not problems,
        receipt_count=count,
        problems=tuple(problems),
        detail="receipts verified" if not problems else f"{len(problems)} problem(s) found",
    )
