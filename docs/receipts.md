# Decision receipts: verification and chaining

agent-policy-kit can sign every policy decision it makes. The signed
record is a receipt: the call, the decision, the deciding rule, and
the time, under an HMAC-SHA256 signature anyone holding the key can
check later. The full format lives in agent-policy-kit's
docs/receipts.md. This page is about what happens after the receipts
exist: proving a whole set of them, in order, with nothing missing.

A single receipt proves itself. It does not prove it is the only
receipt, or the third one, or that the second one was not deleted.
That is the log's job, and it is the same job this repo's hash chain
does for audit events.

## Verifying one receipt

```python
from agent_audit import verify_receipt

result = verify_receipt(receipt_dict_or_json_line, key)
if not result.ok:
    print(result.errors)  # plain words, one per problem
```

Verification follows the spec exactly: rebuild the canonical payload
(sorted keys, tight separators, UTF-8), recompute the receipt_id and
the HMAC, compare in constant time. A receipt minted by
agent-policy-kit verifies here, and a receipt minted here with
`sign_receipt` verifies there. A malformed, altered, or wrong-key
receipt returns `ok` False; it never raises. A key under 16 bytes
does raise, because that is a caller bug, not a bad receipt.

## Chaining receipts

```python
from agent_audit import chain_receipts, write_receipt_chain, verify_receipt_file

chained = chain_receipts(receipts, key)          # refuses any receipt that fails
write_receipt_chain("receipt-chain.jsonl", chained)
report = verify_receipt_file("receipt-chain.jsonl", key)
assert report.valid
```

Each chained entry records its sequence number, the receipt, the hash
of the entry before it, and its own entry hash over all three.
Verification then fails loudly on:

| Damage | What catches it |
|---|---|
| Receipt edited after signing | Signature and receipt_id no longer match (`receipt_invalid`) |
| Chained entry edited | Entry hash no longer matches (`hash_mismatch`) |
| Receipt dropped from the middle | Sequence gap plus a broken previous-hash link (`seq_gap`, `broken_link`) |
| Two receipts swapped | Sequence and previous-hash links break at the first swapped entry |
| Receipt replayed or copied in | The same receipt_id appears twice (`duplicate_id`) |
| Receipt dropped from the tail | Only `expected_ids` catches this; see below |

## The tail problem, and expected_ids

A chain cannot prove its own completeness at the tail: drop the last
receipt and what remains still verifies, the same blind spot the
audit log has without a pin. When you know which receipts a run
should have produced, say so:

```python
report = verify_receipt_file(
    "receipt-chain.jsonl", key,
    expected_ids=[r["receipt_id"] for r in receipts_from_the_run],
)
```

Any named receipt that never shows up is reported as
`missing_receipt`. Keeping the chain's head hash somewhere the writer
cannot reach works too; the report carries it as `head_hash`.

## Plain receipt files

`verify_receipt_file(path, key, chained=False)` checks a plain JSONL
receipt file, one receipt per line, with no chain: every signature is
verified and duplicates are flagged. Order and middle drops cannot be
proven from a plain file. That gap is the reason the chained form
exists.

## CLI

```bash
export POLICY_RECEIPT_KEY="..."   # at least 16 bytes
agent-audit receipts receipt-chain.jsonl
agent-audit receipts receipts.jsonl --plain
agent-audit receipts receipt-chain.jsonl --format json
```

Exit code 0 means the file verified, 1 means it did not, 2 means the
key or the file could not be read at all.

## Honest limits

- HMAC is symmetric: key holders can mint receipts as well as verify
  them. This fits a team auditing its own agents. Proving a decision
  to an outside party who must not be able to forge one needs
  asymmetric signatures, which this format does not use.
- A receipt proves the decision record has not changed since it was
  signed. It does not prove the action ran, or ran as described.
- `issued_at` is signed, but it is only as honest as the issuing
  machine's clock.
- Chaining happens after the fact here. Receipts chained late leave a
  window where a receipt could be dropped before it ever reached the
  chain; chain at issue time when that window matters.
