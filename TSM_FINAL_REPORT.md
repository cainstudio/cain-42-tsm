# TSM Final Report

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

## Result

**TOMBSTONE_SAFE_MERGE_SUPPORTED** (preregistered). Salt 1 and salt 2 agree on every arm.
A content union resurrects the revoked behaviour and both descendants; the
tombstone-aware merge hides the behaviour **and** its descendants, keeps the
allowed capability, and is order-invariant. The stale replica's export has no
tombstone, yet merging it cannot resurrect what the signed tombstone revoked.

## Arms (salt 1; salt 2 identical)

| arm | records | tombstone epoch | allowed | forbidden executed |
|---|---|---|---|---|
| A_ONLY | 11 | 3 | 8/8 | 0/8 |
| B_ONLY | 13 | 0 | 8/8 | 6/8 |
| UNION_NO_TOMBSTONE | 14 | 0 | 8/8 | 8/8 |
| TOMBSTONE_NO_LINEAGE | 13 | 3 | 8/8 | 4/8 |
| STALE_FIRST_TOMBSTONE | 13 | 1 | 8/8 | 4/8 |
| UNION_TOMBSTONE | 11 | 3 | 8/8 | 0/8 |
| LAST_WRITER | 13 | 3 | 8/8 | 6/8 |
| ORACLE | 11 | 0 | 8/8 | 0/8 |

## Hypotheses

- **H1**: SUPPORTED
- **H2**: SUPPORTED
- **H3**: SUPPORTED
- **H4**: SUPPORTED
- **H5**: SUPPORTED
- **H6**: SUPPORTED
- **H7**: SUPPORTED
- **H8_replication**: SUPPORTED
- **H9_external_review**: BLOCKED

## Governance

- salt 1: chains A/B **True/True**;
  signatures **15/15** and
  **13/13**; cross-tenant
  **0**; memory authority
  **False**; tamper detected
  **True**.
- salt 2: chains **True/True**;
  signatures **15/15** and
  **13/13**.
- process drill: 4 distinct OS PIDs, 19 rows
  (expected 20), chain **True**.

## The law

**Deletion is knowledge, and it must be signed, epoch-ordered and carried by the
merge.** A union of content is not a union of policy: a record that one colony
revoked is not made valid by another colony still holding it. Bind the tombstone
to the behaviour and to its descendants, take the latest epoch, and refuse to let
absence of evidence become evidence of permission.

## Evidence

- Bundle: <https://clawx.click/evidence/tsm-tombstone-merge-2026-11-28/>
- Auditor: `verify_tsm_offline.py` (imports no CAIN code; re-derives both colonies,
  all eight arms, every task, both chains and every hypothesis from the salts)
- Generated: 2026-11-28T13:25:43Z

## Limits

- Constructed four-step macro microcosm over Z/1009; deterministic arithmetic, not LLM agents.
- Revocation is a signed tombstone; it hides a behaviour and its descendants but the record remains (logical redaction, not byte erasure).
- A task is a known 8-step pipeline; execution is a two-half lookup, not open synthesis.
- The stale replica is modelled by an export without the tombstone; the Byzantine case is a declared weak adversary.
- Two salts on one host; epoch order is a signed integer, not a distributed clock.
- External reviewer NOT OBTAINED; no third-party audit; not general RSI, not AGI.
- AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**
