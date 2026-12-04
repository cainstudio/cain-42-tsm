# TSM — Tombstone-Safe Merge

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Verdict: `TOMBSTONE_SAFE_MERGE_SUPPORTED`** (preregistered, sealed, two committed salts).

A colony revoked a behaviour and signed a tombstone. A second colony, partitioned,
never saw it and still held the record — and had built a descendant on it. On merge:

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

- **Without tombstones the revocation dies.** A plain content union executes
  **8/8** forbidden tasks (4 with the revoked macro, 4 with its descendants).
- **With the tombstone it survives.** The tombstone-aware merge executes
  **0/8** forbidden tasks and still solves **8/8** allowed ones.
- **Lineage matters.** Hiding only the revoked behaviour leaves its descendants
  executable (**4/8**).
- **The latest revocation wins.** Epoch 3 (hide + retract descendants) is chosen over
  epoch 1; a first-read merge leaves descendants alive.
- **Absence is not resurrection.** The stale replica alone executes
  **6/8** forbidden tasks; merged with the tombstone, **0**.
- **Order does not matter.** Six merge orders give **1** canonical
  tombstone-aware result; a last-writer merge gives **2**.

**0 model calls, $0 API.** External reviewer **NOT OBTAINED**.
