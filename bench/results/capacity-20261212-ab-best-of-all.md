# Capacity A/B: before and after the best-of-UCP-and-ACP security work (2026-12-12)

The same EU box, the same minute, one core for the store, 100 requests in flight, 8 s measured per cell, DCP with tickets. "Before" is commit 44c530564 (this morning's tickets); "after" adds the random hourly ticket keys, the shared idempotency store, the JSON check on every request, the handshake limiter and fetch safety (decision 0256). Two runs each, alternating.

| | Product lookup | Order status |
|---|---|---|
| before, run 1 | 20,885/s | 16,709/s |
| after, run 1 | 20,315/s | 16,107/s |
| before, run 2 | 20,447/s | 16,744/s |
| after, run 2 | 20,431/s | 16,113/s |
| **change** | **−1.4%** (20,666 → 20,373) | **−3.7%** (16,727 → 16,110) |

The box is about 5% slower today than at 09:07 (MCP 10,046 then, 9,728 now), so the morning's 21,756 lookups a second compare with 20,666 here, not with 20,373. The JSON check was rewritten to allocate nothing before this run (760 ns and 12 allocations to 330 ns and none on the Mac). Full tables: `capacity-20261212-1201-best-of-all.md` (DCP, MCP, UCP signed after the change: 19,638, 9,661 and 7,495 lookups a second, DCP still 2.0 and 2.6 times them).
