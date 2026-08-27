# Timing-wheel entries are doubly linked

Wheel entries carry `next`/`prev`/`slot` rather than a single link, so an object that dies before its timeout can leave the wheel in O(1).

This follows directly from ADR-0006: a pooled index must never be recycled while a stale wheel link still points at it. Single-linked entries cannot be removed early, so a connection that died first would corrupt the slot chain once its index was reused.

**Revalidated 2026-08-28.** Confirmed. `pool.Wheel(T)` requires `wheel_next`, `wheel_prev` and `wheel_slot` on `T`, with `wheel_slot == NIL` meaning "not in the wheel"; `remove` unlinks in O(1) and is called from both `beginClose` and `maybeFree`. The early-removal case is covered by the `"wheel fires entries once"` test in `src/pool.zig`, which also pins the neighbouring guarantee that re-pushing a queued entry relocates rather than duplicates it.
