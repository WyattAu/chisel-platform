# CHRONO-JIFF-DUALRUN: YY1 tier-1 batch 2 on chisel-platform

Date: 2026-12-22. Lane YY1. Source inventory:
`engineering-standards/docs/CHRONO-INVENTORY.md` (chisel-platform is tier
1, effort S). Precedents: clock-kit `CHRONO-JIFF-PILOT.md` (83b1d7d),
time-kit `CHRONO-JIFF-DUALRUN.md` (30ceda1), XX2 batch 1 (billing-kit
c7f0996).

## Verdict

chisel-platform's chrono surface lives entirely in `chisel-auth`: two
wall-clock reads and two `chrono::Duration` TTLs that feed tokenkit's
chrono-typed `StandardClaims`. No timezone-aware code, no parsing, no
formatting. The jiff clock agrees with the chrono clock and the conversion
to chrono is exact: **0 value mismatches**. The `jiff` feature now selects
the jiff clock and expiry arithmetic; chrono stays the default for one
release.

## Inventory (before this change)

| file:line | item | kind |
|---|---|---|
| Cargo.toml:28 | `chrono = { version = "0.4", default-features = false, features = ["clock", "serde"] }` (workspace) | dependency edge |
| crates/chisel-auth/Cargo.toml:18 | `chrono.workspace = true` | dependency edge |
| crates/chisel-auth/src/lib.rs:16 | `use chrono::{Duration, Utc}` | import |
| crates/chisel-auth/src/lib.rs:234 | `session_ttl: Duration::hours(12)` | duration |
| crates/chisel-auth/src/lib.rs:235 | `refresh_ttl: Duration::days(30)` | duration |
| crates/chisel-auth/src/lib.rs:248 | `Utc::now().timestamp_millis()` (session id) | timestamp |
| crates/chisel-auth/src/lib.rs:314 | `Utc::now()` (`iat`, `exp = now + ttl`) | timestamp |

Classification: 0 date-only; 2 timestamp reads; 2 durations; 0
timezone-aware; 0 parse/format; 1 import; 2 dependency edges.

## What was built (strangler phase 0 to 2)

- `jiff = "1.1"` in the workspace dependencies,
  `jiff = { workspace = true, optional = true }` and a
  `jiff = ["dep:jiff"]` feature in chisel-auth.
- `mod clock` has two arms. chrono arm: `Utc::now().timestamp_millis()` and
  `(now, now + ttl)`. jiff arm: `Timestamp::now().as_millisecond()` and
  `Timestamp::now() + SignedDuration::from_secs(ttl)`, with both instants
  converted to chrono exactly (floor seconds via `div_euclid` plus a
  non-negative nanosecond remainder, because jiff truncates toward zero
  while chrono floors).
- Both call sites switch behind the feature: the session-id millisecond
  read and the `iat`/`exp` claims pair. tokenkit's `StandardClaims` stays
  chrono-typed, so the jiff arm converts at that boundary.

## Differential corpus

`tests::chrono_jiff_clock_differential` in the crate's test module, gated
on the `jiff` feature. chrono is a hard dependency of chisel-auth, so
`cargo test -p chisel-auth --features jiff` puts both engines in one
binary. 14 named edges (epoch, sub-second around the epoch, negative
instants, leap days 2000 and 2024, month end, year end, jiff year
extremes, `i64::MIN`, `i64::MAX`) plus a 256-instant seeded xorshift sweep.
Each jiff-representable instant is compared as an exact nanosecond total:
`clock::to_chrono` against chrono's own `DateTime`.

## Differential result

- 0 value mismatches where both libraries return a value.
- Out-of-range classification is asserted to be empty: jiff's year
  +-9999 window is inside chrono's wider window, so no valid jiff instant
  may fail to convert.
- Clock reads: `now_millis` within one second of chrono's
  `timestamp_millis` (a unit check tolerant of scheduler preemption), and
  `exp - now` equals the TTL exactly.
- `cargo test -p chisel-auth`: 25 passed. With `--features jiff`: 26
  passed (the differential is the extra test).

## Switch and deletion step

- Reads switch behind the feature in this commit. chrono remains the
  default for one release.
- Deletion step (next release, after the chrono to jiff ADR): delete the
  chrono arm of `clock` and the `jiff` feature toggle, keep the jiff arm.
  The chrono dependency itself cannot leave chisel-auth until tokenkit's
  `StandardClaims` stops being chrono-typed: the boundary conversion goes
  when that lands. If the ADR is no-go, delete the jiff arm and dependency
  instead. The chrono path is not deleted in this lane.

## Deletion executed (lane J2, RUSTSEC-2026-0543)

The documented deletion step is applied: the chrono arm of `clock` and the
`jiff` feature toggle are deleted; the jiff arm is unconditional. The
dual-run differential harness is retired with its engine-agreement
assertions; a boundary unit test (`to_chrono_boundary_conversion`) pins
the live floor-seconds conversion. Per the documented step, chrono stays
in chisel-auth as a boundary-only dependency: tokenkit is chrono-typed at
the pinned =1.0.1 (jiff-only claims land in tokenkit 3.0.0; the literal
pin forbids that major bump in this lane), so the conversion leaves with
the tokenkit lockstep bump. chisel-auth 0.2.4 -> 0.3.0: the `jiff` feature
is public API and is removed; estate-integration consumes it on the exact
=0.2.4 pin and is unaffected. Classified-delta notes above are retained.
