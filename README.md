# proclex v1.3.0

Compact, fail-closed 5-bit command directive compiler, authenticated wire envelope with per-stream replay tracking, token ACLs, ACK support, and a `NodeState` execution engine.

## Execution Semantics (normative)

These rules are pinned by tests in `test_proclex_core.py`.

- **Accumulation.** `wait`, `cyk`, `vec` (numeric targets) and `mora`, `kael` (counters) add their data slot (default `1`); `-neg` subtracts. Every value saturates in `[0, 65535]`.
- **`rpt Dn`** repeats the *previous numeric step* `n` more times (default `1`; `rpt D0` is a no-op; `rpt -neg` repeats the inverse). `wait D2 rpt D3` → `+2`, then `+2` three more times = `+8`. `<` / `>` clamp at the point where they appear; `rpt` does not re-apply them.
- **Branches.** A branch is selected when its condition *and* trailing guard pass. A failed guard stops the whole `IF/ELIF/ELSE` chain (no fall-through to `ELSE`). A selected branch owns the chain even if a halt gates its actions.
- **Halt.** `kish` halts the node immediately and gates every later item, including later clauses of the same directive (so `kish & clr` cannot undo its own halt). The only item that passes a halt is `kish -neg`. If a node *starts* a branch halted and that branch contains `kish -neg`, the unhalt is applied first, so `&` order does not matter (`kish -neg & mora` ≡ `mora & kish -neg`). While halted, `rst`, `clr`, and everything else are gated; `NodeState.last_gated` reports it.
- **Role-dependent tokens.** `tx`, `rx`, `sig` are conditions when more condition/action tokens follow and actions when they end the branch/clause: `f sig tx mora` means *if sig and tx then mora*; `f sig tx` means *if sig then tx*.
- **Two different "all".** The `all` token sets directive scope; `FLAG_BROADCAST` (`dst_node_id = 0xFFFF`) controls who may receive the packet. A unicast packet carrying `all` is legal.

## Security & Wire Notes

- **Authenticated, not encrypted.** The MAC covers integrity and origin only; tokens travel in plaintext unless the transport encrypts them.
- **64-bit truncated HMAC tag.** Fine for low-rate radio links; rotate keys and watch rejection counts on faster links.
- **Source binding is mandatory.** `allowed_src_by_key_id` is a required keyword on every v2 pack/unpack. Give each operator their own `key_id` so one key holder cannot impersonate another.
- **Token ACLs are opt-in and per token.** `allowed_tokens_by_key_id` restricts what each `key_id` may send. It works on tokens, not meanings: forbidding "unhalt" means forbidding `-neg` for that key. Omitting the map allows everything.
- **Keys.** At least 16 bytes (`MIN_KEY_BYTES`); derive from passphrases with `derive_key_from_passphrase` (PBKDF2-HMAC-SHA256).
- **Replay protection.** `ReplayTracker` keeps a 64-packet sliding window per `(kind, key_id, src_node_id)`, with `cmd` and `ack` streams independent. The tracker is checked only after the MAC verifies, so strangers cannot burn counters. It is functional: `unpack_*` returns the next tracker, and the caller must keep it.
- **Persist, then execute.** Use `execute_with_persisted_tracker` so a crash between receive and execute cannot replay a command after reboot. If persisting fails, nothing executes.
- **Counters only move forward.** `resync_stream` is a local operator action (not a wire message) that skips a stream *forward* and marks everything at or below the new counter as consumed. It refuses to move backwards, because a rewind would re-open every packet an eavesdropper already captured. A sender that lost its counter should be given a new `key_id`, not rewound.
- **Snapshots are versioned.** `ReplayTracker.to_dict()` writes `"version": 2`; `from_dict` validates every field (kind, id ranges, bitmap width, duplicates). Pre-1.3.0 snapshots are refused unless `allow_legacy=True`, which loads every entry as a `cmd` stream.
- **Wire v1 is deprecated.** `pack_envelope` / `unpack_envelope` in `proclex_core.py` emit `DeprecationWarning`: replay checking is optional and stateless, and there is no source binding or key check. Use `proclex_envelope_v2`.

## 5-Bit Lexicon (Codes 0–31)

| Code | Token | Role / Notes |
| :--- | :--- | :--- |
| 0 | `res0` | Reserved |
| 1 | `f` | Conditional / trailing guard marker |
| 2 | `l` | Else / elif branch separator |
| 3 | `&` | Parallel action clause separator |
| 4 | `-neg` | Negation modifier |
| 5 | `rpt` | Repeat modifier (requires preceding numeric target: `wait`, `cyk`, or `vec`) |
| 6 | `D0` | Data slot 0 |
| 7 | `D1` | Data slot 1 |
| 8 | `D2` | Data slot 2 |
| 9 | `D3` | Data slot 3 |
| 10 | `D4` | Data slot 4 |
| 11 | `<` | Less-than comparison / upper clamp |
| 12 | `>` | Greater-than comparison / lower clamp |
| 13 | `self` | Self scope flag / condition |
| 14 | `all` | All scope flag / condition (independent of `FLAG_BROADCAST`) |
| 15 | `tx` | Transmit flag / condition (role depends on context) |
| 16 | `rx` | Receive flag / condition (role depends on context) |
| 17 | `sig` | Signal flag / condition (role depends on context) |
| 18 | `vec` | Vector numeric metric / action |
| 19 | `mora` | `mora` counter action |
| 20 | `kish` | Halt (`halted`) action |
| 21 | `rst` | Reset (`rst -neg` snapshots baseline, `rst` resets defaults) |
| 22 | `clr` | Clear (`clr -neg` restores baseline, `clr D0..D4` clears slot) |
| 23 | `kael` | `kael` counter action |
| 24 | `wait` | Wait numeric metric / action / condition |
| 25 | `cyk` | Cycle numeric metric / action / condition |
| 26 | `green` | Healthy predicate condition |
| 27 | `red` | Alert/red predicate condition |
| 28 | `res28` | Reserved |
| 29 | `res29` | Reserved |
| 30 | `res30` | Reserved |
| 31 | `res31` | Reserved |

## Files

- `proclex_core.py` — 5-bit packer/unpacker, grammar compiler, fail-closed `TOKEN_RULES` validator, deprecated wire-v1 envelope.
- `proclex_envelope_v2.py` — key strength and PBKDF2 helper, mandatory source binding, token ACLs, domain-separated sliding-window `ReplayTracker` (forward-only `resync_stream`, versioned validated snapshots), ACK framing.
- `proclex_engine.py` — `NodeState` execution engine (semantics above) and persist-then-execute helper.
- `test_proclex_core.py` — 50+ unit and seeded property tests (`python3 -m unittest`).
- `tools/diff_js_py.py` — differential test of the validator embedded in `proclex.html` against `proclex_core.py` (needs `node`; run from the project root).
- `proclex.html` — interactive browser compiler, wire inspector, and lexicon reference.

## Changelog

### 1.3.0 (breaking: semantics and snapshot format)

- **Changed:** `rpt Dn` now repeats the previous step `n` more times (was: step and count both `n`, so `wait D2 rpt D3` gave 11; now 8).
- **Changed:** all counters saturate at 65535.
- **Changed:** unhalting is order-independent for a node that starts halted.
- **Changed:** `resync_stream` is forward-only and consumes the whole window below the new counter.
- **Changed:** replay snapshots carry `"version": 2` and a stream `kind`; legacy snapshots need `allow_legacy=True`; `from_dict` validates strictly.
- **Deprecated:** wire-v1 `pack_envelope` / `unpack_envelope`.
- **Added:** `NodeState.last_gated`, `tools/diff_js_py.py`, and restored coverage (frame corruption, 255-token size, v2 bit-flip, replay reordering, persistence, engine semantics, seeded property checks).
