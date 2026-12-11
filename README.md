# proclex (`v1.2.3`)

A compact, bottom-up **32-token (5-bit)** directive grammar, frame encoder/decoder, and state machine designed for fail-closed validation, explicit condition/action boundaries, and human-readable directive inspection.

## Highlights

* **Bottom-Up Control Foundation:** Flow control (`f`, `l`, `&`), polarity inversion (`-neg`), and repetition (`rpt`) sit immediately above `res0` at codes `1`–`5`.
* **Fail-Closed Reserved Slots:** Reserved tokens (`res0`, `res28`–`res31`) raise `ProclexError` during validation rather than acting as silent no-ops.
* **5-Bit MSB-First Wire Framing:** `pack_frame()` and `unpack_frame()` encode token sequences into `[1-byte token_count][5-bit MSB-first stream]` and reject truncated payloads or non-zero padding bits.
* **Symmetric Polarity & Baseline Rollback:** `-neg` uniformly inverts boolean states and bounds, `clr` / `clr -neg` replaces legacy cloaking (`vau`), and `rst` / `rst -neg` supports baseline snapshotting and restoration.
* **Readable Directive Formatting:** `format_directive()` renders validated token lists into structured `IF (...) -> [...] ; ELIF ... ; ELSE ...` representations.

## Complete 32-Token Lexicon (`0`–`31`)

| Code | Token | Category | Behavior / Notes |
| :---: | :--- | :--- | :--- |
| `0` | `res0` | Reserved | Fail-closed reserved slot (`res0`) |
| `1` | `f` | Control | Conditional prefix / trailing guard (`if` / guard condition) |
| `2` | `l` | Control | `else` / `elif` (`l f`) branch separator |
| `3` | `&` | Control | Parallel action clause joiner |
| `4` | `-neg` | Control | Postfix polarity / boolean / bound inverter |
| `5` | `rpt` | Control | Repeat / retry counter (`rpt`); adds cycles to active numeric counter |
| `6` | `D0` | Data Slot | Postfix payload constant `0` |
| `7` | `D1` | Data Slot | Postfix payload constant `1` |
| `8` | `D2` | Data Slot | Postfix payload constant `2` |
| `9` | `D3` | Data Slot | Postfix payload constant `3` |
| `10` | `D4` | Data Slot | Postfix payload constant `4` |
| `11` | `<` | Comparison | Less-than predicate (`<`) or lower-bound clamp on numeric state |
| `12` | `>` | Comparison | Greater-than predicate (`>`) or upper-bound clamp on numeric state |
| `13` | `self` | Scope | Local node target scope (`self`); toggles to `all` under `-neg` |
| `14` | `all` | Scope | All-nodes / broadcast scope (`all`); toggles to `self` under `-neg` |
| `15` | `tx` | Dual-Role | Transmit flag (`tx_active`) condition predicate or action setter |
| `16` | `rx` | Dual-Role | Receive flag (`rx_active`) condition predicate or action setter |
| `17` | `sig` | Dual-Role | Signal flag (`signal_active`) condition predicate or action setter |
| `18` | `vec` | Action / Metric | Sets `[magnitude, cycling_count]` vector (`0` under `-neg`) |
| `19` | `mora` | Action / Metric | Sets `monitoring = True` (`False` under `-neg`) |
| `20` | `kish` | Action / Metric | Terminates session and clears active flags/counters (`-neg` keeps active) |
| `21` | `rst` | Action / Metric | Restores baseline state (`-neg` snapshots current `health` and `scope` as baseline) |
| `22` | `clr` | Action / Metric | Clears cloak (`cloaked = False`; `cloaked = True` under `-neg`, replacing `vau`) |
| `23` | `kael` | Action / Metric | Sets health (`>= 3` -> `red`, else `green`; inverted under `-neg`) |
| `24` | `wait` | Action / Metric / Cond | Sets/resets `waiting_cycles`; condition predicate when followed by `<` or `>` |
| `25` | `cyk` | Action / Metric / Cond | Sets/resets `cycling_count`; condition predicate when followed by `<` or `>` |
| `26` | `green` | Condition | Read-only health predicate: `health == "green"` |
| `27` | `red` | Condition | Read-only health predicate: `health == "red"` |
| `28` | `res28` | Reserved | Fail-closed reserved slot (`res28`) |
| `29` | `res29` | Reserved | Fail-closed reserved slot (`res29`) |
| `30` | `res30` | Reserved | Fail-closed reserved slot (`res30`) |
| `31` | `res31` | Reserved | Fail-closed reserved slot (`res31`) |

## Quick Usage

```python
import proclex_v1_2_3 as p3

tokens = ["f", "sig", "red", "kish", "l", "all", "&", "mora", "D2", "rpt", "D1"]

# Validate & render human-readable structure
print(p3.format_directive(tokens))

# Pack to compact 5-bit frame and unpack back to tokens
frame = p3.pack_frame(tokens)
restored = p3.unpack_frame(frame)
assert restored == tokens

# Execute against a NodeState instance
state = p3.NodeState(health="red", signal_active=True)
state.execute(tokens)
print("session_active:", state.session_active)
```

## Running Tests

```bash
python3 -m unittest discover -v
```

## Repository Contents

* `proclex_v1_2_3.py` — Lexicon definitions, validator, branch/guard/clause compiler, formatter, 5-bit frame codec, and `NodeState` execution engine.
* `test_proclex_v1_2_3.py` — Unit tests covering lexicon integrity, reserved fail-closed behavior, branching/guards, scope/repeat/reset transitions, and wire framing boundaries.
* `README.md` — Architecture overview, full 32-token reference, and usage examples.
