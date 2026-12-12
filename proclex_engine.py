"""NodeState execution engine for proclex v1.3.0 directives.

Execution semantics (normative; see README "Execution Semantics"):

* Numeric targets (`wait`, `cyk`, `vec`) and counters (`mora`, `kael`) ACCUMULATE:
  `X Dn` adds n (default 1); `X Dn -neg` subtracts n. Every value saturates in
  [0, COUNTER_MAX], so a remote operator can never grow a counter without bound.
* `rpt Dn` repeats the PREVIOUS numeric step n more times (default 1; `rpt D0` is a
  no-op; `rpt -neg` repeats the inverse of the previous step). The repeat is not
  re-clamped: `<` / `>` clamp at the point where they appear.
* A branch is selected when its condition AND trailing guard pass. A failed guard
  stops the whole IF/ELIF/ELSE chain (no fall-through to ELSE).
* Halting (`kish`) takes effect immediately and gates every later item, including later
  clauses of the same directive (so `kish & clr` cannot undo its own halt). The only item
  that passes a halt is `kish -neg`. If a node STARTS a branch halted and that branch
  contains `kish -neg`, the unhalt is applied first, so `&` order never matters there.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from proclex_core import (
    ClauseItem,
    CompiledBranch,
    ProclexError,
    compile_directive,
)
from proclex_envelope_v2 import ReplayTracker

METRIC_CONDITIONS = frozenset({"wait", "cyk"})
NUMERIC_TARGETS = frozenset({"wait", "cyk", "vec"})
COUNTER_MAX = 0xFFFF


def _sat(value: int) -> int:
    """Saturate into [0, COUNTER_MAX]."""
    return max(0, min(COUNTER_MAX, value))


@dataclass
class NodeState:
    """Mutable execution state for a proclex node."""

    node_id: int = 0x1001
    health: str = "green"  # "green" or "red"
    rx_active: bool = False
    tx_active: bool = False
    sig_active: bool = False
    scope_all: bool = False
    scope_self: bool = True
    wait_val: int = 0
    cyk_val: int = 0
    vec_val: int = 0
    mora_count: int = 0
    kael_count: int = 0
    last_action: Optional[str] = None
    halted: bool = False
    last_gated: bool = False  # True when the last directive selected a branch that a halt gated off
    _baseline: Optional[Dict[str, object]] = field(default=None, repr=False)

    def snapshot_baseline(self) -> None:
        self._baseline = {
            "health": self.health,
            "rx_active": self.rx_active,
            "tx_active": self.tx_active,
            "sig_active": self.sig_active,
            "scope_all": self.scope_all,
            "scope_self": self.scope_self,
            "wait_val": self.wait_val,
            "cyk_val": self.cyk_val,
            "vec_val": self.vec_val,
            "mora_count": self.mora_count,
            "kael_count": self.kael_count,
            "last_action": self.last_action,
            "halted": self.halted,
        }

    def restore_baseline(self) -> None:
        if self._baseline is None:
            return
        for k, v in self._baseline.items():
            setattr(self, k, v)

    def reset_defaults(self) -> None:
        self.health = "green"
        self.rx_active = False
        self.tx_active = False
        self.sig_active = False
        self.scope_all = False
        self.scope_self = True
        self.wait_val = 0
        self.cyk_val = 0
        self.vec_val = 0
        self.mora_count = 0
        self.kael_count = 0
        self.last_action = None
        self.halted = False

    def clear_state(self, slot: Optional[int] = None, neg: bool = False) -> None:
        if neg:
            self.restore_baseline()
            self.last_action = "clr(-neg)"
            return
        if slot is None:
            self.reset_defaults()
            self.last_action = "clr"
            return
        if slot == 0:
            self.wait_val = 0
        elif slot == 1:
            self.cyk_val = 0
        elif slot == 2:
            self.vec_val = 0
        elif slot == 3:
            self.mora_count = 0
        elif slot == 4:
            self.kael_count = 0
        self.last_action = f"clr(={slot})"


@dataclass
class _ClauseCtx:
    """Per-clause scratch state: which metric `rpt`/clamps refer to, and the last signed step."""

    active_numeric: Optional[str] = None
    last_delta: int = 0


def _get_metric(state: NodeState, name: str) -> int:
    if name == "wait":
        return state.wait_val
    if name == "cyk":
        return state.cyk_val
    if name == "vec":
        return state.vec_val
    raise ProclexError(f"exec: unknown metric {name!r}")


def _set_metric(state: NodeState, name: str, val: int) -> None:
    val = _sat(val)
    if name == "wait":
        state.wait_val = val
    elif name == "cyk":
        state.cyk_val = val
    elif name == "vec":
        state.vec_val = val
    else:
        raise ProclexError(f"exec: unknown metric {name!r}")


def _eval_predicate(state: NodeState, item: ClauseItem) -> bool:
    tok = item.token
    val: bool
    if tok == "green":
        val = state.health == "green"
    elif tok == "red":
        val = state.health == "red"
    elif tok == "rx":
        val = state.rx_active
    elif tok == "tx":
        val = state.tx_active
    elif tok == "sig":
        val = state.sig_active
    elif tok == "all":
        val = state.scope_all
    elif tok == "self":
        val = state.scope_self
    else:
        raise ProclexError(f"exec: unsupported predicate {tok!r}")
    return (not val) if item.neg else val


def _eval_condition_list(state: NodeState, items: Optional[Sequence[ClauseItem]]) -> bool:
    if not items:
        return True
    i = 0
    while i < len(items):
        item = items[i]
        if item.token in METRIC_CONDITIONS:
            if i + 1 >= len(items):
                raise ProclexError(f"exec: incomplete metric condition on {item.token!r}")
            cmp_item = items[i + 1]
            if cmp_item.data is None:
                raise ProclexError(f"exec: missing comparison bound on {cmp_item.token!r}")
            lhs = _get_metric(state, item.token)
            rhs = cmp_item.data
            matched = (lhs < rhs) if cmp_item.token == "<" else (lhs > rhs)
            if item.neg or cmp_item.neg:
                matched = not matched
            if not matched:
                return False
            i += 2
            continue
        if not _eval_predicate(state, item):
            return False
        i += 1
    return True


def _apply_single_step(state: NodeState, item: ClauseItem, ctx: _ClauseCtx) -> None:
    tok = item.token
    d = item.data if item.data is not None else 1

    if tok in NUMERIC_TARGETS:
        delta = -d if item.neg else d
        _set_metric(state, tok, _get_metric(state, tok) + delta)
        ctx.active_numeric = tok
        ctx.last_delta = delta
        state.last_action = f"{tok}(neg={item.neg}, d={d})"
        return

    if tok == "rpt":
        if ctx.active_numeric is None:
            raise ProclexError("exec: rpt without active numeric target")
        delta = -ctx.last_delta if item.neg else ctx.last_delta
        _set_metric(state, ctx.active_numeric, _get_metric(state, ctx.active_numeric) + delta * d)
        state.last_action = f"rpt({ctx.active_numeric}, n={d}, neg={item.neg})"
        return

    if tok == "<" or tok == ">":
        if ctx.active_numeric is None or item.data is None:
            raise ProclexError(f"exec: bound operator {tok!r} missing active numeric target")
        cur = _get_metric(state, ctx.active_numeric)
        if tok == "<" and cur > item.data:
            _set_metric(state, ctx.active_numeric, item.data)
        elif tok == ">" and cur < item.data:
            _set_metric(state, ctx.active_numeric, item.data)
        state.last_action = f"{tok}(={item.data})"
        return

    if tok == "rst":
        if item.neg:
            state.snapshot_baseline()
            state.last_action = "rst(-neg)"
        else:
            state.reset_defaults()
            state.last_action = "rst"
        return

    if tok == "clr":
        state.clear_state(slot=item.data, neg=item.neg)
        return

    if tok == "mora":
        state.mora_count = _sat(state.mora_count + (-d if item.neg else d))
        state.last_action = f"mora(neg={item.neg}, d={d})"
        return

    if tok == "kael":
        state.kael_count = _sat(state.kael_count + (-d if item.neg else d))
        state.last_action = f"kael(neg={item.neg}, d={d})"
        return

    if tok == "kish":
        state.halted = not item.neg
        state.last_action = f"kish(neg={item.neg})"
        return

    if tok == "rx":
        state.rx_active = not item.neg
        state.last_action = f"rx(neg={item.neg})"
        return

    if tok == "tx":
        state.tx_active = not item.neg
        state.last_action = f"tx(neg={item.neg})"
        return

    if tok == "sig":
        state.sig_active = not item.neg
        state.last_action = f"sig(neg={item.neg})"
        return

    if tok == "all":
        state.scope_all = not item.neg
        state.last_action = f"all(neg={item.neg})"
        return

    if tok == "self":
        state.scope_self = not item.neg
        state.last_action = f"self(neg={item.neg})"
        return

    raise ProclexError(f"exec: unhandled action token {tok!r}")


def _branch_unhalts(branch: CompiledBranch) -> bool:
    return any(item.token == "kish" and item.neg for clause in branch.clauses for item in clause)


def execute_branch(state: NodeState, branch: CompiledBranch) -> Tuple[bool, bool]:
    """Run one branch. Returns (selected, guard_failed).

    `selected` means condition and guard passed (the branch owns the chain), even when a
    halt gated some or all of its items; `state.last_gated` records that case.
    """
    if not _eval_condition_list(state, branch.cond_items):
        return False, False
    if not _eval_condition_list(state, branch.guard_items):
        # A failed guard blocks this branch and prevents fall-through to ELSE.
        return False, True
    if state.halted and _branch_unhalts(branch):
        # Order-independent unhalt: lift the halt before any clause runs.
        state.halted = False
        state.last_action = "kish(neg=True)"
    for clause in branch.clauses:
        ctx = _ClauseCtx()
        for item in clause:
            if state.halted and not (item.token == "kish" and item.neg):
                state.last_gated = True  # halt gates everything except an unhalt
                continue
            _apply_single_step(state, item, ctx)
    return True, False


def execute_directive(state: NodeState, tokens: Sequence[str]) -> List[str]:
    branches = compile_directive(tokens)
    state.last_gated = False
    executed_kinds: List[str] = []
    blocked_by_guard = False
    for branch in branches:
        if branch.kind in ("IF", "ELIF"):
            selected, guard_failed = execute_branch(state, branch)
            if guard_failed:
                blocked_by_guard = True
                break
            if selected:
                executed_kinds.append(branch.kind)
                break
        elif branch.kind == "ELSE":
            if not executed_kinds and not blocked_by_guard:
                selected, _ = execute_branch(state, branch)
                if selected:
                    executed_kinds.append("ELSE")
    return executed_kinds


def execute_with_persisted_tracker(
    state: NodeState,
    tokens: Sequence[str],
    next_tracker: ReplayTracker,
    persist_tracker_fn: Callable[[dict], None],
) -> List[str]:
    """Persist advanced replay state to nonvolatile storage BEFORE executing tokens.

    If persisting raises, nothing is executed (fail closed).
    """
    persist_tracker_fn(next_tracker.to_dict())
    return execute_directive(state, tokens)
