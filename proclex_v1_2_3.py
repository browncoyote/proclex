from dataclasses import dataclass, field
import math

LEXICON: dict[int, str] = {
    0: "res0",
    1: "f",
    2: "l",
    3: "&",
    4: "-neg",
    5: "rpt",
    6: "D0",
    7: "D1",
    8: "D2",
    9: "D3",
    10: "D4",
    11: "<",
    12: ">",
    13: "self",
    14: "all",
    15: "tx",
    16: "rx",
    17: "sig",
    18: "vec",
    19: "mora",
    20: "kish",
    21: "rst",
    22: "clr",
    23: "kael",
    24: "wait",
    25: "cyk",
    26: "green",
    27: "red",
    28: "res28",
    29: "res29",
    30: "res30",
    31: "res31",
}

TOKEN_TO_CODE: dict[str, int] = {v: k for k, v in LEXICON.items()}
DATA_SLOTS: dict[str, int] = {f"D{i}": i for i in range(5)}
CONTROL_TOKENS: set[str] = {"f", "l", "&", "-neg"}
SCOPE_TOKENS: set[str] = {"self", "all"}
PURE_ACTION_VERBS: set[str] = {"mora", "kish", "clr", "kael", "wait", "cyk", "vec", "rpt"}
DUAL_ROLE_TOKENS: set[str] = {"rx", "tx", "sig"}
BODY_START_VERBS: set[str] = PURE_ACTION_VERBS | DUAL_ROLE_TOKENS
CONDITION_ONLY_TOKENS: set[str] = {"green", "red"}
COMPARISON_TOKENS: set[str] = {"<", ">"}
KNOWN_TRUE_CONDITIONS: set[str] = CONDITION_ONLY_TOKENS | DUAL_ROLE_TOKENS | SCOPE_TOKENS
RESERVED_TOKENS: set[str] = {"res0", "res28", "res29", "res30", "res31"}
NUMERIC_CAPABLE_TOKENS: set[str] = {"wait", "cyk", "kael", "vec"}
METRIC_CONDITION_TOKENS: set[str] = {"wait", "cyk"}


class ProclexError(ValueError):
    """Raised when a directive violates proclex grammar or framing rules."""


def pack_frame(tokens: list[str]) -> bytes:
    """Validate and encode tokens as [1-byte token_count][MSB-first 5-bit stream]."""
    validate_tokens(tokens)
    codes = [TOKEN_TO_CODE[t] for t in tokens]
    if len(codes) > 255:
        raise ProclexError("malform: directive exceeds 255 tokens")

    acc = 0
    bits = 0
    payload = bytearray()

    for code in codes:
        acc = (acc << 5) | (code & 0x1F)
        bits += 5
        while bits >= 8:
            bits -= 8
            payload.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1 if bits else 0

    if bits > 0:
        payload.append((acc << (8 - bits)) & 0xFF)

    return bytes([len(codes)]) + bytes(payload)


def unpack_frame(frame: bytes) -> list[str]:
    """Unpack a proclex frame requiring exact byte length and zero padding bits."""
    if not frame:
        raise ProclexError("malform: empty frame")

    count = frame[0]
    needed_bytes = math.ceil((count * 5) / 8)
    raw = frame[1:]
    if len(raw) != needed_bytes:
        raise ProclexError(
            f"malform: frame length mismatch (need {needed_bytes} payload bytes, got {len(raw)})"
        )

    acc = 0
    bits = 0
    codes: list[int] = []

    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5 and len(codes) < count:
            bits -= 5
            codes.append((acc >> bits) & 0x1F)
            acc &= (1 << bits) - 1 if bits else 0

    if bits > 0:
        pad_mask = (1 << bits) - 1
        if (acc & pad_mask) != 0:
            raise ProclexError("malform: non-zero padding bits in frame")

    tokens = [LEXICON[c] for c in codes]
    validate_tokens(tokens)
    return tokens


def validate_tokens(tokens: list[str]) -> None:
    """Enforce token adjacency, reserved-token, and structural invariants."""
    if not tokens:
        raise ProclexError("malform: empty directive")

    for t in tokens:
        if t not in TOKEN_TO_CODE:
            raise ProclexError(f"malform: unknown token {t!r}")
        if t in RESERVED_TOKENS:
            raise ProclexError(f"malform: {t!r} is reserved")

    if tokens[0] == "-neg":
        raise ProclexError("malform: leading -neg has no preceding token")

    if tokens[0] in DATA_SLOTS:
        raise ProclexError(f"malform: leading data slot {tokens[0]} has no preceding token")

    for i in range(len(tokens) - 1):
        if tokens[i] == "-neg" and tokens[i + 1] == "-neg":
            raise ProclexError("malform: double negation (-neg -neg)")
        if tokens[i] in COMPARISON_TOKENS and tokens[i + 1] in COMPARISON_TOKENS:
            raise ProclexError(f"malform: consecutive comparison operators {tokens[i]!r} {tokens[i+1]!r}")

    for i, t in enumerate(tokens):
        if t in DATA_SLOTS and tokens[i - 1] in ({"f", "l", "&"} | set(DATA_SLOTS)):
            raise ProclexError(f"malform: data slot {t} cannot follow {tokens[i - 1]!r}")


def _validate_condition_tokens(cond: list[str], label: str = "condition") -> None:
    """Reject illegal operators or non-predicate tokens inside a condition block."""
    if not cond:
        raise ProclexError(f"malform: empty {label}")
    if "&" in cond or "l" in cond or "f" in cond:
        raise ProclexError(f"malform: branching/parallel operator not allowed inside {label}")
    for tok in cond:
        if tok in DATA_SLOTS or tok == "-neg" or tok in COMPARISON_TOKENS:
            continue
        if tok not in KNOWN_TRUE_CONDITIONS and tok not in NUMERIC_CAPABLE_TOKENS:
            raise ProclexError(f"malform: token {tok!r} is not valid in {label}")


def _should_start_body(tok: str, current_cond: list[str], remaining: list[str]) -> bool:
    """Explicitly determine when `tok` transitions from condition predicates into the action body."""
    if tok in METRIC_CONDITION_TOKENS:
        if len(remaining) > 1 and remaining[1] in COMPARISON_TOKENS:
            return False
        return True

    if tok in PURE_ACTION_VERBS:
        return True

    if tok in (DUAL_ROLE_TOKENS | SCOPE_TOKENS):
        if not current_cond:
            return False
        for nxt in remaining[1:]:
            if nxt == "l":
                break
            if nxt == "&":
                return True
            if nxt in (PURE_ACTION_VERBS | DUAL_ROLE_TOKENS | SCOPE_TOKENS):
                return False
        return True

    return False


def _split_branches(tokens: list[str]) -> list[tuple[list[str] | None, list[str]]]:
    """Split top-level 'f' (if), 'l f' (elseif), and 'l' (else) branches."""
    if tokens[0] != "f":
        if "l" in tokens:
            raise ProclexError("malform: 'l' without leading 'f'")
        return [(None, tokens)]

    branches: list[tuple[list[str] | None, list[str]]] = []
    i = 1
    current_cond: list[str] | None = []
    current_body: list[str] = []
    in_cond = True
    seen_else = False

    while i < len(tokens):
        tok = tokens[i]
        if tok == "l":
            if seen_else:
                raise ProclexError("malform: duplicate 'l' else branch")
            if in_cond:
                _validate_condition_tokens(current_cond or [], "condition before 'l'")
            elif not current_body:
                raise ProclexError("malform: empty body before 'l'")
            branches.append((current_cond, current_body))
            current_body = []

            if i + 1 < len(tokens) and tokens[i + 1] == "f":
                current_cond = []
                in_cond = True
                i += 2
                continue

            seen_else = True
            current_cond = None
            in_cond = False
            i += 1
            continue

        if in_cond and _should_start_body(tok, current_cond or [], tokens[i:]):
            if not current_cond:
                raise ProclexError(f"malform: missing condition before {tok!r}")
            _validate_condition_tokens(current_cond, "branch condition")
            in_cond = False

        if in_cond:
            assert current_cond is not None
            current_cond.append(tok)
        else:
            current_body.append(tok)
        i += 1

    if in_cond:
        raise ProclexError(f"malform: conditional branch missing action body after {current_cond!r}")
    if not current_body:
        raise ProclexError("malform: empty action body in conditional branch")

    branches.append((current_cond, current_body))
    return branches


def _extract_trailing_guard(body: list[str]) -> tuple[list[str], list[str] | None]:
    """Extract trailing 'f <cond>' guard within a single branch body before '&' split."""
    for idx in range(len(body) - 1, -1, -1):
        if body[idx] == "f":
            if idx == 0:
                raise ProclexError("malform: trailing 'f' has no preceding action")
            action_part = body[:idx]
            cond_part = body[idx + 1 :]
            _validate_condition_tokens(cond_part, "trailing guard condition")
            return action_part, cond_part
    return body, None


def _split_parallel(action_body: list[str]) -> list[list[str]]:
    """Split parallel clauses on '&', rejecting empty clauses."""
    clauses: list[list[str]] = [[]]
    for t in action_body:
        if t == "&":
            if not clauses[-1]:
                raise ProclexError("malform: empty clause before '&'")
            clauses.append([])
        else:
            clauses[-1].append(t)
    if not clauses[-1]:
        raise ProclexError("malform: trailing '&' with empty clause")
    return clauses


def _parse_clause_items(clause: list[str]) -> list[dict]:
    """Bind postfix '-neg' and 'D0..D4' independently to the preceding base token."""
    items: list[dict] = []
    for tok in clause:
        if tok == "-neg":
            if not items:
                raise ProclexError("malform: leading -neg has no preceding token")
            last = items[-1]
            if last["neg"]:
                raise ProclexError(f"malform: duplicate -neg on {last['token']!r}")
            last["neg"] = True
        elif tok in DATA_SLOTS:
            if not items:
                raise ProclexError(f"malform: data slot {tok} has no preceding token")
            last = items[-1]
            if last["data"] is not None:
                raise ProclexError(f"malform: duplicate data slot on {last['token']!r}")
            last["data"] = DATA_SLOTS[tok]
        else:
            items.append({"token": tok, "neg": False, "data": None})
    return items


def compile_directive(tokens: list[str]) -> list[dict]:
    """Validate and compile the entire directive upfront before execution."""
    validate_tokens(tokens)
    compiled_branches: list[dict] = []

    for idx, (cond, body) in enumerate(_split_branches(tokens)):
        cond_items = _parse_clause_items(cond) if cond is not None else None
        action_body, trailing_cond = _extract_trailing_guard(body)
        guard_items = _parse_clause_items(trailing_cond) if trailing_cond is not None else None
        clauses = [_parse_clause_items(c) for c in _split_parallel(action_body)]
        compiled_branches.append(
            {
                "kind": "if" if (cond is not None and idx == 0) else ("elif" if cond is not None else "else"),
                "cond_items": cond_items,
                "guard_items": guard_items,
                "clauses": clauses,
            }
        )

    return compiled_branches


def _fmt_item(item: dict) -> str:
    parts = [item["token"]]
    if item["neg"]:
        parts.append("NOT")
    if item["data"] is not None:
        parts.append(f"={item['data']}")
    return "".join(parts) if len(parts) == 1 else f"{parts[0]}({' '.join(parts[1:])})"


def format_directive(tokens: list[str]) -> str:
    """Render a compiled directive in readable structured pseudocode."""
    compiled = compile_directive(tokens)
    rendered_branches: list[str] = []
    for b in compiled:
        cond_str = " AND ".join(_fmt_item(x) for x in b["cond_items"]) if b["cond_items"] is not None else None
        clauses_str = " & ".join(" ".join(_fmt_item(x) for x in c) for c in b["clauses"])
        guard_str = f" UNLESS/GUARD ({' AND '.join(_fmt_item(x) for x in b['guard_items'])})" if b["guard_items"] is not None else ""
        if b["kind"] == "if":
            rendered_branches.append(f"IF ({cond_str}) -> [{clauses_str}]{guard_str}")
        elif b["kind"] == "elif":
            rendered_branches.append(f"ELIF ({cond_str}) -> [{clauses_str}]{guard_str}")
        else:
            rendered_branches.append(f"ELSE -> [{clauses_str}]{guard_str}")
    return " ; ".join(rendered_branches)


@dataclass
class NodeState:
    health: str = "green"
    rx_active: bool = False
    tx_active: bool = False
    cloaked: bool = False
    monitoring: bool = False
    signal_active: bool = False
    session_active: bool = True
    scope: str = "self"
    broadcast_count: int = 0
    baseline_health: str = "green"
    baseline_scope: str = "self"
    repeat_count: int = 0
    waiting_cycles: int | None = None
    cycling_count: int | None = None
    vector: list[int] = field(default_factory=lambda: [0, 0])
    last_data: dict[str, int | None] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)

    def _metric_value(self, metric_tok: str) -> int | None:
        if metric_tok == "wait":
            return self.waiting_cycles
        if metric_tok == "cyk":
            return self.cycling_count
        if metric_tok == "kael":
            return 3 if self.health == "red" else 1
        return None

    def eval_items(self, items: list[dict] | None) -> bool:
        """Evaluate condition items (logical AND); fail closed on unimplemented tokens."""
        if items is None:
            return True

        i = 0
        while i < len(items):
            item = items[i]
            tok = item["token"]
            neg = item["neg"]

            if (
                i + 1 < len(items)
                and items[i + 1]["token"] in COMPARISON_TOKENS
                and self._metric_value(tok) is not None
            ):
                cmp_item = items[i + 1]
                op = cmp_item["token"]
                lhs = self._metric_value(tok)
                rhs = cmp_item["data"] if cmp_item["data"] is not None else 0
                if lhs is None:
                    val = False
                elif op == "<":
                    val = lhs < rhs
                else:
                    val = lhs > rhs
                effective = (not val) if (neg or cmp_item["neg"]) else val
                if not effective:
                    return False
                i += 2
                continue

            if tok in COMPARISON_TOKENS:
                return False

            if tok not in KNOWN_TRUE_CONDITIONS:
                val = False
            elif tok == "red":
                val = self.health == "red"
            elif tok == "green":
                val = self.health == "green"
            elif tok == "rx":
                val = self.rx_active
            elif tok == "tx":
                val = self.tx_active
            elif tok == "sig":
                val = self.signal_active
            elif tok == "self":
                val = self.scope == "self"
            elif tok == "all":
                val = self.scope == "all"
            else:
                val = False

            effective = (not val) if neg else val
            if not effective:
                return False
            i += 1

        return True

    def _apply_scope_effect(self, tok: str, neg: bool, data: int | None) -> None:
        """Apply scope transition and record fleet/broadcast propagation when in 'all' scope."""
        if tok == "self":
            self.scope = "all" if neg else "self"
        elif tok == "all":
            self.scope = "self" if neg else "all"

        if self.scope == "all":
            self.broadcast_count += 1 if data is None else data
            self.log.append(f"scope=all -> broadcast_count={self.broadcast_count}")

    def apply_items(self, items: list[dict]) -> None:
        """Execute compiled clause items evenly across '-neg' and 'data'."""
        last_numeric_field: str | None = None
        for item in items:
            tok = item["token"]
            neg = item["neg"]
            data = item["data"]
            self.last_data[tok] = data

            if tok in SCOPE_TOKENS:
                self._apply_scope_effect(tok, neg, data)
                self.log.append(f"{tok}(neg={neg}, data={data}) -> scope={self.scope}")
            elif tok == "clr":
                self.cloaked = bool(neg)
                self.log.append(f"clr(neg={neg}, data={data}) -> cloaked={self.cloaked}")
            elif tok == "rst":
                if neg:
                    self.baseline_health = self.health
                    self.baseline_scope = self.scope
                    self.log.append(f"rst(neg=True, data={data}) -> baseline saved (health={self.baseline_health}, scope={self.baseline_scope})")
                else:
                    self.health = self.baseline_health
                    self.scope = self.baseline_scope
                    self.rx_active = False
                    self.tx_active = False
                    self.cloaked = False
                    self.monitoring = False
                    self.signal_active = False
                    self.session_active = True
                    self.repeat_count = 0 if data is None else data
                    self.waiting_cycles = data
                    self.cycling_count = data
                    self.log.append(f"rst(neg=False, data={data}) -> restored baseline")
            elif tok == "kish":
                self.session_active = bool(neg)
                if not neg:
                    self.rx_active = False
                    self.tx_active = False
                    self.monitoring = False
                    self.waiting_cycles = 0
                    self.cycling_count = 0
                self.log.append(f"kish(neg={neg}, data={data}) -> session_active={self.session_active}")
            elif tok == "mora":
                self.monitoring = not neg
                self.log.append(f"mora(neg={neg}, data={data}) -> monitoring={self.monitoring}")
            elif tok == "sig":
                self.signal_active = not neg
                self.log.append(f"sig(neg={neg}, data={data}) -> signal_active={self.signal_active}")
            elif tok == "vec":
                mag = 0 if neg else (data if data is not None else 1)
                self.vector = [mag, self.cycling_count if self.cycling_count is not None else 0]
                self.log.append(f"vec(neg={neg}, data={data}) -> vector={self.vector}")
            elif tok == "wait":
                self.waiting_cycles = 0 if neg else (data if data is not None else 1)
                self.log.append(f"wait(neg={neg}, data={data}) -> wait={self.waiting_cycles}")
            elif tok == "cyk":
                self.cycling_count = 0 if neg else (data if data is not None else 1)
                self.log.append(f"cyk(neg={neg}, data={data}) -> cyk={self.cycling_count}")
            elif tok == "rpt":
                reps = 0 if neg else (data if data is not None else 1)
                self.repeat_count = reps
                if last_numeric_field == "waiting_cycles" and self.waiting_cycles is not None:
                    self.waiting_cycles += reps
                    self.log.append(f"rpt(neg={neg}, reps={reps}) -> repeat_count={self.repeat_count}, wait={self.waiting_cycles}")
                elif last_numeric_field == "cycling_count" and self.cycling_count is not None:
                    self.cycling_count += reps
                    self.log.append(f"rpt(neg={neg}, reps={reps}) -> repeat_count={self.repeat_count}, cyk={self.cycling_count}")
                else:
                    self.log.append(f"rpt(neg={neg}, reps={reps}) -> repeat_count={self.repeat_count}")
            elif tok == "tx":
                self.tx_active = not neg
                self.log.append(f"tx(neg={neg}, data={data}) -> tx={self.tx_active}")
            elif tok == "rx":
                self.rx_active = not neg
                self.log.append(f"rx(neg={neg}, data={data}) -> rx={self.rx_active}")
            elif tok == "kael":
                if data is not None:
                    base_red = data >= 3
                    effective_red = (not base_red) if neg else base_red
                    self.health = "red" if effective_red else "green"
                else:
                    self.health = "green" if neg else "red"
                self.log.append(f"kael(neg={neg}, data={data}) -> health={self.health}")
            elif tok in COMPARISON_TOKENS:
                bound = data if data is not None else 0
                if neg:
                    bound = -bound
                if last_numeric_field == "waiting_cycles" and self.waiting_cycles is not None:
                    self.waiting_cycles = min(self.waiting_cycles, bound) if tok == "<" else max(self.waiting_cycles, bound)
                    self.log.append(f"{tok}(neg={neg}, bound={bound}) -> wait={self.waiting_cycles}")
                elif last_numeric_field == "cycling_count" and self.cycling_count is not None:
                    self.cycling_count = min(self.cycling_count, bound) if tok == "<" else max(self.cycling_count, bound)
                    self.log.append(f"{tok}(neg={neg}, bound={bound}) -> cyk={self.cycling_count}")
                else:
                    self.log.append(f"{tok}(neg={neg}, bound={bound}) -> ignored (no prior numeric state)")

            if self.scope == "all" and tok not in SCOPE_TOKENS:
                self.broadcast_count += 1

            if tok == "wait":
                last_numeric_field = "waiting_cycles"
            elif tok == "cyk":
                last_numeric_field = "cycling_count"
            elif tok not in COMPARISON_TOKENS:
                last_numeric_field = None

    def execute_compiled(self, compiled: list[dict]) -> None:
        """Execute a pre-compiled directive atomically without re-parsing."""
        for branch in compiled:
            cond_items = branch["cond_items"]
            if self.eval_items(cond_items):
                if not self.eval_items(branch["guard_items"]):
                    if cond_items is not None:
                        break
                    continue

                for clause_items in branch["clauses"]:
                    self.apply_items(clause_items)

                if cond_items is not None:
                    break

    def execute(self, tokens: list[str]) -> None:
        """Compile full directive first, then execute matching branch."""
        self.execute_compiled(compile_directive(tokens))
