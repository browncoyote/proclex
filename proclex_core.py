"""proclex v1.3.0 core compiler, authenticated/integrity wire frame, and fail-closed validator."""

from __future__ import annotations

import hmac
import hashlib
import struct
import warnings
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


class ProclexError(ValueError):
    """Raised when a proclex directive or wire frame violates grammar, integrity, or token rules."""


LEXICON: Dict[int, str] = {
    0: "res0", 1: "f", 2: "l", 3: "&", 4: "-neg", 5: "rpt",
    6: "D0", 7: "D1", 8: "D2", 9: "D3", 10: "D4",
    11: "<", 12: ">", 13: "self", 14: "all", 15: "tx",
    16: "rx", 17: "sig", 18: "vec", 19: "mora", 20: "kish",
    21: "rst", 22: "clr", 23: "kael", 24: "wait", 25: "cyk",
    26: "green", 27: "red", 28: "res28", 29: "res29", 30: "res30", 31: "res31",
}

TOKEN_TO_CODE: Dict[str, int] = {tok: code for code, tok in LEXICON.items()}
DATA_SLOTS: Dict[str, int] = {"D0": 0, "D1": 1, "D2": 2, "D3": 3, "D4": 4}

SCOPE_TOKENS = frozenset({"self", "all"})
PURE_ACTION_VERBS = frozenset({"mora", "kish", "clr", "kael", "wait", "cyk", "vec", "rpt", "rst"})
DUAL_ROLE_TOKENS = frozenset({"rx", "tx", "sig"})
CONDITION_ONLY_TOKENS = frozenset({"green", "red"})
COMPARISON_TOKENS = frozenset({"<", ">"})
KNOWN_TRUE_CONDITIONS = CONDITION_ONLY_TOKENS | DUAL_ROLE_TOKENS | SCOPE_TOKENS
RESERVED_TOKENS = frozenset({"res0", "res28", "res29", "res30", "res31"})
NUMERIC_CAPABLE_TOKENS = frozenset({"wait", "cyk", "vec"})
METRIC_CONDITION_TOKENS = frozenset({"wait", "cyk"})

WIRE_VERSION = 1
FLAG_BROADCAST = 1 << 0
FLAG_ACK_REQ = 1 << 1
FLAG_IS_ACK = 1 << 2
KNOWN_FLAGS_MASK = FLAG_BROADCAST | FLAG_ACK_REQ | FLAG_IS_ACK
ENVELOPE_HEADER_LEN = 1 + 2 + 2 + 2 + 4  # ver_flags(1) + key_id(2) + src_id(2) + dst_id(2) + ctr(4) = 11B
ENVELOPE_TAG_LEN = 8
MAX_TOKENS = 255


@dataclass(frozen=True)
class TokenRule:
    allow_condition: bool
    allow_action: bool
    allow_neg: bool
    allow_data: bool
    requires_preceding_numeric: bool = False
    is_comparison: bool = False


TOKEN_RULES: Dict[str, TokenRule] = {
    "self": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=True),
    "all": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=True),
    "tx": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=False),
    "rx": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=False),
    "sig": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=False),
    "green": TokenRule(allow_condition=True, allow_action=False, allow_neg=True, allow_data=False),
    "red": TokenRule(allow_condition=True, allow_action=False, allow_neg=True, allow_data=False),
    "mora": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=True),
    "kish": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=False),
    "clr": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=True),
    "kael": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=True),
    "vec": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=True),
    "wait": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=True),
    "cyk": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=True),
    "rpt": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=True, requires_preceding_numeric=True),
    "rst": TokenRule(allow_condition=False, allow_action=True, allow_neg=True, allow_data=True),
    "<": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=True, requires_preceding_numeric=True, is_comparison=True),
    ">": TokenRule(allow_condition=True, allow_action=True, allow_neg=True, allow_data=True, requires_preceding_numeric=True, is_comparison=True),
}


@dataclass
class ClauseItem:
    token: str
    neg: bool = False
    data: Optional[int] = None


@dataclass
class CompiledBranch:
    kind: str  # "IF", "ELIF", or "ELSE"
    cond_items: Optional[List[ClauseItem]]
    guard_items: Optional[List[ClauseItem]]
    clauses: List[List[ClauseItem]]


@dataclass(frozen=True)
class EnvelopeHeader:
    version: int
    flags: int
    key_id: int
    src_node_id: int
    dst_node_id: int
    ctr: int


def validate_tokens(tokens: Sequence[str]) -> None:
    if not tokens:
        raise ProclexError("malform: empty directive")
    if len(tokens) > MAX_TOKENS:
        raise ProclexError(f"malform: directive exceeds {MAX_TOKENS} tokens")
    for tok in tokens:
        if tok not in TOKEN_TO_CODE:
            raise ProclexError(f"malform: unknown token {tok!r}")
        if tok in RESERVED_TOKENS:
            raise ProclexError(f"malform: {tok!r} is reserved")

    if tokens[0] == "-neg":
        raise ProclexError("malform: leading -neg has no preceding token")
    if tokens[0] in DATA_SLOTS:
        raise ProclexError(f"malform: leading data slot {tokens[0]} has no preceding token")

    for i in range(len(tokens) - 1):
        if tokens[i] == "-neg" and tokens[i + 1] == "-neg":
            raise ProclexError("malform: double negation (-neg -neg)")
        if tokens[i] in COMPARISON_TOKENS and tokens[i + 1] in COMPARISON_TOKENS:
            raise ProclexError(f"malform: consecutive comparison operators {tokens[i]!r} {tokens[i + 1]!r}")

    blocked_prev = {"f", "l", "&", *DATA_SLOTS.keys()}
    for i in range(1, len(tokens)):
        if tokens[i] in DATA_SLOTS and tokens[i - 1] in blocked_prev:
            raise ProclexError(f"malform: data slot {tokens[i]} cannot follow {tokens[i - 1]!r}")


def _validate_condition_tokens(cond: Sequence[str], label: str) -> None:
    if not cond:
        raise ProclexError(f"malform: empty {label}")
    if any(t in {"&", "l", "f"} for t in cond):
        raise ProclexError(f"malform: branching/parallel operator not allowed inside {label}")
    for tok in cond:
        if tok in DATA_SLOTS or tok == "-neg" or tok in COMPARISON_TOKENS:
            continue
        if tok not in KNOWN_TRUE_CONDITIONS and tok not in METRIC_CONDITION_TOKENS:
            raise ProclexError(f"malform: token {tok!r} is not valid in {label}")


def _should_start_body(tok: str, current_cond: Sequence[str], remaining: Sequence[str]) -> bool:
    if tok in METRIC_CONDITION_TOKENS:
        if len(remaining) > 1 and remaining[1] in COMPARISON_TOKENS:
            return False
        return True
    if tok in PURE_ACTION_VERBS:
        return True
    if tok in DUAL_ROLE_TOKENS or tok in SCOPE_TOKENS:
        if not current_cond:
            return False
        for nxt in remaining[1:]:
            if nxt == "l":
                break
            if nxt == "&":
                return True
            if nxt in PURE_ACTION_VERBS or nxt in DUAL_ROLE_TOKENS or nxt in SCOPE_TOKENS:
                return False
        return True
    return False


def _split_branches(tokens: Sequence[str]) -> List[Tuple[Optional[List[str]], List[str]]]:
    if tokens[0] != "f":
        if "l" in tokens:
            raise ProclexError("malform: 'l' without leading 'f'")
        return [(None, list(tokens))]

    branches: List[Tuple[Optional[List[str]], List[str]]] = []
    i = 1
    cond: Optional[List[str]] = []
    body: List[str] = []
    in_cond = True
    seen_else = False

    while i < len(tokens):
        tok = tokens[i]
        if tok == "l":
            if seen_else:
                raise ProclexError("malform: duplicate 'l' else branch")
            if in_cond:
                assert cond is not None
                _validate_condition_tokens(cond, "condition before 'l'")
            elif not body:
                raise ProclexError("malform: empty body before 'l'")
            branches.append((cond, body))
            body = []
            if i + 1 < len(tokens) and tokens[i + 1] == "f":
                cond = []
                in_cond = True
                i += 2
                continue
            seen_else = True
            cond = None
            in_cond = False
            i += 1
            continue

        if in_cond:
            assert cond is not None
            if _should_start_body(tok, cond, tokens[i:]):
                if not cond:
                    raise ProclexError(f"malform: missing condition before {tok!r}")
                _validate_condition_tokens(cond, "branch condition")
                in_cond = False

        if in_cond:
            assert cond is not None
            cond.append(tok)
        else:
            body.append(tok)
        i += 1

    if in_cond:
        assert cond is not None
        raise ProclexError(f"malform: conditional branch missing action body after {cond}")
    if not body:
        raise ProclexError("malform: empty action body in conditional branch")
    branches.append((cond, body))
    return branches


def _extract_trailing_guard(body: Sequence[str]) -> Tuple[List[str], Optional[List[str]]]:
    f_positions = [idx for idx, tok in enumerate(body) if tok == "f"]
    if not f_positions:
        return list(body), None
    if len(f_positions) > 1:
        raise ProclexError("malform: multiple trailing guard 'f' tokens in single branch body")
    idx = f_positions[0]
    if idx == 0:
        raise ProclexError("malform: trailing 'f' has no preceding action")
    action_part = list(body[:idx])
    cond_part = list(body[idx + 1 :])
    _validate_condition_tokens(cond_part, "trailing guard condition")
    return action_part, cond_part


def _split_parallel(action_body: Sequence[str]) -> List[List[str]]:
    clauses: List[List[str]] = [[]]
    for tok in action_body:
        if tok == "&":
            if not clauses[-1]:
                raise ProclexError("malform: empty clause before '&'")
            clauses.append([])
        else:
            clauses[-1].append(tok)
    if not clauses[-1]:
        raise ProclexError("malform: trailing '&' with empty clause")
    return clauses


def _parse_clause_items(clause: Sequence[str]) -> List[ClauseItem]:
    items: List[ClauseItem] = []
    for tok in clause:
        if tok == "-neg":
            if not items:
                raise ProclexError("malform: leading -neg has no preceding token")
            if items[-1].neg:
                raise ProclexError(f"malform: duplicate -neg on {items[-1].token!r}")
            items[-1].neg = True
        elif tok in DATA_SLOTS:
            if not items:
                raise ProclexError(f"malform: data slot {tok} has no preceding token")
            if items[-1].data is not None:
                raise ProclexError(f"malform: duplicate data slot on {items[-1].token!r}")
            items[-1].data = DATA_SLOTS[tok]
        else:
            items.append(ClauseItem(token=tok))
    return items


def validate_compiled_clauses(branches: Sequence[CompiledBranch]) -> None:
    """Second-pass fail-closed validator over compiled branches, guards, and action clauses."""
    for branch in branches:
        for role_label, items in (("branch condition", branch.cond_items), ("trailing guard", branch.guard_items)):
            if items is None:
                continue
            i = 0
            while i < len(items):
                item = items[i]
                rule = TOKEN_RULES.get(item.token)
                if rule is None or not rule.allow_condition:
                    raise ProclexError(f"malform: token {item.token!r} is not allowed in {role_label}")
                if item.neg and not rule.allow_neg:
                    raise ProclexError(f"malform: -neg not allowed on {item.token!r}")
                if item.data is not None and not rule.allow_data:
                    raise ProclexError(f"malform: data slot not allowed on {item.token!r} in {role_label}")
                if rule.requires_preceding_numeric:
                    raise ProclexError(f"malform: {item.token!r} requires a preceding metric token in {role_label}")

                if item.token in METRIC_CONDITION_TOKENS:
                    if i + 1 >= len(items) or items[i + 1].token not in COMPARISON_TOKENS:
                        raise ProclexError(f"malform: metric {item.token!r} in {role_label} requires '<' or '>'")
                    cmp_item = items[i + 1]
                    if cmp_item.data is None:
                        raise ProclexError(f"malform: comparison {cmp_item.token!r} in {role_label} requires a data slot")
                    i += 2
                    continue
                i += 1

        for clause in branch.clauses:
            last_numeric_token: Optional[str] = None
            for item in clause:
                rule = TOKEN_RULES.get(item.token)
                if rule is None or not rule.allow_action:
                    raise ProclexError(f"malform: token {item.token!r} is not allowed in action clause")
                if item.neg and not rule.allow_neg:
                    raise ProclexError(f"malform: -neg not allowed on {item.token!r}")
                if item.data is not None and not rule.allow_data:
                    raise ProclexError(f"malform: data slot not allowed on {item.token!r}")
                if rule.requires_preceding_numeric and last_numeric_token is None:
                    raise ProclexError(f"malform: {item.token!r} requires a preceding numeric target (wait, cyk, or vec)")
                if rule.is_comparison and item.data is None:
                    raise ProclexError(f"malform: comparison {item.token!r} in action clause requires a data slot")

                if item.token in NUMERIC_CAPABLE_TOKENS:
                    last_numeric_token = item.token
                elif not rule.is_comparison:
                    last_numeric_token = None


def compile_directive(tokens: Sequence[str]) -> List[CompiledBranch]:
    validate_tokens(tokens)
    compiled: List[CompiledBranch] = []
    for idx, (cond, body) in enumerate(_split_branches(tokens)):
        cond_items = _parse_clause_items(cond) if cond is not None else None
        action_body, trailing_cond = _extract_trailing_guard(body)
        guard_items = _parse_clause_items(trailing_cond) if trailing_cond is not None else None
        clauses = [_parse_clause_items(c) for c in _split_parallel(action_body)]
        kind = ("IF" if idx == 0 else "ELIF") if cond is not None else "ELSE"
        compiled.append(CompiledBranch(kind=kind, cond_items=cond_items, guard_items=guard_items, clauses=clauses))
    validate_compiled_clauses(compiled)
    return compiled


def _fmt_item(item: ClauseItem) -> str:
    mods: List[str] = []
    if item.neg:
        mods.append("NOT")
    if item.data is not None:
        mods.append(f"={item.data}")
    return f"{item.token}({' '.join(mods)})" if mods else item.token


def format_directive(tokens: Sequence[str]) -> str:
    parts: List[str] = []
    for b in compile_directive(tokens):
        cond_str = " AND ".join(_fmt_item(x) for x in b.cond_items) if b.cond_items is not None else None
        act_str = " & ".join(" ".join(_fmt_item(x) for x in c) for c in b.clauses)
        guard_str = f" GUARD({' AND '.join(_fmt_item(x) for x in b.guard_items)})" if b.guard_items is not None else ""
        if b.kind == "IF":
            parts.append(f"IF ({cond_str}) -> [{act_str}]{guard_str}")
        elif b.kind == "ELIF":
            parts.append(f"ELIF ({cond_str}) -> [{act_str}]{guard_str}")
        else:
            parts.append(f"ELSE -> [{act_str}]{guard_str}")
    return " ; ".join(parts)


def pack_frame(tokens: Sequence[str]) -> bytes:
    compile_directive(tokens)
    acc = 0
    bits = 0
    out = bytearray()
    for tok in tokens:
        acc = (acc << 5) | (TOKEN_TO_CODE[tok] & 0x1F)
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
            acc &= ((1 << bits) - 1) if bits else 0
    if bits > 0:
        out.append((acc << (8 - bits)) & 0xFF)
    return bytes([len(tokens)]) + bytes(out)


def unpack_frame(frame: bytes) -> List[str]:
    if not frame:
        raise ProclexError("malform: empty frame")
    count = frame[0]
    if count == 0:
        raise ProclexError("malform: zero-token frame")
    needed = (count * 5 + 7) // 8
    raw = frame[1:]
    if len(raw) != needed:
        raise ProclexError(f"malform: frame length mismatch (need {needed}, got {len(raw)})")
    acc = 0
    bits = 0
    codes: List[int] = []
    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5 and len(codes) < count:
            bits -= 5
            codes.append((acc >> bits) & 0x1F)
            acc &= ((1 << bits) - 1) if bits else 0
    if bits > 0:
        pad_mask = (1 << bits) - 1
        if (acc & pad_mask) != 0:
            raise ProclexError("malform: non-zero padding bits in frame")
    tokens = [LEXICON[c] for c in codes]
    compile_directive(tokens)
    return tokens


def _compute_tag(secret: bytes, direction: bytes, unsigned_bytes: bytes) -> bytes:
    if not secret:
        raise ProclexError("auth: empty signing secret")
    digest = hmac.new(secret, b"proclex-env-v1:" + direction + b":" + unsigned_bytes, hashlib.sha256).digest()
    return digest[:ENVELOPE_TAG_LEN]


_V1_DEPRECATION = (
    "pack_envelope/unpack_envelope (wire v1 API) are deprecated: replay protection is optional and stateless, "
    "and there is no source binding or key-strength check. Use proclex_envelope_v2."
)


def pack_envelope(
    tokens: Sequence[str],
    *,
    key_id: int,
    src_node_id: int,
    dst_node_id: int,
    ctr: int,
    secret: bytes,
    flags: int = 0,
) -> bytes:
    """DEPRECATED wire-v1 packer: no source binding or key-strength check. Use proclex_envelope_v2.pack_envelope_v2."""
    warnings.warn(_V1_DEPRECATION, DeprecationWarning, stacklevel=2)
    if not (0 <= key_id <= 0xFFFF):
        raise ProclexError("malform: key_id out of range")
    if not (0 <= src_node_id <= 0xFFFF) or not (0 <= dst_node_id <= 0xFFFF):
        raise ProclexError("malform: node_id out of range")
    if not (0 <= ctr <= 0xFFFFFFFF):
        raise ProclexError("malform: ctr out of range")
    if flags & ~KNOWN_FLAGS_MASK:
        raise ProclexError("malform: unknown envelope flag bits")
    if flags & FLAG_IS_ACK:
        raise ProclexError("malform: FLAG_IS_ACK not valid on command envelope")
    if (flags & FLAG_BROADCAST) and dst_node_id != 0xFFFF:
        raise ProclexError("malform: broadcast envelope must target dst_node_id=0xFFFF")

    inner = pack_frame(tokens)
    ver_flags = ((WIRE_VERSION & 0x07) << 5) | (flags & 0x1F)
    header = struct.pack(">BHHHI", ver_flags, key_id, src_node_id, dst_node_id, ctr)
    unsigned = header + inner
    tag = _compute_tag(secret, b"cmd", unsigned)
    return unsigned + tag


def unpack_envelope(
    packet: bytes,
    *,
    secrets_by_key_id: Dict[int, bytes],
    expected_dst_node_id: int,
    min_ctr_by_key_id: Optional[Dict[int, int]] = None,
) -> Tuple[EnvelopeHeader, List[str]]:
    """DEPRECATED wire-v1 unpacker: replay check is optional and stateless. Use proclex_envelope_v2.unpack_envelope_v2."""
    warnings.warn(_V1_DEPRECATION, DeprecationWarning, stacklevel=2)
    if len(packet) < ENVELOPE_HEADER_LEN + 2 + ENVELOPE_TAG_LEN:
        raise ProclexError("malform: envelope too short")

    ver_flags, key_id, src_node_id, dst_node_id, ctr = struct.unpack(">BHHHI", packet[:ENVELOPE_HEADER_LEN])
    version = (ver_flags >> 5) & 0x07
    flags = ver_flags & 0x1F

    if version != WIRE_VERSION:
        raise ProclexError(f"malform: unsupported wire version {version}")
    if flags & ~KNOWN_FLAGS_MASK:
        raise ProclexError("malform: unknown envelope flag bits")
    if flags & FLAG_IS_ACK:
        raise ProclexError("malform: ACK packet passed to command unpacker")

    is_broadcast = bool(flags & FLAG_BROADCAST)
    if is_broadcast:
        if dst_node_id != 0xFFFF:
            raise ProclexError("malform: broadcast envelope dst_node_id must be 0xFFFF")
    elif dst_node_id != expected_dst_node_id:
        raise ProclexError(f"auth: destination mismatch (got 0x{dst_node_id:04X}, expected 0x{expected_dst_node_id:04X})")

    secret = secrets_by_key_id.get(key_id)
    if secret is None:
        raise ProclexError(f"auth: unknown key_id {key_id}")

    unsigned = packet[:-ENVELOPE_TAG_LEN]
    tag = packet[-ENVELOPE_TAG_LEN:]
    expected_tag = _compute_tag(secret, b"cmd", unsigned)
    if not hmac.compare_digest(tag, expected_tag):
        raise ProclexError("auth: envelope MAC mismatch (corrupted or spoofed frame)")

    if min_ctr_by_key_id is not None:
        min_ctr = min_ctr_by_key_id.get(key_id, 0)
        if ctr < min_ctr:
            raise ProclexError(f"replay: ctr {ctr} < required {min_ctr}")

    inner = packet[ENVELOPE_HEADER_LEN:-ENVELOPE_TAG_LEN]
    tokens = unpack_frame(inner)
    hdr = EnvelopeHeader(
        version=version,
        flags=flags,
        key_id=key_id,
        src_node_id=src_node_id,
        dst_node_id=dst_node_id,
        ctr=ctr,
    )
    return hdr, tokens
