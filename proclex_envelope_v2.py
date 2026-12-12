"""Hardened v2 wire envelope, per-source replay window, and token ACLs for proclex v1.3.0."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import struct
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple, Union

from proclex_core import (
    ENVELOPE_HEADER_LEN,
    ENVELOPE_TAG_LEN,
    EnvelopeHeader,
    FLAG_ACK_REQ,
    FLAG_BROADCAST,
    FLAG_IS_ACK,
    KNOWN_FLAGS_MASK,
    ProclexError,
    WIRE_VERSION,
    _compute_tag,
    pack_frame,
    unpack_frame,
)

MIN_KEY_BYTES = 16
DEFAULT_REPLAY_WINDOW = 64
MAX_REPLAY_WINDOW = 4096
MAX_UINT32 = 0xFFFFFFFF
SNAPSHOT_VERSION = 2
STREAM_KINDS = ("cmd", "ack")


def validate_secret_key(secret: bytes) -> bytes:
    """Require at least MIN_KEY_BYTES (16 bytes) for HMAC-SHA256 envelope signing/verification."""
    if not isinstance(secret, (bytes, bytearray, memoryview)) or len(secret) < MIN_KEY_BYTES:
        raise ProclexError(f"auth: key must be at least {MIN_KEY_BYTES} bytes")
    return bytes(secret)


def derive_key_from_passphrase(passphrase: str, salt: bytes, iterations: int = 200_000, dklen: int = 32) -> bytes:
    """Derive a strong key from a passphrase using PBKDF2-HMAC-SHA256."""
    if not passphrase:
        raise ProclexError("auth: passphrase must not be empty")
    if len(salt) < 8:
        raise ProclexError("auth: salt must be at least 8 bytes")
    if iterations < 100_000:
        raise ProclexError("auth: iterations must be at least 100000")
    if dklen < MIN_KEY_BYTES:
        raise ProclexError(f"auth: derived key length must be at least {MIN_KEY_BYTES} bytes")
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=dklen)


@dataclass
class SourceReplayState:
    """Sliding-window replay state for a single (kind, key_id, src_node_id) stream.

    bit 0 corresponds to highest_ctr; bit k (1 <= k < window) corresponds to highest_ctr - k.
    """

    window: int = DEFAULT_REPLAY_WINDOW
    highest_ctr: Optional[int] = None
    bitmap: int = 0

    def __post_init__(self) -> None:
        if not (1 <= self.window <= MAX_REPLAY_WINDOW):
            raise ProclexError(f"replay: invalid window size {self.window}")
        max_mask = (1 << self.window) - 1
        if self.bitmap < 0 or self.bitmap > max_mask:
            raise ProclexError("replay: bitmap exceeds window bounds")
        if self.highest_ctr is None and self.bitmap != 0:
            raise ProclexError("replay: non-zero bitmap with unset highest_ctr")
        if self.highest_ctr is not None and not (0 <= self.highest_ctr <= MAX_UINT32):
            raise ProclexError("replay: highest_ctr out of range")

    def check_and_advance(self, ctr: int) -> "SourceReplayState":
        if not (0 <= ctr <= MAX_UINT32):
            raise ProclexError("malform: ctr out of range")

        if self.highest_ctr is None:
            return SourceReplayState(window=self.window, highest_ctr=ctr, bitmap=1)

        if ctr > self.highest_ctr:
            shift = ctr - self.highest_ctr
            if shift >= self.window:
                new_bitmap = 1
            else:
                new_bitmap = ((self.bitmap << shift) & ((1 << self.window) - 1)) | 1
            return SourceReplayState(window=self.window, highest_ctr=ctr, bitmap=new_bitmap)

        lag = self.highest_ctr - ctr
        if lag >= self.window:
            raise ProclexError(f"replay: ctr {ctr} outside window {self.window} below {self.highest_ctr}")

        mask = 1 << lag
        if self.bitmap & mask:
            raise ProclexError(f"replay: duplicate ctr {ctr}")

        return SourceReplayState(
            window=self.window,
            highest_ctr=self.highest_ctr,
            bitmap=self.bitmap | mask,
        )

    def force_resync(self, ctr: int) -> "SourceReplayState":
        """Skip forward to `ctr` and mark EVERYTHING at or below it as consumed.

        The whole window is set (not just bit 0), so a packet that was captured but never
        delivered with a counter just under `ctr` cannot be replayed after a resync.
        """
        if not (0 <= ctr <= MAX_UINT32):
            raise ProclexError("malform: ctr out of range")
        return SourceReplayState(window=self.window, highest_ctr=ctr, bitmap=(1 << self.window) - 1)


StreamKey = Tuple[str, int, int]  # (kind: "cmd" | "ack", key_id, src_node_id)


@dataclass
class ReplayTracker:
    """Domain-separated per-(kind, key_id, src_node_id) sliding-window replay tracker."""

    window: int = DEFAULT_REPLAY_WINDOW
    streams: Dict[StreamKey, SourceReplayState] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not (1 <= self.window <= MAX_REPLAY_WINDOW):
            raise ProclexError(f"replay: invalid window size {self.window}")

    def clone(self) -> "ReplayTracker":
        return ReplayTracker(
            window=self.window,
            streams={
                k: SourceReplayState(window=v.window, highest_ctr=v.highest_ctr, bitmap=v.bitmap)
                for k, v in self.streams.items()
            },
        )

    def advance(self, kind: str, key_id: int, src_node_id: int, ctr: int) -> "ReplayTracker":
        if kind not in ("cmd", "ack"):
            raise ProclexError(f"replay: invalid stream kind {kind!r}")
        next_tracker = self.clone()
        stream_key: StreamKey = (kind, key_id, src_node_id)
        current = next_tracker.streams.get(stream_key)
        if current is None:
            current = SourceReplayState(window=next_tracker.window)
        next_tracker.streams[stream_key] = current.check_and_advance(ctr)
        return next_tracker

    def resync_stream(self, kind: str, key_id: int, src_node_id: int, ctr: int) -> "ReplayTracker":
        """Operator action (local API, not a wire message): skip a stream FORWARD to `ctr`.

        Forward-only on purpose: moving a counter backwards would re-open every packet an
        eavesdropper has already captured. A sender that lost its counter must not be
        "rewound" into acceptance; rotate its key (new key_id) instead.
        """
        if kind not in STREAM_KINDS:
            raise ProclexError(f"replay: invalid stream kind {kind!r}")
        current = self.streams.get((kind, key_id, src_node_id))
        if current is not None and current.highest_ctr is not None and ctr <= current.highest_ctr:
            raise ProclexError(
                f"replay: resync must move forward (ctr {ctr} <= highest {current.highest_ctr}); rotate the key to rewind"
            )
        next_tracker = self.clone()
        next_tracker.streams[(kind, key_id, src_node_id)] = SourceReplayState(window=next_tracker.window).force_resync(ctr)
        return next_tracker

    def to_dict(self) -> dict:
        return {
            "version": SNAPSHOT_VERSION,
            "window": self.window,
            "streams": [
                {
                    "kind": kind,
                    "key_id": k_id,
                    "src_node_id": s_id,
                    "highest_ctr": st.highest_ctr,
                    "bitmap": st.bitmap,
                }
                for (kind, k_id, s_id), st in sorted(self.streams.items())
            ],
        }

    @classmethod
    def from_dict(cls, data: dict, *, allow_legacy: bool = False) -> "ReplayTracker":
        """Load a snapshot written by `to_dict`, validating every field (fail closed).

        Snapshots before v1.3.0 carry no "version" and no stream "kind" (ACK counters were
        hidden under src_node_id ^ 0x8000). They are refused unless `allow_legacy=True`,
        which loads every entry as a "cmd" stream; rotate keys if ids >= 0x8000 are in use.
        """
        if not isinstance(data, dict):
            raise ProclexError("replay: snapshot must be an object")
        version = data.get("version")
        legacy = version is None
        if legacy and not allow_legacy:
            raise ProclexError("replay: legacy snapshot without version; pass allow_legacy=True to load as 'cmd' streams")
        if not legacy and version != SNAPSHOT_VERSION:
            raise ProclexError(f"replay: unsupported snapshot version {version!r}")
        win = _snapshot_int(data.get("window", DEFAULT_REPLAY_WINDOW), "window", 1, MAX_REPLAY_WINDOW)
        tracker = cls(window=win)
        entries = data.get("streams", [])
        if not isinstance(entries, list):
            raise ProclexError("replay: snapshot streams must be a list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ProclexError("replay: snapshot stream entry must be an object")
            kind = "cmd" if legacy else entry.get("kind")
            if kind not in STREAM_KINDS:
                raise ProclexError(f"replay: invalid stream kind {kind!r}")
            k_id = _snapshot_int(entry.get("key_id"), "key_id", 0, 0xFFFF)
            s_id = _snapshot_int(entry.get("src_node_id"), "src_node_id", 0, 0xFFFF)
            h_ctr = entry.get("highest_ctr")
            if h_ctr is not None:
                h_ctr = _snapshot_int(h_ctr, "highest_ctr", 0, MAX_UINT32)
            bmap = _snapshot_int(entry.get("bitmap", 0), "bitmap", 0, (1 << win) - 1)
            key = (kind, k_id, s_id)
            if key in tracker.streams:
                raise ProclexError(f"replay: duplicate snapshot stream {key!r}")
            tracker.streams[key] = SourceReplayState(window=win, highest_ctr=h_ctr, bitmap=bmap)
        return tracker


def _snapshot_int(value: object, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProclexError(f"replay: snapshot field {name} must be an integer")
    if not (lo <= value <= hi):
        raise ProclexError(f"replay: snapshot field {name} out of range")
    return value


def _check_src_binding(
    key_id: int,
    src_node_id: int,
    allowed_src_by_key_id: Dict[int, Union[Sequence[int], Set[int], FrozenSet[int]]],
) -> None:
    allowed_srcs = allowed_src_by_key_id.get(key_id)
    if not allowed_srcs or src_node_id not in allowed_srcs:
        raise ProclexError(f"auth: src 0x{src_node_id:04X} is not authorized for key_id {key_id}")


def _check_token_acl(
    key_id: int,
    tokens: Sequence[str],
    allowed_tokens_by_key_id: Optional[Dict[int, Union[Sequence[str], Set[str], FrozenSet[str]]]],
) -> None:
    if allowed_tokens_by_key_id is None:
        return
    allowed = allowed_tokens_by_key_id.get(key_id)
    if allowed is None:
        raise ProclexError(f"auth: no token ACL configured for key_id {key_id}")
    allowed_set = set(allowed)
    for tok in tokens:
        if tok not in allowed_set:
            raise ProclexError(f"auth: token {tok!r} not permitted for key_id {key_id}")


def pack_envelope_v2(
    tokens: Sequence[str],
    *,
    key_id: int,
    src_node_id: int,
    dst_node_id: int,
    ctr: int,
    secret: bytes,
    allowed_src_by_key_id: Dict[int, Union[Sequence[int], Set[int], FrozenSet[int]]],
    flags: int = 0,
    allowed_tokens_by_key_id: Optional[Dict[int, Union[Sequence[str], Set[str], FrozenSet[str]]]] = None,
) -> bytes:
    """Pack a validated command envelope with mandatory source binding, strong key, and optional token ACL."""
    key_bytes = validate_secret_key(secret)
    if not (0 <= key_id <= 0xFFFF):
        raise ProclexError("malform: key_id out of range")
    if not (0 <= src_node_id <= 0xFFFF) or not (0 <= dst_node_id <= 0xFFFF):
        raise ProclexError("malform: node_id out of range")
    if not (0 <= ctr <= MAX_UINT32):
        raise ProclexError("malform: ctr out of range")
    if flags & ~KNOWN_FLAGS_MASK:
        raise ProclexError("malform: unknown envelope flag bits")
    if flags & FLAG_IS_ACK:
        raise ProclexError("malform: FLAG_IS_ACK not valid on command envelope")
    if (flags & FLAG_BROADCAST) and dst_node_id != 0xFFFF:
        raise ProclexError("malform: broadcast envelope must target dst_node_id=0xFFFF")
    if (flags & FLAG_BROADCAST) and (flags & FLAG_ACK_REQ):
        raise ProclexError("malform: FLAG_ACK_REQ not valid on broadcast envelope")

    _check_src_binding(key_id, src_node_id, allowed_src_by_key_id)

    inner = pack_frame(tokens)
    _check_token_acl(key_id, tokens, allowed_tokens_by_key_id)

    ver_flags = ((WIRE_VERSION & 0x07) << 5) | (flags & 0x1F)
    header = struct.pack(">BHHHI", ver_flags, key_id, src_node_id, dst_node_id, ctr)
    unsigned = header + inner
    tag = _compute_tag(key_bytes, b"cmd", unsigned)
    return unsigned + tag


def unpack_envelope_v2(
    packet: bytes,
    *,
    secrets_by_key_id: Dict[int, bytes],
    expected_dst_node_id: int,
    replay_tracker: ReplayTracker,
    allowed_src_by_key_id: Dict[int, Union[Sequence[int], Set[int], FrozenSet[int]]],
    allowed_tokens_by_key_id: Optional[Dict[int, Union[Sequence[str], Set[str], FrozenSet[str]]]] = None,
) -> Tuple[EnvelopeHeader, List[str], ReplayTracker]:
    """Authenticate, check mandatory source binding & optional token ACL, advance replay tracker, and return next tracker."""
    if not isinstance(replay_tracker, ReplayTracker):
        raise ProclexError("replay: replay_tracker is required")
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
    if (flags & FLAG_BROADCAST) and (flags & FLAG_ACK_REQ):
        raise ProclexError("malform: FLAG_ACK_REQ not valid on broadcast envelope")

    is_broadcast = bool(flags & FLAG_BROADCAST)
    if is_broadcast:
        if dst_node_id != 0xFFFF:
            raise ProclexError("malform: broadcast envelope dst_node_id must be 0xFFFF")
    elif dst_node_id != expected_dst_node_id:
        raise ProclexError(f"auth: destination mismatch (got 0x{dst_node_id:04X}, expected 0x{expected_dst_node_id:04X})")

    raw_secret = secrets_by_key_id.get(key_id)
    if raw_secret is None:
        raise ProclexError(f"auth: unknown key_id {key_id}")
    key_bytes = validate_secret_key(raw_secret)

    _check_src_binding(key_id, src_node_id, allowed_src_by_key_id)

    unsigned = packet[:-ENVELOPE_TAG_LEN]
    tag = packet[-ENVELOPE_TAG_LEN:]
    expected_tag = _compute_tag(key_bytes, b"cmd", unsigned)
    if not hmac.compare_digest(tag, expected_tag):
        raise ProclexError("auth: envelope MAC mismatch")

    tokens = unpack_frame(packet[ENVELOPE_HEADER_LEN:-ENVELOPE_TAG_LEN])
    _check_token_acl(key_id, tokens, allowed_tokens_by_key_id)

    next_tracker = replay_tracker.advance("cmd", key_id, src_node_id, ctr)
    hdr = EnvelopeHeader(
        version=version,
        flags=flags,
        key_id=key_id,
        src_node_id=src_node_id,
        dst_node_id=dst_node_id,
        ctr=ctr,
    )
    return hdr, tokens, next_tracker


def pack_ack_envelope(
    *,
    key_id: int,
    src_node_id: int,
    dst_node_id: int,
    acked_ctr: int,
    status_code: int,
    secret: bytes,
    allowed_src_by_key_id: Dict[int, Union[Sequence[int], Set[int], FrozenSet[int]]],
) -> bytes:
    """Pack an authenticated ACK envelope referencing acked_ctr and a 1-byte status code."""
    key_bytes = validate_secret_key(secret)
    if not (0 <= key_id <= 0xFFFF):
        raise ProclexError("malform: key_id out of range")
    if not (0 <= src_node_id <= 0xFFFF) or not (0 <= dst_node_id <= 0xFFFF):
        raise ProclexError("malform: node_id out of range")
    if not (0 <= acked_ctr <= MAX_UINT32):
        raise ProclexError("malform: acked_ctr out of range")
    if not (0 <= status_code <= 0xFF):
        raise ProclexError("malform: status_code out of range")
    if dst_node_id == 0xFFFF:
        raise ProclexError("malform: ACK cannot target broadcast 0xFFFF")

    _check_src_binding(key_id, src_node_id, allowed_src_by_key_id)

    ver_flags = ((WIRE_VERSION & 0x07) << 5) | FLAG_IS_ACK
    header = struct.pack(">BHHHI", ver_flags, key_id, src_node_id, dst_node_id, acked_ctr)
    payload = bytes([status_code])
    unsigned = header + payload
    tag = _compute_tag(key_bytes, b"ack", unsigned)
    return unsigned + tag


def unpack_ack_envelope(
    packet: bytes,
    *,
    secrets_by_key_id: Dict[int, bytes],
    expected_dst_node_id: int,
    replay_tracker: ReplayTracker,
    allowed_src_by_key_id: Dict[int, Union[Sequence[int], Set[int], FrozenSet[int]]],
) -> Tuple[EnvelopeHeader, int, ReplayTracker]:
    """Verify and unpack an ACK packet under its own ('ack', key_id, src_node_id) replay stream."""
    if not isinstance(replay_tracker, ReplayTracker):
        raise ProclexError("replay: replay_tracker is required")
    if len(packet) != ENVELOPE_HEADER_LEN + 1 + ENVELOPE_TAG_LEN:
        raise ProclexError("malform: invalid ACK packet length")

    ver_flags, key_id, src_node_id, dst_node_id, acked_ctr = struct.unpack(">BHHHI", packet[:ENVELOPE_HEADER_LEN])
    version = (ver_flags >> 5) & 0x07
    flags = ver_flags & 0x1F

    if version != WIRE_VERSION:
        raise ProclexError(f"malform: unsupported wire version {version}")
    if flags != FLAG_IS_ACK:
        raise ProclexError("malform: packet does not carry exact FLAG_IS_ACK")
    if dst_node_id != expected_dst_node_id:
        raise ProclexError(f"auth: ACK destination mismatch (got 0x{dst_node_id:04X}, expected 0x{expected_dst_node_id:04X})")

    raw_secret = secrets_by_key_id.get(key_id)
    if raw_secret is None:
        raise ProclexError(f"auth: unknown key_id {key_id}")
    key_bytes = validate_secret_key(raw_secret)

    _check_src_binding(key_id, src_node_id, allowed_src_by_key_id)

    unsigned = packet[:-ENVELOPE_TAG_LEN]
    tag = packet[-ENVELOPE_TAG_LEN:]
    expected_tag = _compute_tag(key_bytes, b"ack", unsigned)
    if not hmac.compare_digest(tag, expected_tag):
        raise ProclexError("auth: ACK MAC mismatch")

    status_code = packet[ENVELOPE_HEADER_LEN]
    next_tracker = replay_tracker.advance("ack", key_id, src_node_id, acked_ctr)
    hdr = EnvelopeHeader(
        version=version,
        flags=flags,
        key_id=key_id,
        src_node_id=src_node_id,
        dst_node_id=dst_node_id,
        ctr=acked_ctr,
    )
    return hdr, status_code, next_tracker
