"""Unit + property tests for proclex v1.3.0.

Layout: compiler -> frame -> wire v1 (deprecated) -> wire v2 -> replay/persistence ->
engine semantics -> property checks. Every normative rule in README "Execution Semantics"
is pinned by an explicit test below.
"""

import copy
import random
import unittest
import warnings

from proclex_core import (
    LEXICON,
    RESERVED_TOKENS,
    FLAG_ACK_REQ,
    FLAG_BROADCAST,
    ProclexError,
    compile_directive,
    format_directive,
    pack_envelope,
    pack_frame,
    unpack_envelope,
    unpack_frame,
)
from proclex_envelope_v2 import (
    DEFAULT_REPLAY_WINDOW,
    SNAPSHOT_VERSION,
    ReplayTracker,
    SourceReplayState,
    derive_key_from_passphrase,
    pack_ack_envelope,
    pack_envelope_v2,
    unpack_ack_envelope,
    unpack_envelope_v2,
    validate_secret_key,
)
from proclex_engine import COUNTER_MAX, NodeState, execute_directive, execute_with_persisted_tracker


def T(text: str):
    return text.split()


# --------------------------------------------------------------------------- compiler
class TestCompiler(unittest.TestCase):
    def test_valid_branching_and_parallel_clauses(self) -> None:
        tokens = T("f rx mora D3 & clr D1 l wait D2")
        compiled = compile_directive(tokens)
        self.assertEqual([b.kind for b in compiled], ["IF", "ELSE"])
        self.assertEqual(format_directive(tokens), "IF (rx) -> [mora(=3) & clr(=1)] ; ELSE -> [wait(=2)]")
        self.assertEqual(unpack_frame(pack_frame(tokens)), tokens)

    def test_valid_elif_chain_and_trailing_guard(self) -> None:
        tokens = T("f wait < D3 mora D2 l f cyk > D1 vec D4 l clr -neg f green")
        compiled = compile_directive(tokens)
        self.assertEqual([b.kind for b in compiled], ["IF", "ELIF", "ELSE"])
        self.assertIsNotNone(compiled[2].guard_items)
        self.assertEqual(unpack_frame(pack_frame(tokens)), tokens)

    def test_valid_numeric_modifiers_rpt_and_bounds(self) -> None:
        for directive in ("rst -neg & wait D2 rpt D3", "cyk D4 < D2", "vec D1 > D0", "wait D3 -neg",
                          "kael D3 -neg", "all & mora D2", "self -neg", "wait D2 rpt", "wait D3 -neg rpt D1"):
            with self.subTest(directive=directive):
                tokens = T(directive)
                self.assertEqual(unpack_frame(pack_frame(tokens)), tokens)

    def test_rejects_condition_only_tokens_in_action_body(self) -> None:
        for bad in ("mora & red", "red", "green", "f rx green", "f sig mora D1 l red", "red -neg"):
            with self.subTest(directive=bad), self.assertRaises(ProclexError):
                compile_directive(T(bad))

    def test_rejects_multiple_guards_in_single_branch(self) -> None:
        for bad in ("mora f green f red", "f rx mora D2 f green f sig", "wait D1 l clr f green f red"):
            with self.subTest(directive=bad), self.assertRaises(ProclexError):
                compile_directive(T(bad))

    def test_rejects_data_slots_on_non_data_tokens(self) -> None:
        for bad in ("kish D3", "tx D2", "rx D1", "sig D4", "f rx D1 mora D2", "f tx D0 clr", "mora f sig D2", "f green D1 mora"):
            with self.subTest(directive=bad), self.assertRaises(ProclexError):
                compile_directive(T(bad))

    def test_rejects_unanchored_comparisons_and_rpt(self) -> None:
        for bad in ("<", ">", "< D2", "> D1 -neg", "rpt", "rpt D2", "mora & rpt D2", "mora < D2", "clr > D1",
                    "f < D2 mora", "f wait mora", "f cyk mora"):
            with self.subTest(directive=bad), self.assertRaises(ProclexError):
                compile_directive(T(bad))

    def test_rejects_kael_as_metric_or_comparison_target(self) -> None:
        for bad in ("kael < D3", "kael > D1", "f kael < D3 mora D1", "mora f kael > D2"):
            with self.subTest(directive=bad), self.assertRaises(ProclexError):
                compile_directive(T(bad))

    def test_rejects_reserved_unknown_and_structural_malforms(self) -> None:
        for bad in ("", "res0", "res28", "res31", "unknown_tok", "-neg mora", "D1 mora", "mora -neg -neg",
                    "wait < > D2", "f D1 mora", "mora & D1", "l mora", "f rx mora l clr l wait", "f rx", "mora &", "& mora"):
            with self.subTest(directive=bad), self.assertRaises(ProclexError):
                compile_directive(T(bad))

    def test_role_dependent_tokens(self) -> None:
        # `tx` is a condition when something follows it, an action when it terminates the branch.
        both = compile_directive(T("f sig tx mora"))
        self.assertEqual(len(both[0].cond_items), 2)
        self.assertEqual(format_directive(T("f sig tx")), "IF (sig) -> [tx]")


# --------------------------------------------------------------------------- frame
class TestFrame(unittest.TestCase):
    def test_max_length_255_tokens_fits_in_161_bytes(self) -> None:
        tokens = (["mora", "&"] * 127) + ["mora"]
        self.assertEqual(len(tokens), 255)
        packed = pack_frame(tokens)
        self.assertEqual(len(packed), 161)
        self.assertEqual(unpack_frame(packed), tokens)

    def test_256_tokens_rejected(self) -> None:
        with self.assertRaises(ProclexError):
            pack_frame((["mora", "&"] * 128))

    def test_unpack_rejects_empty_zero_count_truncation_padding_and_corrupt_codes(self) -> None:
        with self.assertRaises(ProclexError):
            unpack_frame(b"")
        with self.assertRaises(ProclexError):
            unpack_frame(b"\x00")
        valid = pack_frame(T("mora D2"))
        with self.assertRaises(ProclexError):
            unpack_frame(valid[:-1])
        with self.assertRaises(ProclexError):
            unpack_frame(valid + b"\x00")
        bad_pad = bytearray(valid)
        bad_pad[-1] |= 0x01
        with self.assertRaises(ProclexError):
            unpack_frame(bytes(bad_pad))
        with self.assertRaises(ProclexError):
            unpack_frame(bytes([3, 0x98, 0xF6]))


# --------------------------------------------------------------------------- wire v1 (deprecated)
class TestWireV1Deprecated(unittest.TestCase):
    SECRET = b"alpha-operator-secret-key"

    def _pack(self, *a, **k):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            return pack_envelope(*a, **k)

    def _unpack(self, *a, **k):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            return unpack_envelope(*a, **k)

    def test_v1_api_warns(self) -> None:
        with self.assertWarns(DeprecationWarning):
            pkt = pack_envelope(T("mora"), key_id=1, src_node_id=1, dst_node_id=2, ctr=1, secret=self.SECRET)
        with self.assertWarns(DeprecationWarning):
            unpack_envelope(pkt, secrets_by_key_id={1: self.SECRET}, expected_dst_node_id=2)

    def test_round_trip_and_single_bit_flip_rejection(self) -> None:
        secrets = {1: self.SECRET}
        tokens = T("f sig red kish")
        pkt = self._pack(tokens, key_id=1, src_node_id=0x2001, dst_node_id=0x1001, ctr=42, secret=self.SECRET, flags=FLAG_ACK_REQ)
        hdr, toks = self._unpack(pkt, secrets_by_key_id=secrets, expected_dst_node_id=0x1001, min_ctr_by_key_id={1: 42})
        self.assertEqual((hdr.key_id, hdr.src_node_id, hdr.dst_node_id, hdr.ctr), (1, 0x2001, 0x1001, 42))
        self.assertEqual(toks, tokens)
        for i in range(len(pkt)):
            for bit in range(8):
                bad = bytearray(pkt)
                bad[i] ^= 1 << bit
                with self.subTest(byte=i, bit=bit), self.assertRaises(ProclexError):
                    self._unpack(bytes(bad), secrets_by_key_id=secrets, expected_dst_node_id=0x1001)

    def test_rejects_wrong_dst_unknown_key_replay_and_bad_broadcast(self) -> None:
        secrets = {1: self.SECRET}
        pkt = self._pack(T("mora D2"), key_id=1, src_node_id=0x2001, dst_node_id=0x1001, ctr=10, secret=self.SECRET)
        with self.assertRaises(ProclexError):
            self._unpack(pkt, secrets_by_key_id=secrets, expected_dst_node_id=0x1002)
        with self.assertRaises(ProclexError):
            self._unpack(pkt, secrets_by_key_id={2: b"other"}, expected_dst_node_id=0x1001)
        with self.assertRaises(ProclexError):
            self._unpack(pkt, secrets_by_key_id=secrets, expected_dst_node_id=0x1001, min_ctr_by_key_id={1: 11})
        with self.assertRaises(ProclexError):
            self._pack(T("all & mora"), key_id=1, src_node_id=0x2001, dst_node_id=0x1001, ctr=11, secret=self.SECRET, flags=FLAG_BROADCAST)


# --------------------------------------------------------------------------- wire v2
K1 = b"0123456789abcdef-op1-key"
K2 = b"fedcba9876543210-op2-key"
SECRETS = {1: K1, 2: K2}
BIND = {1: [0x2001], 2: [0xA001]}


def cmd(tokens, *, key=1, src=0x2001, dst=0x1001, ctr=1, flags=0, acl=None):
    secret = SECRETS[key]
    return pack_envelope_v2(tokens, key_id=key, src_node_id=src, dst_node_id=dst, ctr=ctr, secret=secret,
                            flags=flags, allowed_src_by_key_id={key: [src]}, allowed_tokens_by_key_id=acl)


def open_cmd(pkt, tracker=None, *, dst=0x1001, acl=None, bind=BIND):
    return unpack_envelope_v2(pkt, secrets_by_key_id=SECRETS, expected_dst_node_id=dst,
                              replay_tracker=tracker or ReplayTracker(), allowed_src_by_key_id=bind,
                              allowed_tokens_by_key_id=acl)


class TestWireV2(unittest.TestCase):
    def test_round_trip(self) -> None:
        pkt = cmd(T("f sig red kish"), ctr=42, flags=FLAG_ACK_REQ)
        hdr, toks, tracker = open_cmd(pkt)
        self.assertEqual((hdr.key_id, hdr.src_node_id, hdr.dst_node_id, hdr.ctr), (1, 0x2001, 0x1001, 42))
        self.assertEqual(toks, T("f sig red kish"))
        self.assertEqual(tracker.streams[("cmd", 1, 0x2001)].highest_ctr, 42)

    def test_single_bit_flip_rejection(self) -> None:
        pkt = cmd(T("f sig red kish"), ctr=42, flags=FLAG_ACK_REQ)
        for i in range(len(pkt)):
            for bit in range(8):
                bad = bytearray(pkt)
                bad[i] ^= 1 << bit
                with self.subTest(byte=i, bit=bit), self.assertRaises(ProclexError):
                    open_cmd(bytes(bad))

    def test_rejected_packets_never_advance_the_tracker(self) -> None:
        tracker = ReplayTracker()
        bad = bytearray(cmd(T("mora"), ctr=5))
        bad[-1] ^= 1
        with self.assertRaises(ProclexError):
            open_cmd(bytes(bad), tracker)
        self.assertEqual(tracker.streams, {})

    def test_dst_unknown_key_and_broadcast_rules(self) -> None:
        pkt = cmd(T("mora D2"), ctr=10)
        with self.assertRaises(ProclexError):
            open_cmd(pkt, dst=0x1002)
        with self.assertRaises(ProclexError):
            unpack_envelope_v2(pkt, secrets_by_key_id={9: K1}, expected_dst_node_id=0x1001,
                               replay_tracker=ReplayTracker(), allowed_src_by_key_id=BIND)
        with self.assertRaises(ProclexError):  # broadcast must target 0xFFFF
            cmd(T("all & mora"), flags=FLAG_BROADCAST)
        bcast = cmd(T("all & mora"), dst=0xFFFF, flags=FLAG_BROADCAST)
        _, toks, _ = open_cmd(bcast, dst=0x1004)
        self.assertEqual(toks, T("all & mora"))
        with self.assertRaises(ProclexError):  # ACK_REQ on broadcast would cause an ACK storm
            cmd(T("mora"), dst=0xFFFF, flags=FLAG_BROADCAST | FLAG_ACK_REQ)

    def test_source_binding_is_mandatory_and_enforced(self) -> None:
        pkt = cmd(T("mora D1"), src=0x9999)  # a key holder claiming an unbound identity
        with self.assertRaises(ProclexError):
            open_cmd(pkt)
        with self.assertRaises(TypeError):  # omitting the binding is a programming error, not a fail-open
            unpack_envelope_v2(pkt, secrets_by_key_id=SECRETS, expected_dst_node_id=0x1001, replay_tracker=ReplayTracker())
        with self.assertRaises(TypeError):
            pack_envelope_v2(T("mora"), key_id=1, src_node_id=1, dst_node_id=2, ctr=1, secret=K1)

    def test_key_strength_and_pbkdf2(self) -> None:
        with self.assertRaises(ProclexError):
            validate_secret_key(b"too-short")
        derived = derive_key_from_passphrase("passphrase-val", b"salt1234", iterations=100_000, dklen=32)
        self.assertEqual(len(derived), 32)
        self.assertEqual(validate_secret_key(derived), derived)
        with self.assertRaises(ProclexError):
            derive_key_from_passphrase("x", b"short", iterations=100_000)
        with self.assertRaises(ProclexError):
            derive_key_from_passphrase("x", b"saltsalt", iterations=1000)

    def test_token_acl_is_per_token_and_does_not_burn_counters(self) -> None:
        acl = {1: {"kish"}}
        pkt_ok = cmd(T("kish"), ctr=1)
        pkt_unhalt = cmd(T("kish -neg"), ctr=2)
        _, toks, tracker = open_cmd(pkt_ok, acl=acl)
        self.assertEqual(toks, ["kish"])
        fresh = ReplayTracker()
        with self.assertRaises(ProclexError):  # `-neg` is a token like any other
            open_cmd(pkt_unhalt, fresh, acl=acl)
        self.assertEqual(fresh.streams, {})
        with self.assertRaises(ProclexError):  # a key with no ACL entry is denied when an ACL map is in force
            open_cmd(cmd(T("mora"), key=2, src=0xA001), acl=acl)

    def test_ack_roundtrip_replay_and_domain_separation(self) -> None:
        ack = pack_ack_envelope(key_id=2, src_node_id=0xA001, dst_node_id=0x1001, acked_ctr=1, status_code=7,
                                secret=K2, allowed_src_by_key_id=BIND)
        command = cmd(T("mora D3"), key=2, src=0xA001, ctr=1)
        tracker = ReplayTracker()
        hdr, status, tracker = unpack_ack_envelope(ack, secrets_by_key_id=SECRETS, expected_dst_node_id=0x1001,
                                                   replay_tracker=tracker, allowed_src_by_key_id=BIND)
        self.assertEqual((hdr.ctr, status), (1, 7))
        # Same node, same counter: the cmd stream is independent of the ack stream.
        _, toks, tracker = open_cmd(command, tracker)
        self.assertEqual(toks, T("mora D3"))
        with self.assertRaises(ProclexError):  # duplicate ACK
            unpack_ack_envelope(ack, secrets_by_key_id=SECRETS, expected_dst_node_id=0x1001,
                                replay_tracker=tracker, allowed_src_by_key_id=BIND)
        with self.assertRaises(ProclexError):  # a command is not an ACK and vice versa
            unpack_ack_envelope(command, secrets_by_key_id=SECRETS, expected_dst_node_id=0x1001,
                                replay_tracker=ReplayTracker(), allowed_src_by_key_id=BIND)
        with self.assertRaises(ProclexError):
            open_cmd(ack)

    def test_ack_cannot_target_broadcast(self) -> None:
        with self.assertRaises(ProclexError):
            pack_ack_envelope(key_id=1, src_node_id=0x2001, dst_node_id=0xFFFF, acked_ctr=1, status_code=0,
                              secret=K1, allowed_src_by_key_id=BIND)


# --------------------------------------------------------------------------- replay + persistence
class TestReplay(unittest.TestCase):
    def _feed(self, ctrs, window=64):
        st = SourceReplayState(window=window)
        out = []
        for c in ctrs:
            try:
                st = st.check_and_advance(c)
                out.append(True)
            except ProclexError:
                out.append(False)
        return out

    def test_window_accepts_reordered_rejects_duplicates_and_stale(self) -> None:
        self.assertEqual(self._feed([10, 9, 9, 11, 10, 75, 11, 12], window=64), [True, True, False, True, False, True, False, True])
        # 75 - 10 = 65 >= 64 -> ctr 10 is stale; 12 is inside the window and unseen.
        self.assertEqual(self._feed([100, 36], window=64), [True, False])
        self.assertEqual(self._feed([100, 37], window=64), [True, True])

    def test_streams_are_independent_per_kind_key_and_source(self) -> None:
        t = ReplayTracker()
        t = t.advance("cmd", 1, 0xA, 500).advance("cmd", 1, 0xB, 3).advance("ack", 1, 0xA, 500).advance("cmd", 2, 0xA, 3)
        self.assertEqual(len(t.streams), 4)
        with self.assertRaises(ProclexError):
            t.advance("cmd", 1, 0xB, 3)
        with self.assertRaises(ProclexError):
            t.advance("bogus", 1, 0xA, 1)

    def test_advance_is_functional(self) -> None:
        t0 = ReplayTracker()
        t1 = t0.advance("cmd", 1, 1, 5)
        self.assertEqual(t0.streams, {})
        self.assertEqual(t1.streams[("cmd", 1, 1)].highest_ctr, 5)

    def test_snapshot_round_trip_preserves_protection(self) -> None:
        t = ReplayTracker().advance("cmd", 1, 0x2001, 10).advance("cmd", 1, 0x2001, 9).advance("ack", 1, 0x2001, 4)
        data = t.to_dict()
        self.assertEqual(data["version"], SNAPSHOT_VERSION)
        restored = ReplayTracker.from_dict(data)
        self.assertEqual(restored.to_dict(), data)
        for ctr in (10, 9):
            with self.assertRaises(ProclexError):
                restored.advance("cmd", 1, 0x2001, ctr)
        restored.advance("cmd", 1, 0x2001, 8)  # unseen, inside window

    def test_snapshot_validation_fails_closed(self) -> None:
        good = ReplayTracker().advance("cmd", 1, 2, 5).to_dict()

        def mutate(**changes):
            d = copy.deepcopy(good)
            d["streams"][0].update(changes)
            return d

        bad_inputs = {
            "not a dict": [],
            "future version": {**good, "version": SNAPSHOT_VERSION + 1},
            "unknown kind": mutate(kind="bogus"),
            "missing kind": {k: v for k, v in mutate().items()} | {"streams": [{k: v for k, v in good["streams"][0].items() if k != "kind"}]},
            "bitmap wider than window": mutate(bitmap=1 << 200),
            "negative bitmap": mutate(bitmap=-1),
            "bitmap without highest": mutate(highest_ctr=None, bitmap=1),
            "ctr out of range": mutate(highest_ctr=1 << 32),
            "key_id out of range": mutate(key_id=0x10000),
            "float field": mutate(src_node_id=2.5),
            "bool field": mutate(key_id=True),
            "duplicate stream": {**good, "streams": [good["streams"][0], good["streams"][0]]},
            "streams not a list": {**good, "streams": {}},
            "bad window": {**good, "window": 0},
        }
        for name, data in bad_inputs.items():
            with self.subTest(case=name), self.assertRaises(ProclexError):
                ReplayTracker.from_dict(data)

    def test_legacy_snapshot_refused_unless_explicit(self) -> None:
        legacy = {"window": 64, "streams": [{"key_id": 1, "src_node_id": 0x2001, "highest_ctr": 9, "bitmap": 1}]}
        with self.assertRaises(ProclexError):
            ReplayTracker.from_dict(legacy)
        t = ReplayTracker.from_dict(legacy, allow_legacy=True)
        self.assertEqual(list(t.streams), [("cmd", 1, 0x2001)])
        self.assertEqual(t.to_dict()["version"], SNAPSHOT_VERSION)  # re-saving upgrades it

    def test_resync_is_forward_only_and_kills_everything_below(self) -> None:
        t = ReplayTracker()
        for c in (100, 101, 102):
            t = t.advance("cmd", 1, 0x2001, c)
        for rewind in (50, 100, 102):
            with self.subTest(rewind=rewind), self.assertRaises(ProclexError):
                t.resync_stream("cmd", 1, 0x2001, rewind)
        t2 = t.resync_stream("cmd", 1, 0x2001, 200)
        for dead in (102, 150, 199, 200, 137):
            with self.subTest(dead=dead), self.assertRaises(ProclexError):
                t2.advance("cmd", 1, 0x2001, dead)
        t2.advance("cmd", 1, 0x2001, 201)
        # The captured-packet scenario: a resync must never re-open ctr 102.
        with self.assertRaises(ProclexError):
            t.resync_stream("cmd", 1, 0x2001, 50).advance("cmd", 1, 0x2001, 102)

    def test_resync_of_unknown_stream_and_bad_kind(self) -> None:
        t = ReplayTracker().resync_stream("ack", 3, 4, 1000)
        with self.assertRaises(ProclexError):
            t.advance("ack", 3, 4, 1000)
        t.advance("ack", 3, 4, 1001)
        with self.assertRaises(ProclexError):
            ReplayTracker().resync_stream("nope", 1, 1, 1)
        with self.assertRaises(ProclexError):
            ReplayTracker().resync_stream("cmd", 1, 1, 1 << 32)


# --------------------------------------------------------------------------- engine semantics
def run(directive, **state):
    s = NodeState(**state)
    kinds = execute_directive(s, T(directive))
    return s, kinds


class TestEngineSemantics(unittest.TestCase):
    # -- accumulation / saturation
    def test_numeric_targets_accumulate(self) -> None:
        self.assertEqual(run("wait D3")[0].wait_val, 3)
        self.assertEqual(run("wait D1", wait_val=5)[0].wait_val, 6)  # NOT an assignment
        self.assertEqual(run("cyk", cyk_val=2)[0].cyk_val, 3)  # default step is 1
        self.assertEqual(run("vec D0", vec_val=4)[0].vec_val, 4)
        self.assertEqual(run("wait D3 -neg", wait_val=10)[0].wait_val, 7)

    def test_values_floor_at_zero_and_saturate(self) -> None:
        self.assertEqual(run("wait D4 -neg", wait_val=1)[0].wait_val, 0)
        self.assertEqual(run("mora D4 -neg", mora_count=1)[0].mora_count, 0)
        self.assertEqual(run("wait D4", wait_val=COUNTER_MAX - 1)[0].wait_val, COUNTER_MAX)
        self.assertEqual(run("mora D4", mora_count=COUNTER_MAX)[0].mora_count, COUNTER_MAX)
        self.assertEqual(run("kael D4", kael_count=COUNTER_MAX - 2)[0].kael_count, COUNTER_MAX)
        self.assertEqual(run("wait D4 rpt D4", wait_val=COUNTER_MAX - 3)[0].wait_val, COUNTER_MAX)

    # -- rpt
    def test_rpt_repeats_previous_step_n_more_times(self) -> None:
        self.assertEqual(run("wait D2 rpt D3")[0].wait_val, 8)  # 2 + 3*2   (v1.2.7 gave 11, v1.2.3 gave 5)
        self.assertEqual(run("vec D1 rpt D2", vec_val=1)[0].vec_val, 4)  # 1 + 1 + 2*1
        self.assertEqual(run("wait D2 rpt")[0].wait_val, 4)  # bare rpt == rpt D1
        self.assertEqual(run("wait D2 rpt D0")[0].wait_val, 2)  # rpt D0 is a no-op
        self.assertEqual(run("cyk D3 rpt D1")[0].cyk_val, 6)

    def test_rpt_follows_the_sign_of_the_previous_step(self) -> None:
        self.assertEqual(run("wait D3 -neg rpt D1", wait_val=10)[0].wait_val, 4)  # 10 - 3 - 3
        self.assertEqual(run("wait D2 rpt D1 -neg", wait_val=5)[0].wait_val, 5)  # +2, then undo once
        self.assertEqual(run("wait D2 rpt D3 -neg", wait_val=1)[0].wait_val, 0)  # floors at zero

    def test_rpt_is_clause_local_and_does_not_reclamp(self) -> None:
        self.assertEqual(run("wait D4 < D3")[0].wait_val, 3)  # clamp applies where it appears
        self.assertEqual(run("wait D4 < D3 rpt D1")[0].wait_val, 7)  # ...but is not re-applied by rpt
        s, _ = run("wait D2 & cyk D1 rpt D2")
        self.assertEqual((s.wait_val, s.cyk_val), (2, 3))  # rpt binds to cyk, its own clause's step

    # -- branching
    def test_failed_guard_stops_the_chain(self) -> None:
        s, ran = run("f green mora D2 f red l kish", health="green")
        self.assertEqual((ran, s.halted, s.mora_count), ([], False, 0))
        s, ran = run("f green mora D2 f red l kish", health="red")  # condition fails -> ELSE is legitimate
        self.assertEqual((ran, s.halted), (["ELSE"], True))
        s, ran = run("f green mora D2 f green l kish", health="green")
        self.assertEqual((ran, s.mora_count, s.halted), (["IF"], 2, False))

    def test_metric_conditions(self) -> None:
        self.assertEqual(run("f wait > D2 mora D1", wait_val=3)[0].mora_count, 1)
        self.assertEqual(run("f wait > D2 mora D1", wait_val=2)[0].mora_count, 0)
        self.assertEqual(run("f wait < D2 -neg mora D1", wait_val=5)[0].mora_count, 1)

    def test_plain_directive_reports_else(self) -> None:
        self.assertEqual(run("mora D1")[1], ["ELSE"])

    # -- halt
    def test_halted_node_gates_everything_except_unhalt(self) -> None:
        s, ran = run("mora D3", halted=True, mora_count=1)
        self.assertEqual((s.mora_count, s.halted, s.last_gated, ran), (1, True, True, ["ELSE"]))
        for d in ("rst", "clr", "rst -neg", "clr -neg", "tx", "all", "wait D2"):
            with self.subTest(directive=d):
                s, _ = run(d, halted=True, mora_count=4, wait_val=1)
                self.assertTrue(s.halted)
                self.assertEqual((s.mora_count, s.wait_val, s.tx_active, s.scope_all), (4, 1, False, False))

    def test_unhalt_runs_first_so_clause_order_never_matters(self) -> None:
        for d in ("kish -neg & mora D2", "mora D2 & kish -neg", "mora D2 kish -neg", "kish -neg mora D2"):
            with self.subTest(directive=d):
                s, _ = run(d, halted=True)
                self.assertEqual((s.halted, s.mora_count, s.last_gated), (False, 2, False))

    def test_halt_takes_effect_immediately_within_a_directive(self) -> None:
        s, _ = run("kish & mora D2")
        self.assertEqual((s.halted, s.mora_count, s.last_gated), (True, 0, True))
        s, _ = run("kish wait")  # same clause
        self.assertEqual((s.halted, s.wait_val), (True, 0))
        s, _ = run("mora D2 & kish & mora D3")
        self.assertEqual((s.halted, s.mora_count), (True, 2))
        s, _ = run("kish & clr", mora_count=5)  # clr must not be able to undo its own halt
        self.assertEqual((s.halted, s.mora_count), (True, 5))
        s, _ = run("kish & rst -neg & clr")
        self.assertTrue(s.halted)

    def test_halt_gate_applies_to_the_selected_branch_only(self) -> None:
        # IF selected but gated (no unhalt inside): the chain is still owned by the IF; ELSE must not run.
        s, ran = run("f green mora D1 l kish -neg", halted=True, health="green")
        self.assertEqual((s.halted, ran, s.last_gated), (True, ["IF"], True))
        # The ELSE branch can unhalt when the IF condition fails.
        s, ran = run("f red mora D1 l kish -neg", halted=True, health="green")
        self.assertEqual((s.halted, ran), (False, ["ELSE"]))
        s, ran = run("f green kish -neg & mora D2", halted=True, health="green")
        self.assertEqual((s.halted, s.mora_count), (False, 2))

    def test_kish_halts_and_gate_resets_per_directive(self) -> None:
        s = NodeState()
        execute_directive(s, T("kish"))
        self.assertTrue(s.halted)
        execute_directive(s, T("mora D3"))
        self.assertTrue(s.last_gated)
        execute_directive(s, T("kish -neg"))
        self.assertFalse(s.halted)
        self.assertFalse(s.last_gated)
        execute_directive(s, T("mora D3"))
        self.assertEqual(s.mora_count, 3)

    def test_baseline_snapshot_and_restore(self) -> None:
        s = NodeState()
        execute_directive(s, T("mora D2"))
        execute_directive(s, T("rst -neg"))  # snapshot
        execute_directive(s, T("mora D3"))
        execute_directive(s, T("clr -neg"))  # restore
        self.assertEqual(s.mora_count, 2)
        execute_directive(s, T("clr D3"))
        self.assertEqual(s.mora_count, 0)

    # -- persistence helper
    def test_persist_before_execute_and_fail_closed(self) -> None:
        events = []
        s = NodeState()
        tracker = ReplayTracker().advance("cmd", 1, 0x2001, 7)

        def persist(snapshot):
            events.append(("persist", s.mora_count))  # state must still be untouched here
            self.assertEqual(snapshot, tracker.to_dict())

        execute_with_persisted_tracker(s, T("mora D2"), tracker, persist)
        self.assertEqual(events, [("persist", 0)])
        self.assertEqual(s.mora_count, 2)

        def boom(_snapshot):
            raise OSError("disk full")

        with self.assertRaises(OSError):
            execute_with_persisted_tracker(s, T("mora D4"), tracker, boom)
        self.assertEqual(s.mora_count, 2)  # nothing executed


# --------------------------------------------------------------------------- property checks (seeded)
ALPHABET = [t for t in LEXICON.values() if t not in RESERVED_TOKENS]
FRAGMENTS = ["f", "l", "&", "-neg", "rpt", "<", ">", "wait", "cyk", "vec", "mora", "kish", "sig", "rx", "tx",
             "red", "green", "all", "self", "D0", "D1", "D2", "D3", "D4", "clr", "kael", "rst"]


def _random_valid_directives(rng, attempts):
    for _ in range(attempts):
        pool = FRAGMENTS if rng.random() < 0.7 else ALPHABET
        toks = [rng.choice(pool) for _ in range(rng.randint(1, 11))]
        try:
            compile_directive(toks)
        except ProclexError:
            continue
        yield toks


class TestProperties(unittest.TestCase):
    def test_replay_window_matches_reference_model(self) -> None:
        rng = random.Random(1234)

        def model(seq, window):
            hi, seen, out = None, set(), []
            for c in seq:
                ok = True if hi is None or c > hi else (False if hi - c >= window else c not in seen)
                out.append(ok)
                if ok:
                    seen.add(c)
                    hi = c if hi is None else max(hi, c)
            return out

        for _ in range(2000):
            window = rng.choice([1, 2, 8, 64])
            seq = [rng.randint(0, 40) for _ in range(rng.randint(1, 40))]
            st, got = SourceReplayState(window=window), []
            for c in seq:
                try:
                    st = st.check_and_advance(c)
                    got.append(True)
                except ProclexError:
                    got.append(False)
            self.assertEqual(got, model(seq, window), (window, seq))

    def test_frames_round_trip_for_random_valid_directives(self) -> None:
        for toks in _random_valid_directives(random.Random(7), 20000):
            self.assertEqual(unpack_frame(pack_frame(toks)), toks)

    def test_valid_directives_never_fail_at_runtime_and_counters_stay_in_range(self) -> None:
        rng = random.Random(99)
        n = 0
        for toks in _random_valid_directives(rng, 40000):
            s = NodeState(halted=rng.random() < 0.4, health=rng.choice(["green", "red"]), sig_active=rng.random() < 0.5,
                          tx_active=rng.random() < 0.5, rx_active=rng.random() < 0.5, wait_val=rng.randint(0, 6),
                          cyk_val=rng.randint(0, 6), vec_val=rng.randint(0, 6), mora_count=rng.choice([0, 3, COUNTER_MAX]))
            execute_directive(s, toks)  # must not raise
            for v in (s.wait_val, s.cyk_val, s.vec_val, s.mora_count, s.kael_count):
                self.assertTrue(0 <= v <= COUNTER_MAX, toks)
            n += 1
        self.assertGreater(n, 2000)

    def test_halted_node_without_unhalt_is_untouched(self) -> None:
        rng = random.Random(5)
        checked = 0
        for toks in _random_valid_directives(rng, 40000):
            if "kish" in toks and "-neg" in toks:
                continue  # may legitimately contain `kish -neg`; covered by explicit tests
            s = NodeState(halted=True, wait_val=2, mora_count=3)
            before = {k: v for k, v in vars(s).items() if k != "last_gated"}
            execute_directive(s, toks)
            after = {k: v for k, v in vars(s).items() if k != "last_gated"}
            self.assertEqual(before, after, toks)
            checked += 1
        self.assertGreater(checked, 2000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
