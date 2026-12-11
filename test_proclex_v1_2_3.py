import unittest
import proclex_v1_2_3 as p3


class TestProclexV123(unittest.TestCase):
    def test_lexicon_and_reserved_slots(self):
        self.assertEqual(len(p3.LEXICON), 32)
        self.assertEqual(len(set(p3.LEXICON.values())), 32)
        self.assertEqual(p3.LEXICON[0], "res0")
        self.assertEqual(p3.LEXICON[5], "rpt")
        self.assertEqual(p3.LEXICON[21], "rst")
        self.assertEqual(p3.RESERVED_TOKENS, {"res0", "res28", "res29", "res30", "res31"})

        for res_tok in sorted(p3.RESERVED_TOKENS):
            with self.assertRaises(p3.ProclexError):
                p3.validate_tokens([res_tok])

    def test_conditional_teardown(self):
        st = p3.NodeState(
            health="red",
            signal_active=True,
            rx_active=True,
            tx_active=True,
            monitoring=True,
            waiting_cycles=4,
            cycling_count=2,
        )
        st.execute(["f", "sig", "red", "kish"])
        self.assertFalse(st.session_active)
        self.assertFalse(st.rx_active)
        self.assertFalse(st.tx_active)
        self.assertFalse(st.monitoring)
        self.assertEqual(st.waiting_cycles, 0)
        self.assertEqual(st.cycling_count, 0)

    def test_scope_repeat_reset_and_negation(self):
        st = p3.NodeState()
        st.execute(["rst", "-neg", "&", "wait", "D2", "rpt", "D3", "&", "clr", "-neg"])
        self.assertEqual(st.baseline_health, "green")
        self.assertEqual(st.waiting_cycles, 5)
        self.assertEqual(st.repeat_count, 3)
        self.assertTrue(st.cloaked)

        st.execute(["kael", "D4", "&", "all", "&", "mora"])
        self.assertEqual(st.health, "red")
        self.assertEqual(st.scope, "all")
        self.assertTrue(st.monitoring)
        self.assertGreaterEqual(st.broadcast_count, 1)

        st.execute(["rst", "D1"])
        self.assertEqual(st.health, "green")
        self.assertEqual(st.scope, "self")
        self.assertFalse(st.cloaked)
        self.assertFalse(st.monitoring)
        self.assertTrue(st.session_active)
        self.assertEqual(st.waiting_cycles, 1)
        self.assertEqual(st.cycling_count, 1)
        self.assertEqual(st.repeat_count, 1)

    def test_branching_guards_and_metric_conditions(self):
        st = p3.NodeState(health="red", signal_active=False, waiting_cycles=1, cycling_count=5)
        st.execute([
            "f", "sig", "kish",
            "l", "f", "wait", "<", "D2", "mora", "D3",
            "l", "clr", "-neg",
        ])
        self.assertTrue(st.monitoring)
        self.assertEqual(st.last_data["mora"], 3)
        self.assertFalse(st.cloaked)

        guard_pass = p3.NodeState(health="green", signal_active=True)
        guard_pass.execute(["mora", "D3", "f", "green", "sig"])
        self.assertTrue(guard_pass.monitoring)

        guard_block = p3.NodeState(health="red", signal_active=True)
        guard_block.execute(["mora", "D3", "f", "green", "sig"])
        self.assertFalse(guard_block.monitoring)

    def test_framing_and_malformed_inputs(self):
        tokens = ["f", "sig", "red", "kish", "l", "all", "&", "mora", "D2", "rpt", "D1"]
        frame = p3.pack_frame(tokens)
        self.assertEqual(p3.unpack_frame(frame), tokens)
        self.assertIn("IF (sig AND red) -> [kish]", p3.format_directive(tokens))

        with self.assertRaises(p3.ProclexError):
            p3.pack_frame([])

        with self.assertRaises(p3.ProclexError):
            p3.pack_frame(["mora"] * 256)

        one_tok = p3.pack_frame(["mora"])
        bad_pad = bytes([1, one_tok[1] | 0x01])
        with self.assertRaises(p3.ProclexError):
            p3.unpack_frame(bad_pad)

        for bad in [
            ["F", "sig", "red", "kish"],
            ["f", "rx", "&", "tx", "mora"],
            ["-neg", "mora"],
            ["mora", "-neg", "-neg"],
            ["mora", "D1", "D2"],
            ["D1", "mora"],
            ["wait", "<", ">", "D2"],
        ]:
            with self.assertRaises(p3.ProclexError):
                p3.compile_directive(bad)


if __name__ == "__main__":
    unittest.main()
