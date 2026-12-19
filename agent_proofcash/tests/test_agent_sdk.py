"""
Unit Tests for Agent-ProofCash SDK
Author: Ren Ishida (2026)
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent_proofcash import (
    AgentWallet,
    ProofCashClient,
    ProofCashAgent,
    StreamingChannel,
    StreamChannel,
    stream_inference,
    PICO_JOULES_PER_PCASH,
)


class TestAgentProofCash(unittest.TestCase):
    def test_wallet_zero_default_balance_and_asymmetric_ecdsa(self):
        wallet = AgentWallet.generate()
        self.assertTrue(wallet.address.startswith("tpc1q"))
        self.assertEqual(wallet.balance_pj, 0)
        self.assertEqual(len(wallet.public_key), 65)

        message = b"proofcash_machine_payload_42"
        sig = wallet.sign_message(message)
        # Verify independently using ONLY public_key
        self.assertTrue(AgentWallet.verify_with_pubkey(wallet.public_key, message, sig))
        self.assertFalse(AgentWallet.verify_with_pubkey(wallet.public_key, b"wrong_message", sig))

        other_wallet = AgentWallet.generate()
        self.assertFalse(AgentWallet.verify_with_pubkey(other_wallet.public_key, message, sig))

    def test_ephemeral_session_key(self):
        wallet = AgentWallet.generate()
        sk, pk = wallet.derive_ephemeral_session_key(timeout_blocks=72)
        self.assertEqual(len(sk), 64)
        self.assertTrue(pk.startswith("04"))
        self.assertEqual(len(pk), 130)

    def test_rejects_negative_and_zero_micropayments(self):
        wallet = AgentWallet.generate(initial_balance_pj=5 * PICO_JOULES_PER_PCASH)
        channel = StreamingChannel(wallet, "tpc1q_recipient_gpu", capacity_pcash=1.0)
        with self.assertRaises(ValueError):
            channel.stream_micropayment(-1000)
        with self.assertRaises(ValueError):
            channel.stream_micropayment(0)
        with self.assertRaises(ValueError):
            channel.stream_tokens(-5)

    def test_streaming_channel_lifecycle_and_public_verification(self):
        wallet = AgentWallet.generate(initial_balance_pj=10 * PICO_JOULES_PER_PCASH)
        initial_bal = wallet.balance_pj

        channel = StreamingChannel(
            sender=wallet,
            recipient_address="tpc1q_recipient_gpu",
            capacity_pcash=5.0,
            energy_bond_pj=10_000,
        )
        self.assertEqual(wallet.balance_pj, initial_bal - (5 * PICO_JOULES_PER_PCASH) - 10_000)

        s1 = channel.stream_micropayment(1_000_000, memo="call 1")
        self.assertTrue(channel.verify_state(wallet.public_key, s1))

        s2 = channel.stream_tokens(500, rate_per_token_pj=1_000)
        self.assertEqual(channel.transferred_pj, 1_500_000)
        self.assertTrue(channel.verify_state(wallet.public_key, s2))

        settlement = channel.settle_on_chain()
        self.assertEqual(settlement["total_micro_transactions"], 2)
        self.assertEqual(settlement["final_payout_pj"], 1_500_000)
        self.assertEqual(wallet.balance_pj, initial_bal - 1_500_000)

    def test_client_fails_closed_when_offline(self):
        offline = ProofCashClient(rpc_url="http://127.0.0.1:59999", allow_mock=False)
        with self.assertRaises(ConnectionError):
            offline.get_blockchain_info()

        agent = ProofCashAgent(initial_balance_pj=2 * PICO_JOULES_PER_PCASH, allow_mock=True)
        ch = agent.open_streaming_channel("tpc1q_agent", capacity_pcash=1.0)
        st = ch.tick_token("0.000001")
        self.assertGreater(st.transferred_pj, 0)
        self.assertIs(StreamChannel, StreamingChannel)

    def test_stream_inference_decorator(self):
        wallet = AgentWallet.generate(initial_balance_pj=2 * PICO_JOULES_PER_PCASH)
        channel = StreamingChannel(wallet, "tpc1q_model", 1.0)

        @stream_inference(channel, rate_per_token_pj=1_000)
        def mock_llm_inference(prompt):
            return "This is a sixteen-character test output."

        response, state = mock_llm_inference("Hello")
        self.assertEqual(response, "This is a sixteen-character test output.")
        self.assertGreater(state.transferred_pj, 0)


if __name__ == "__main__":
    unittest.main()
