"""
Unidirectional Streaming Payment Channel
Author: Ren Ishida (2026)
"""

import time
import hashlib
from dataclasses import dataclass
from typing import List
from .wallet import AgentWallet, PICO_JOULES_PER_PCASH

DEFAULT_ENERGY_BOND_PJ = 10_000  # 10,000 Pico-Joules refundable anti-dust bond


@dataclass
class ChannelState:
    sequence: int
    transferred_pj: int
    signature: bytes
    timestamp: float
    memo: str


class StreamingChannel:
    def __init__(
        self,
        sender: AgentWallet,
        recipient_address: str,
        capacity_pcash: float,
        energy_bond_pj: int = DEFAULT_ENERGY_BOND_PJ,
    ):
        if capacity_pcash <= 0 or energy_bond_pj < 0:
            raise ValueError("Channel capacity must be strictly positive and energy bond non-negative.")
        self.sender = sender
        self.recipient_address = recipient_address
        self.capacity_pj = int(round(capacity_pcash * PICO_JOULES_PER_PCASH))
        self.energy_bond_pj = int(energy_bond_pj)

        self.channel_id = "chan_0x" + hashlib.sha256(
            self.sender.address.encode() + self.recipient_address.encode() + str(time.time()).encode()
        ).hexdigest()[:16]

        self.transferred_pj = 0
        self.sequence = 0
        self.states: List[ChannelState] = []
        self.is_closed = False

        total_lock = self.capacity_pj + self.energy_bond_pj
        if self.sender.balance_pj < total_lock:
            raise ValueError(
                f"Insufficient balance to open channel: need {total_lock} pJ, have {self.sender.balance_pj} pJ"
            )
        self.sender.balance_pj -= total_lock

    @property
    def remaining_capacity_pj(self) -> int:
        return self.capacity_pj - self.transferred_pj

    @property
    def remaining_capacity_pcash(self) -> float:
        return self.remaining_capacity_pj / PICO_JOULES_PER_PCASH

    @staticmethod
    def build_state_payload(channel_id: str, sequence: int, transferred_pj: int, memo: str = "") -> bytes:
        return f"ProofCash_Channel_v1:{channel_id}:{sequence}:{transferred_pj}:{memo}".encode("utf-8")

    def stream_micropayment(self, amount_pj: int, memo: str = "") -> ChannelState:
        """Generates a strictly positive, asymmetrically signed channel state update."""
        if self.is_closed:
            raise RuntimeError("Cannot stream: channel already closed.")
        if not isinstance(amount_pj, int) or amount_pj <= 0:
            raise ValueError("Micropayment amount_pj must be a strictly positive integer.")
        if self.transferred_pj + amount_pj > self.capacity_pj:
            raise ValueError(
                f"Channel capacity exceeded: remaining {self.remaining_capacity_pj} pJ, requested {amount_pj} pJ"
            )

        self.sequence += 1
        self.transferred_pj += amount_pj

        payload = self.build_state_payload(self.channel_id, self.sequence, self.transferred_pj, memo)
        signature = self.sender.sign_message(payload)

        state = ChannelState(
            sequence=self.sequence,
            transferred_pj=self.transferred_pj,
            signature=signature,
            timestamp=time.time(),
            memo=memo,
        )
        self.states.append(state)
        return state

    def verify_state(self, sender_public_key: bytes, state: ChannelState) -> bool:
        """Allows any recipient to verify a channel update using only the sender's public key."""
        payload = self.build_state_payload(self.channel_id, state.sequence, state.transferred_pj, state.memo)
        return AgentWallet.verify_with_pubkey(sender_public_key, payload, state.signature)

    def stream_tokens(self, token_count: int, rate_per_token_pj: int = 1_000) -> ChannelState:
        if not isinstance(token_count, int) or token_count <= 0:
            raise ValueError("token_count must be a strictly positive integer.")
        if not isinstance(rate_per_token_pj, int) or rate_per_token_pj <= 0:
            raise ValueError("rate_per_token_pj must be a strictly positive integer.")
        total_cost = token_count * rate_per_token_pj
        return self.stream_micropayment(total_cost, memo=f"Inference: {token_count} tokens")

    def tick_token(self, rate_pcash: str = "0.000001") -> ChannelState:
        rate_pj = int(round(float(rate_pcash) * PICO_JOULES_PER_PCASH))
        return self.stream_micropayment(rate_pj, memo="Token tick")

    def settle_on_chain(self, client=None) -> dict:
        """Closes channel locally and optionally submits settlement packet to proofcashd."""
        if self.is_closed:
            raise RuntimeError("Channel already closed.")

        self.is_closed = True
        unused_capacity = self.capacity_pj - self.transferred_pj
        self.sender.balance_pj += unused_capacity + self.energy_bond_pj

        latest_state = self.states[-1] if self.states else None
        tx_payload = {
            "channel_id": self.channel_id,
            "sender": self.sender.address,
            "sender_pubkey_hex": self.sender.public_key.hex(),
            "recipient": self.recipient_address,
            "final_payout_pj": self.transferred_pj,
            "final_payout_pcash": self.transferred_pj / PICO_JOULES_PER_PCASH,
            "bond_reclaimed_pj": self.energy_bond_pj,
            "total_micro_transactions": self.sequence,
            "latest_signature": latest_state.signature.hex() if latest_state else None,
            "settlement_type": "Local_Receipt" if client is None else "Submitted_To_Node_RPC",
        }
        if client is not None and latest_state is not None:
            tx_payload["rpc_response"] = client.broadcast_transaction(tx_payload)
        return tx_payload

    def export_l1_channel_open_spec(
        self,
        network: str = "testnet",
        opened_height: int = 0,
        dispute_window_blocks: int = 144,
        expiry_blocks: int = 4320,
    ) -> dict:
        """Exports the canonical ProofCash L1 `ChannelOpen` metadata (default 144-block ~24h dispute window)."""
        if dispute_window_blocks < 32:
            raise ValueError("dispute_window_blocks must be >= 32 (MAX_REORG_DEPTH).")
        chain_id = "PROOFCASH_TEST_1" if network.lower() == "testnet" else "PROOFCASH_MAIN_1"
        return {
            "action": "Open",
            "channel_id": self.channel_id,
            "chain_id": chain_id,
            "payer_pubkey_hex": self.sender.public_key.hex(),
            "recipient": self.recipient_address,
            "deposit_pj": self.capacity_pj,
            "dispute_window_blocks": dispute_window_blocks,
            "expiry_height": opened_height + expiry_blocks,
            "signature_scheme": "BabyJubjub_Schnorr_v1",
        }

    def export_l1_latest_voucher_spec(self, network: str = "testnet") -> dict:
        """Exports the highest-sequence cumulative voucher metadata for L1 ForceClose/dispute."""
        if not self.states:
            raise ValueError("No signed vouchers available in channel.")
        latest = self.states[-1]
        chain_id = "PROOFCASH_TEST_1" if network.lower() == "testnet" else "PROOFCASH_MAIN_1"
        return {
            "channel_id": self.channel_id,
            "chain_id": chain_id,
            "cumulative_amount_pj": latest.transferred_pj,
            "seq": latest.sequence,
            "payer_signature_hex": latest.signature.hex(),
            "signature_scheme": "BabyJubjub_Schnorr_v1",
        }

    def settle(self, client=None) -> dict:
        return self.settle_on_chain(client=client)

    def __repr__(self):
        return (
            f"<StreamingChannel {self.channel_id} "
            f"transferred={self.transferred_pj / PICO_JOULES_PER_PCASH:.6f}/"
            f"{self.capacity_pj / PICO_JOULES_PER_PCASH:.4f} PCASH states={self.sequence}>"
        )


StreamChannel = StreamingChannel
