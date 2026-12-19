# Agent-ProofCash SDK (`agent-proofcash`)

Zero-dependency Python SDK for NIST P-256 signed machine-to-machine payment channels and `proofcashd` JSON-RPC queries.

> **Status:** Pre-Audit Testnet SDK (`v0.1.0`). Real on-chain settlement requires an active `proofcashd` node endpoint (`http://127.0.0.1:8332`).

```python
from agent_proofcash import ProofCashAgent, StreamChannel

agent = ProofCashAgent(rpc_url="http://127.0.0.1:8332", initial_balance_pj=2_000_000_000_000)
channel = agent.open_streaming_channel(
    target_agent_uri="tpc1q_worker_node_01",
    capacity_pcash=1.0,
    energy_bond_pj=10_000,
)
state = channel.tick_token(rate_pcash="0.000001")
assert channel.verify_state(agent.wallet.public_key, state)
```
