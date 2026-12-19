"""
ProofCash Node RPC Client
Connects to proofcashd daemon via JSON-RPC. Raises ConnectionError when offline
unless explicit `allow_mock=True` simulation mode is requested.
"""

import json
import urllib.request
import urllib.error
from typing import Dict, Any, Optional
from .wallet import AgentWallet
from .channel import StreamingChannel


class ProofCashClient:
    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:8332",
        auth: Optional[tuple] = None,
        allow_mock: bool = False,
    ):
        self.rpc_url = rpc_url
        self.auth = auth
        self.allow_mock = allow_mock

    def _call(self, method: str, params: list = None) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params or [],
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=data,
            headers={"Content-Type": "application/json"},
        )

        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                res_data = json.loads(response.read().decode("utf-8"))
                if "error" in res_data and res_data["error"] is not None:
                    raise RuntimeError(f"RPC Error: {res_data['error']}")
                return res_data.get("result")
        except (urllib.error.URLError, ConnectionRefusedError, TimeoutError, OSError) as exc:
            if not self.allow_mock:
                raise ConnectionError(
                    f"ProofCash RPC daemon unreachable at {self.rpc_url}: {exc}"
                ) from exc
            return self._local_mock_call(method, params or [])

    def _local_mock_call(self, method: str, params: list) -> Any:
        if method == "getblockchaininfo":
            return {
                "chain": "testnet-mock",
                "blocks": 0,
                "mode": "explicit_local_mock",
            }
        elif method == "sendrawtransaction":
            return {"accepted": False, "mode": "explicit_local_mock"}
        return {}

    def get_blockchain_info(self) -> Dict[str, Any]:
        return self._call("getblockchaininfo")

    def broadcast_transaction(self, tx_payload: Any) -> Any:
        return self._call("sendrawtransaction", [tx_payload])


class ProofCashAgent(ProofCashClient):
    """High-level agent wrapper matching documented quickstart API."""

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:8332",
        private_key_hex: Optional[str] = None,
        initial_balance_pj: int = 0,
        allow_mock: bool = False,
    ):
        super().__init__(rpc_url=rpc_url, allow_mock=allow_mock)
        self.wallet = AgentWallet(private_key_hex=private_key_hex, initial_balance_pj=initial_balance_pj)

    def open_streaming_channel(
        self,
        target_agent_uri: str,
        capacity_pcash: float = 1.0,
        energy_bond_pj: int = 10_000,
    ) -> StreamingChannel:
        return StreamingChannel(
            sender=self.wallet,
            recipient_address=target_agent_uri,
            capacity_pcash=capacity_pcash,
            energy_bond_pj=energy_bond_pj,
        )
