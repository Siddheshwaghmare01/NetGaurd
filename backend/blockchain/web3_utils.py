# web3_utils.py — complete final version
from web3 import Web3
from web3.logs import DISCARD
import json
import os
import threading
from dotenv import load_dotenv
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))
from config import CONTRACT_ADDRESS

load_dotenv()


class BlockchainUtils:
    def __init__(self):
        self.ganache_url = "http://127.0.0.1:7545"
        self.web3 = Web3(Web3.HTTPProvider(self.ganache_url))

        if not self.web3.is_connected():
            raise ConnectionError("Failed to connect to Ganache")

        self.private_key = os.getenv('PRIVATE_KEY')
        if not self.private_key:
            raise ValueError("PRIVATE_KEY not found in .env file")

        self.account = self.web3.eth.account.from_key(self.private_key)
        self._nonce_lock = threading.Lock()

        # Load contract ABI
        contract_path = (Path(__file__).parent
                         / "build" / "contracts" / "AnomalyRegistry.json")
        if not contract_path.exists():
            raise FileNotFoundError(
                f"Compiled contract not found at {contract_path}\n"
                "Run: truffle compile"
            )

        with open(contract_path) as f:
            contract_data = json.load(f)

        self.abi              = contract_data['abi']
        self.contract_address = CONTRACT_ADDRESS
        self.contract         = self.web3.eth.contract(
            address=self.contract_address,
            abi=self.abi
        )
        # In BlockchainUtils.__init__(), after self.contract is set:
        on_chain_owner = self.contract.functions.owner().call()
        if on_chain_owner.lower() != self.account.address.lower():
            raise ValueError(
                f"Account mismatch!\n"
                f"  Signing account : {self.account.address}\n"
                f"  Contract owner  : {on_chain_owner}\n"
                "Re-deploy with the correct PRIVATE_KEY, or fund the owner account."
            )
        print(f"[blockchain] ✅ Owner verified: {self.account.address}")

        # Session baseline — only show anomalies from THIS Flask session
        # in the Gradio history tab. Resets cleanly on every restart.
        self._session_start_index = self._safe_get_count()
        print(f"[blockchain] ✅ Connected — "
              f"session_start_index={self._session_start_index}  "
              f"total_on_chain={self._session_start_index}")

    # ─────────────────────────────────────────────────────────────────────────
    # Internal helpers
    # ─────────────────────────────────────────────────────────────────────────

    def _safe_get_count(self) -> int:
        """Get anomaly count without raising — returns 0 on any error."""
        try:
            return self.contract.functions.getAnomalyCount().call()
        except Exception as e:
            print(f"[blockchain] Warning: could not get anomaly count: {e}")
            return 0

    # ─────────────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────────────

    def get_anomaly_count(self) -> int:
        """Total anomalies ever recorded on-chain."""
        return self._safe_get_count()

    def get_session_anomaly_count(self) -> int:
        """Anomalies logged since this Flask session started."""
        return max(0, self._safe_get_count() - self._session_start_index)

    def reset_session(self):
        """Reset session baseline to 0 — shows all historical anomalies."""
        self._session_start_index = 0
        print("[blockchain] Session reset — showing all historical anomalies.")

    # ─────────────────────────────────────────────────────────────────────────

    def get_all_anomalies(self,
                          session_only: bool = True,
                          limit: int = 50) -> list:
        """
        Fetch anomalies from the blockchain.

        Args:
            session_only: True  → only anomalies since last Flask restart
                          False → all historical anomalies
            limit:        Max number of recent entries to return (avoids
                          slowdown when chain has thousands of records)
        """
        try:
            total = self._safe_get_count()

            if total == 0:
                return []

            start = self._session_start_index if session_only else 0

            # Cap to `limit` most recent entries within the chosen range
            effective_start = max(start, total - limit)

            if effective_start >= total:
                return []

            anomalies = []
            for i in range(effective_start, total):
                try:
                    a = self.contract.functions.getAnomaly(i).call()
                    anomalies.append({
                        'id':            i,
                        'timestamp':     a[0],
                        'sourceIp':      a[1],
                        'destinationIp': a[2],
                        'anomalyType':   a[3],
                        'severity':      a[4],
                        'details':       a[5],
                    })
                except Exception as e:
                    print(f"[blockchain] Error fetching anomaly {i}: {e}")
                    continue

            # Newest first
            return list(reversed(anomalies))

        except Exception as e:
            print(f"[blockchain] Error in get_all_anomalies: {e}")
            return []

    # ─────────────────────────────────────────────────────────────────────────

    def log_anomaly(self,
                    source_ip:    str,
                    dest_ip:      str,
                    anomaly_type: str,
                    severity:     int,
                    details:      str):
        """
        Thread-safe anomaly logging.
        Uses a nonce lock so parallel capture threads don't collide.
        """
        with self._nonce_lock:
            try:
                nonce = self.web3.eth.get_transaction_count(
                    self.account.address, 'pending'
                )
                tx = self.contract.functions.logAnomaly(
                    source_ip, dest_ip, anomaly_type, severity, details
                ).build_transaction({
                    'chainId':  1337,
                    'gas':      500000,
                    'gasPrice': self.web3.to_wei('50', 'gwei'),
                    'nonce':    nonce,
                    'from':     self.account.address,
                })

                signed = self.web3.eth.account.sign_transaction(
                    tx, self.private_key
                )

                # Compatible with web3.py v5 and v6
                raw_tx = getattr(
                    signed, 'raw_transaction',
                    getattr(signed, 'rawTransaction', None)
                )
                if raw_tx is None:
                    raise AttributeError(
                        "Cannot find raw transaction bytes on signed object"
                    )

                tx_hash = self.web3.eth.send_raw_transaction(raw_tx)

            except Exception as e:
                print(f"[blockchain] ❌ Failed to send transaction: {e}")
                raise

        # Wait for mining OUTSIDE the lock
        receipt = self.web3.eth.wait_for_transaction_receipt(
            tx_hash, timeout=60
        )

        if receipt is None:
            raise RuntimeError(f"Receipt is None for TX: {tx_hash.hex()}")

        if receipt.status == 0:
            raise RuntimeError(f"Transaction reverted: {tx_hash.hex()}")


        # Decode and log the event
        # Replace the event decode block in log_anomaly():
        try:
            logs = self.contract.events.AnomalyLogged().process_receipt(
                receipt, errors=DISCARD
            )
            if logs:
                args = logs[0]['args']
                print(f"[blockchain] ✅ AnomalyLogged id={args['id']} "
                      f"type={args['anomalyType']} severity={args['severity']} "
                      f"tx={tx_hash.hex()[:16]}...")
            else:
                if receipt.logs:
                    print(f"[blockchain] ✅ TX mined, {len(receipt.logs)} log(s) "
                          f"— ABI mismatch? Re-run truffle compile + deploy.")
                else:
                    print(f"[blockchain] ⚠️  No logs emitted — possible revert or wrong owner.")
        except Exception as e:
            print(f"[blockchain] Event decode warning: {e}")

        return receipt   # ← ADD THIS — was missing entirely