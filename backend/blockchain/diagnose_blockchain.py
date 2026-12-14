# diagnose_blockchain.py — full corrected version
from web3 import Web3
import json, os, sys
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# ── Fix: add project root to path so config.py is findable ──────────────────
# Script is at: backend/blockchain/diagnose_blockchain.py
# config.py is at: project_root/config.py
PROJECT_ROOT = Path(__file__).parent.parent.parent  # go up 3 levels
sys.path.insert(0, str(PROJECT_ROOT))

print(f"[debug] Project root : {PROJECT_ROOT}")
print(f"[debug] config.py exists? : {(PROJECT_ROOT / 'config.py').exists()}")

# ── Connect to Ganache ───────────────────────────────────────────────────────
ganache_url = "http://127.0.0.1:7545"
web3 = Web3(Web3.HTTPProvider(ganache_url))

if not web3.is_connected():
    print("❌  Ganache is not running. Start it first.")
    sys.exit(1)

private_key = os.getenv('PRIVATE_KEY')
account     = web3.eth.account.from_key(private_key)

print(f"\n=== ACCOUNT DIAGNOSTICS ===")
print(f"Signing account address  : {account.address}")
print(f"Account is in Ganache?   : {account.address in web3.eth.accounts}")
print(f"Account ETH balance      : {web3.from_wei(web3.eth.get_balance(account.address), 'ether')} ETH")

# ── Load CONTRACT_ADDRESS ────────────────────────────────────────────────────
try:
    from config import CONTRACT_ADDRESS
    print(f"\n[debug] CONTRACT_ADDRESS from config.py : {CONTRACT_ADDRESS}")
except ImportError:
    print("\n❌  config.py not found or CONTRACT_ADDRESS missing.")
    print(f"    Expected location: {PROJECT_ROOT / 'config.py'}")
    print("    Run deploy.py first to generate it:")
    print("      python backend/blockchain/deploy.py")
    sys.exit(1)

# ── Load contract ABI ────────────────────────────────────────────────────────
contract_path = Path(__file__).parent / "build" / "contracts" / "AnomalyRegistry.json"

if not contract_path.exists():
    print(f"\n❌  Compiled contract not found at: {contract_path}")
    print("    Run: truffle compile")
    sys.exit(1)

with open(contract_path) as f:
    abi = json.load(f)["abi"]

contract = web3.eth.contract(address=CONTRACT_ADDRESS, abi=abi)

# ── Contract ownership check ─────────────────────────────────────────────────
print(f"\n=== CONTRACT DIAGNOSTICS ===")
print(f"Contract address         : {CONTRACT_ADDRESS}")

try:
    on_chain_owner = contract.functions.owner().call()
    print(f"Contract owner (on-chain): {on_chain_owner}")
    owner_matches = on_chain_owner.lower() == account.address.lower()
    print(f"Our account matches?     : {owner_matches}")
except Exception as e:
    print(f"❌  Could not call owner(): {e}")
    print("    The contract may not be deployed at this address.")
    print("    Run deploy.py again and check config.py is updated.")
    sys.exit(1)

# ── Branch on owner match ────────────────────────────────────────────────────
if not owner_matches:
    print("\n❌  OWNER MISMATCH — this is why no events appear in Ganache!")
    print(f"   Contract owner : {on_chain_owner}")
    print(f"   Your account   : {account.address}")
    print()
    print("   HOW TO FIX (choose one):")
    print("   A) Redeploy the contract using the account matching your .env PRIVATE_KEY:")
    print("        python backend/blockchain/deploy.py")
    print()
    print("   B) Update .env PRIVATE_KEY to the private key of the contract owner.")
    print("      In Ganache Desktop, click the 🔑 key icon next to the owner account.")
    print(f"      Owner address to look up: {on_chain_owner}")
    sys.exit(1)

# ── Owner matches: fire a live test transaction ───────────────────────────────
print("\n✅  Owner matches — sending a live logAnomaly transaction...")

try:
    nonce = web3.eth.get_transaction_count(account.address, 'pending')

    tx = contract.functions.logAnomaly(
        "192.168.1.100",     # source IP
        "10.0.0.1",          # destination IP
        "Port_Scan",         # anomaly type
        3,                   # severity (1-5)
        "diagnostic test"    # details
    ).build_transaction({
        'chainId': 1337,
        'gas': 200000,
        'gasPrice': web3.to_wei('50', 'gwei'),
        'nonce': nonce,
        'from': account.address,
    })

    signed    = web3.eth.account.sign_transaction(tx, private_key)
    raw_tx    = getattr(signed, 'raw_transaction',
                getattr(signed, 'rawTransaction', None))
    tx_hash   = web3.eth.send_raw_transaction(raw_tx)
    receipt   = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)

    print(f"\n=== TRANSACTION RESULT ===")
    print(f"TX Hash  : {tx_hash.hex()}")
    print(f"Status   : {'✅ SUCCESS (status=1)' if receipt.status == 1 else '❌ REVERTED (status=0)'}")
    print(f"Gas used : {receipt.gasUsed}")

    if receipt.status == 1:
        # Decode the emitted event
        logs = contract.events.AnomalyLogged().process_receipt(receipt)
        if logs:
            args = logs[0]['args']
            print(f"\n=== EVENT DECODED ===")
            print(f"  Anomaly ID   : {args['id']}")
            print(f"  Timestamp    : {args['timestamp']}")
            print(f"  Source IP    : {args['sourceIp']}")
            print(f"  Dest IP      : {args['destinationIp']}")
            print(f"  Anomaly Type : {args['anomalyType']}")
            print(f"  Severity     : {args['severity']}")
            print()
            print("✅  Event confirmed! Check Ganache Desktop:")
            print("    → Click the TX hash in the 'Transactions' tab")
            print("    → Scroll down to 'Logs / Events' section")
            print("    → You should see AnomalyLogged with the above fields")
        else:
            print("\n⚠️  TX succeeded but event could not be decoded.")
            print("    Possible cause: ABI in the JSON file is outdated.")
            print("    Run: truffle compile   then re-run this script.")
    else:
        print("\n❌  Transaction reverted on-chain.")
        print("    Even though owner matches, the TX was rejected.")
        print("    Check: is the contract address in config.py current?")
        print("    Ganache may have been restarted — redeploy and try again.")

    # ── Final anomaly count ───────────────────────────────────────────────────
    count = contract.functions.getAnomalyCount().call()
    print(f"\nTotal anomalies on-chain : {count}")

except Exception as e:
    print(f"\n❌  Transaction error: {e}")
    print("    If this says 'insufficient funds', your account needs ETH.")
    print("    If Ganache was just restarted, run deploy.py again.")