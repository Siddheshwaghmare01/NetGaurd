from web3 import Web3
import json
import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

def deploy_contract():
    # Connect to Ganache
    ganache_url = "http://127.0.0.1:7545"
    web3 = Web3(Web3.HTTPProvider(ganache_url))
    
    # Verify connection
    if not web3.is_connected():
        raise ConnectionError("Failed to connect to Ganache")
    
    # Set deployer account
    private_key = os.getenv('PRIVATE_KEY')
    if not private_key:
        raise ValueError("PRIVATE_KEY not found in .env file")
        
    account = web3.eth.account.from_key(private_key)
    web3.eth.default_account = account.address
    
    # Get the correct path to compiled contract
    current_dir = Path(__file__).parent
    build_dir = current_dir / "build" / "contracts"
    contract_path = build_dir / "AnomalyRegistry.json"
    
    # Verify path exists
    if not contract_path.exists():
        raise FileNotFoundError(
            f"Compiled contract not found at {contract_path}\n"
            "Did you run 'truffle compile' first?"
        )
    
    with open(contract_path) as f:
        contract_data = json.load(f)
    
    abi = contract_data['abi']
    bytecode = contract_data['bytecode']
    
    # Deploy contract
    Contract = web3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = Contract.constructor().transact({
        'from': account.address,
        'gas': 2000000,
        'gasPrice': web3.to_wei('50', 'gwei'),
    })
    
    tx_receipt = web3.eth.wait_for_transaction_receipt(tx_hash)
    
    # Save contract address
    config_path = current_dir.parent / "config.py"
    with open(config_path, 'w') as f:
        f.write(f"CONTRACT_ADDRESS = '{tx_receipt.contractAddress}'\n")
    
    return tx_receipt.contractAddress

if __name__ == "__main__":
    contract_address = deploy_contract()
    print(f"Contract deployed at: {contract_address}")