# Contributing

Thank you for your interest in contributing to **NetGuard (Anomaly Detection Blockchain)**!

## Getting Started

1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feature/your-feature-name
   ```
2. Follow the setup instructions in [README.md](README.md) to configure your local Python environment, Ganache instance, and `.env` file.
3. Never commit secrets (`.env`), virtual environments, local logs, or large dataset files.

## Verification Before Opening a Pull Request

- Run the blockchain diagnostics (with Ganache running and contract deployed):
  ```bash
  python backend/blockchain/diagnose_blockchain.py
  ```
- Run the LSTM diagnostics:
  ```bash
  python backend/ml_model/diagnose_lstm.py
  ```
- Run the end-to-end pipeline verification (with Flask running):
  ```bash
  python full_pipeline_test.py
  ```
- If modifying `AnomalyRegistry.sol`, recompile with `truffle compile` and redeploy with `python backend/blockchain/deploy.py`.

## Pull Request Guidelines

- Keep changes focused and well-documented.
- Describe the motivation, implementation summary, and test steps in your pull request description.
