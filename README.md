# Shamir Deadman

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/shamir-deadman/](https://subratsahu3.github.io/shamir-deadman/)

Zero-dependency **GF(256) Shamir's Secret Sharing** & cryptographic dead-man switch recovery vault.

## Features
- **GF(256) Byte-Wise Polynomial Splitting:** Uses the AES finite field (`0x11B`) and OS CSPRNG (`secrets.randbelow`) to split secrets of any length into verifiable `K-of-N` shares (`sdm1:...`).
- **SHA-256 Share Integrity Verification:** Detects truncated, mismatched, or tampered shares before reconstruction.
- **HMAC-SHA256 Dead-Man Heartbeat Policy:** Tracks check-in windows and triggers recovery eligibility when `missed_windows >= max_missed_windows`.
- **100% Client-Side Browser Vault:** Split and reconstruct `sdm1:` shares directly in the browser using Web Crypto (`crypto.getRandomValues` + `crypto.subtle`) — compatible with the Python CLI.

## Quick Start

```bash
pip install -e .
shamir-deadman split "master-recovery-key" -k 3 -n 5
shamir-deadman combine sdm1:... sdm1:... sdm1:...
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`
