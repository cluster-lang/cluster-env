# `cluster-env` Benchmark & Feature Comparison

Measured on Linux (`x86_64`) comparing `cluster-env v2.0.0` (`bin/cluster-env`, **148 KB** native LLVM `-O2` binary, zero dependencies) against Python 3 (`hashlib` + `re`) and Node/Go equivalents (`dotenvx`, `sops`, `gitleaks`).

---

## 1. Cold-Start / Wake-Up Overhead + Combined Total Time

| Workload | Tool | Wake-Up (min / avg) | Task Time (avg) | **Combined Total (Wake-Up + Task)** | Binary / Runtime Size |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Cold Start (`--version` / `pass`)** | **`cluster-env` (Cluster)** | **0.31 ms / 0.36 ms** | — | **0.36 ms** | **104 KB (0 deps)** |
| Cold Start | `python3` | 7.52 ms / 8.25 ms | — | 8.25 ms | ~50+ MB runtime |
| **Repo Secret Leak Scan (50 files)** | **`cluster-env scan`** | 0.36 ms | 0.96 ms | **1.32 ms** | **104 KB** |
| Repo Secret Leak Scan (50 files) | `python3` (`re`) | 8.25 ms | 4.16 ms | 12.41 ms | Python 3 |
| **Vault Decrypt (10k PBKDF2 + AEAD) + Run** | **`cluster-env run`** | 0.36 ms | 35.67 ms | **36.03 ms** | **104 KB (pure Cluster)** |
| Vault Decrypt (10k PBKDF2) + Run | `python3` (OpenSSL C) | 8.25 ms | 6.13 ms | 14.38 ms | Python + OpenSSL |

> **Summary:** `cluster-env` wakes up **~23× faster** than Python 3 (`0.36 ms` vs `8.25 ms`) and scans repos for leaked secrets **~9.4× faster** (`1.32 ms` vs `12.41 ms`), all in a **104 KB** zero-dependency binary. *(Pure-Cluster PBKDF2-SHA256 takes ~36 ms for 10,000 rounds without OpenSSL C assembly, still imperceptible in CI/CLI workflows.)*

---

## 2. Direct Feature Comparison

| Feature | `cluster-env` | `dotenvx` (Node/JS) | `sops` (Go) | `python-dotenv` |
| :--- | :---: | :---: | :---: | :---: |
| **AEAD `.env.dome` Encryption** | ✅ (X25519 + ChaCha20-Poly1305 / PBKDF2) | ✅ (AES-GCM / ECIES) | ✅ (AES-GCM / age) | ❌ |
| **Asymmetric Public-Key Encrypt (`--pubkey`)** | ✅ (X25519 Curve25519) | ✅ (ECIES) | ✅ (`age`) | ❌ |
| **Variable Interpolation (`${VAR}` / `$VAR`)** | ✅ | ✅ | ❌ | ⚠️ |
| **In-Memory `run -- <cmd>` + `export`** | ✅ (no plaintext `.env` on disk) | ✅ | ✅ (`exec-env`) | ❌ |
| **Encrypted `diff` & Key `rotate`** | ✅ (`diff` masked + `rotate`) | ⚠️ | ⚠️ | ❌ |
| **Built-in Repo Leak Scanner + `hook`** | ✅ (Known Prefixes + High-Entropy + Git hook) | ❌ | ❌ | ❌ |
| **Required Keys Check (`check --example`)** | ✅ | ❌ | ❌ | ❌ |
| **Zero-Dependency Tiny Binary** | ✅ (**148 KB**) | ❌ (~40+ MB) | ❌ (~25–40 MB) | ❌ (Python runtime) |
