# `cluster-env` — Encrypted `.env.dome`, Leak Scanner & Secret Injector

> **Status:** This project is under active development — new features will be continuously added over time, and it is **ready for testing and real-world use**.

`cluster-env` v2.0.0 is a **148 KB** zero-dependency native CLI tool written in pure **Cluster** (`cl`) that replaces `dotenvx`, `sops`, `age`, and `gitleaks` for `.env` management:

- **Symmetric & Asymmetric `.env.dome` Encryption**: Supports both **X25519 public-key encryption** (`keygen --asym` / `--pubkey`, so devs/CI can encrypt without holding the private decryption key) and **PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 AEAD**.
- **In-Memory Injection & `${VAR}` Interpolation**: `run -- <cmd>` and `export` decrypt `.env.dome` in RAM, expand `${VAR}` / `$VAR` references, and inject into child processes with zero plaintext written to disk.
- **Encrypted `diff`, Key `rotate` & Git `hook`**: Safely diff two `.dome` files (masked by default), rotate keys in one command, and install a `.git/hooks/pre-commit` guard.
- **Repo Leak Scanner (`scan`)**: Detects AWS, GitHub, Stripe, OpenAI, Anthropic, Google, Slack, private keys, and high-entropy hardcoded secret assignments.

---

## Quick Usage

```bash
# 1. Generate a 256-bit master key (saved to .env.keys — keep out of Git!)
cluster-env keygen --env production

# 2. Encrypt .env into .env.dome (safe to commit to Git)
cluster-env encrypt .env -o .env.dome --env production

# 3. Run any command with decrypted secrets injected in memory
cluster-env run --env production -- node server.js

# 4. Scan your repo for accidentally hardcoded API keys (CI pre-commit check)
cluster-env scan .

# 5. Verify all keys from .env.example are present
cluster-env check .env --example .env.example
```

---

## Building & Testing

```bash
# Build native Linux binary
cl build --llvm -O2 src/main.cl -o bin/cluster-env

# Run full test suite (22 assertions)
bash tests/run_all.sh
```

Cross-platform artifacts:
- Linux (`x86_64`): `bin/cluster-env` (`104 KB`)
- Windows (`x86_64`): `bin/cluster-env.exe` (`149 KB`)
- macOS (`arm64`): `dist/darwin-arm64/cluster-env.o` (linked via `.github/workflows/release.yml`)

---

## License

Non-Commercial License — Copyright (c) 2026 `zk-mohammad` (`zk-mohammad@proton.me`). See [LICENSE](LICENSE).
