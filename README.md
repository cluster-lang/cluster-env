# `cluster-env` — Encrypted `.env.dome`, Leak Scanner & Secret Injector

`cluster-env` is a **104 KB** zero-dependency native CLI tool written in pure **Cluster** (`cl`) that replaces `dotenvx`, `sops`, and `gitleaks` for `.env` management:

- **Authenticated Encryption (`.env.dome`)**: Encrypts `.env` files with **PBKDF2-HMAC-SHA256** (10,000 iterations) + **ChaCha20-Poly1305 AEAD** (`std.kdf`). The `.dome` format seals your real keys inside—safe to commit `.env.dome` to Git!
- **In-Memory Secret Injection (`run -- <cmd>`)**: Decrypts `.env.dome` in memory and injects variables directly into child processes (`sys_env_set`) without ever writing plaintext `.env` to disk.
- **Repo Secret Leak Scanner (`scan`)**: Scans source trees for leaked AWS keys (`AKIA...`), GitHub PATs (`ghp_`, `github_pat_`), Stripe keys (`sk_live_`), OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), Google (`AIza...`), Slack tokens (`xoxb-`), and private keys—with redacted previews.
- **Multi-Environment Slots (`--env`)** + `keygen`, `set`, `get`, and `check --example .env.example`.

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
