#!/usr/bin/env bash
set -u

BIN="./bin/cluster-env"
TMP="tests/tmp_out"
rm -rf "$TMP"
mkdir -p "$TMP/repo/src"

pass=0
fail=0

assert_eq() {
    local desc="$1" got="$2" exp="$3"
    if [ "$got" = "$exp" ]; then
        echo "  [PASS] $desc"
        pass=$((pass + 1))
    else
        echo "  [FAIL] $desc: expected '$exp', got '$got'"
        fail=$((fail + 1))
    fi
}

assert_contains() {
    local desc="$1" hay="$2" needle="$3"
    if echo "$hay" | grep -qF -- "$needle"; then
        echo "  [PASS] $desc"
        pass=$((pass + 1))
    else
        echo "  [FAIL] $desc: missing '$needle'"
        fail=$((fail + 1))
    fi
}

echo "=== 1. CLI Version & Help ==="
v_out=$($BIN --version)
assert_contains "version output" "$v_out" "cluster-env v1.0.0"
$BIN --help >/dev/null
assert_eq "help exit 0" "$?" "0"

echo "=== 2. Keygen, Encrypt, Decrypt, Wrong-Key Rejection ==="
$BIN keygen --out "$TMP/.env.keys" --env production >/dev/null
assert_eq "keygen exit 0" "$?" "0"
assert_eq ".env.keys created" "$(test -s "$TMP/.env.keys" && echo yes || echo no)" "yes"

cat > "$TMP/.env.prod" <<'EOF'
# Production secrets
DB_URL="postgres://user:pass@db.internal:5432/app"
API_KEY=sk_live_test_998877
export APP_NAME='Cluster Cloud'
EOF

$BIN encrypt "$TMP/.env.prod" -o "$TMP/.env.vault" --keys "$TMP/.env.keys" --env production >/dev/null
assert_eq "encrypt exit 0" "$?" "0"
vault_txt=$(cat "$TMP/.env.vault")
assert_contains "vault header" "$vault_txt" "VAULT_CIPHER_PRODUCTION="
if echo "$vault_txt" | grep -qF "sk_live_test_998877"; then
    echo "  [FAIL] plaintext leaked in vault"
    fail=$((fail + 1))
else
    echo "  [PASS] plaintext encrypted in vault"
    pass=$((pass + 1))
fi

dec_out=$($BIN decrypt "$TMP/.env.vault" --keys "$TMP/.env.keys" --env production --stdout)
assert_eq "decrypt exit 0" "$?" "0"
assert_contains "decrypted DB_URL" "$dec_out" "DB_URL=postgres://user:pass@db.internal:5432/app"
assert_contains "decrypted API_KEY" "$dec_out" "API_KEY=sk_live_test_998877"
assert_contains "decrypted APP_NAME" "$dec_out" "APP_NAME=\"Cluster Cloud\""

$BIN decrypt "$TMP/.env.vault" --key "wrong-key" --env production --stdout >/dev/null 2>&1
assert_eq "wrong key rejected exit 2" "$?" "2"

echo "=== 3. In-Memory Secret Injection (run -- cmd) ==="
run_out=$($BIN run --vault "$TMP/.env.vault" --keys "$TMP/.env.keys" --env production -- printenv API_KEY)
assert_eq "run exit 0" "$?" "0"
assert_eq "injected API_KEY in child" "$run_out" "sk_live_test_998877"

echo "=== 4. Set, Get & Check ==="
$BIN set PORT 8080 --file "$TMP/.env.local" >/dev/null
$BIN set HOST 127.0.0.1 --file "$TMP/.env.local" >/dev/null
got_port=$($BIN get PORT --file "$TMP/.env.local")
assert_eq "get PORT" "$got_port" "8080"

printf "PORT=\nHOST=\n" > "$TMP/.env.example"
$BIN check "$TMP/.env.local" --example "$TMP/.env.example" >/dev/null
assert_eq "check all present exit 0" "$?" "0"

printf "PORT=\nHOST=\nJWT_SECRET=\n" > "$TMP/.env.example"
$BIN check "$TMP/.env.local" --example "$TMP/.env.example" >/dev/null
assert_eq "check missing key exit 1" "$?" "1"

echo "=== 5. Secret Leak Scanner ==="
$BIN scan "$TMP/repo" >/dev/null
assert_eq "clean repo exit 0" "$?" "0"

echo 'const key = "AKIAIOSFODNN7EXAMPLE";' > "$TMP/repo/src/config.js"
echo 'token = "ghp_1234567890abcdefghij"' >> "$TMP/repo/src/config.js"
scan_out=$($BIN scan "$TMP/repo")
assert_eq "leaked repo exit 1" "$?" "1"
assert_contains "detects AWS key" "$scan_out" "AWS_ACCESS_KEY"
assert_contains "detects GitHub PAT" "$scan_out" "GITHUB_PAT"
assert_contains "redacts AWS key" "$scan_out" "AKIAIO******"

echo "========================================"
echo "PASSED: $pass  FAILED: $fail"
if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "ALL CLUSTER-ENV TESTS PASSED!"
