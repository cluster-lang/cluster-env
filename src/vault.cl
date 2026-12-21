import std.fs
import std.strbuf
import std.sysutil
import std.kdf
import env_parse

fn vault_to_upper(s: string) -> string:
    n := len(s)
    sb := strbuf_new(n + 2)
    i := 0
    while i < n:
        c := byte_at(s, i) & 255
        if c >= 97 and c <= 122:
            strbuf_push_char(&sb, c - 32)
        else:
            strbuf_push_char(&sb, c)
        i = i + 1
    return strbuf_take(&sb)

fn vault_resolve_key(explicit_key: string, env_name: string, keys_file: string) -> string:
    if len(explicit_key) > 0:
        return explicit_key
    uname := vault_to_upper(env_name)
    ev1 := sys_env_get("CLUSTER_ENV_KEY_" + uname)
    if len(ev1) > 0:
        return ev1
    ev2 := sys_env_get("CLUSTER_ENV_KEY")
    if len(ev2) > 0:
        return ev2
    if path_exists(keys_file) == 1:
        kdoc := env_parse(read_text(keys_file))
        kv1 := env_get(kdoc, "CLUSTER_ENV_KEY_" + uname, "")
        if len(kv1) > 0:
            return kv1
        kv2 := env_get(kdoc, "CLUSTER_ENV_KEY", "")
        if len(kv2) > 0:
            return kv2
    return ""

fn vault_generate_key() -> string:
    rnd := sys_random_bytes(32)
    return base64_encode(rnd)

fn vault_generate_x25519_pair() -> vector[string]:
    sk := sys_random_bytes(32)
    pk := x25519_base(sk)
    out := vector[string]()
    out.push(base64_encode(pk))
    out.push(base64_encode(sk))
    return out

fn vault_resolve_pubkey(explicit_pub: string, env_name: string, keys_file: string, vault_path: string) -> string:
    if len(explicit_pub) > 0:
        return explicit_pub
    uname := vault_to_upper(env_name)
    ev := sys_env_get("CLUSTER_ENV_PUBKEY_" + uname)
    if len(ev) > 0:
        return ev
    if path_exists(keys_file) == 1:
        kdoc := env_parse(read_text(keys_file))
        kv := env_get(kdoc, "CLUSTER_ENV_PUBKEY_" + uname, "")
        if len(kv) > 0:
            return kv
    if path_exists(vault_path) == 1:
        vdoc := env_parse(read_text(vault_path))
        vv := env_get(vdoc, "VAULT_PUBKEY_" + uname, "")
        if len(vv) > 0:
            return vv
    return ""

fn vault_resolve_privkey(explicit_key: string, env_name: string, keys_file: string) -> string:
    if len(explicit_key) > 0:
        return explicit_key
    uname := vault_to_upper(env_name)
    ev1 := sys_env_get("CLUSTER_ENV_PRIVKEY_" + uname)
    if len(ev1) > 0:
        return ev1
    ev2 := sys_env_get("CLUSTER_ENV_PRIVKEY")
    if len(ev2) > 0:
        return ev2
    if path_exists(keys_file) == 1:
        kdoc := env_parse(read_text(keys_file))
        kv1 := env_get(kdoc, "CLUSTER_ENV_PRIVKEY_" + uname, "")
        if len(kv1) > 0:
            return kv1
    return ""

fn vault_encrypt_asym_file(env_path: string, vault_path: string, env_name: string, pub_b64: string) -> int:
    if path_exists(env_path) == 0:
        return -1
    pk := base64_decode(pub_b64)
    if list_size(pk) != 32:
        return -1
    plain := read_text(env_path)
    doc := env_parse(plain)
    norm := env_serialize(doc)

    vdoc := EnvDoc(vector[string](), vector[string]())
    if path_exists(vault_path) == 1:
        vdoc = env_parse(read_text(vault_path))

    eph_sk := sys_random_bytes(32)
    eph_pk := x25519_base(eph_sk)
    eph_b64 := base64_encode(eph_pk)
    shared := x25519_scalarmult(eph_sk, pk)
    prk := hkdf_extract(eph_pk, shared)
    key32 := hkdf_expand(prk, str_to_bytes("cluster-env-x25519:" + env_name), 32)
    nonce := sys_random_bytes(12)
    aad := str_to_bytes("cluster-env-x25519-v1:" + env_name)
    ct := chacha20_poly1305_seal(key32, nonce, aad, str_to_bytes(norm))

    uname := vault_to_upper(env_name)
    env_set(&vdoc, "VAULT_VERSION", "1")
    env_set(&vdoc, "VAULT_MODE_" + uname, "x25519")
    env_set(&vdoc, "VAULT_PUBKEY_" + uname, pub_b64)
    env_set(&vdoc, "VAULT_EPHEMERAL_" + uname, eph_b64)
    env_set(&vdoc, "VAULT_NONCE_" + uname, base64_encode(nonce))
    env_set(&vdoc, "VAULT_CIPHER_" + uname, base64_encode(ct))

    sb := strbuf_new(1024)
    strbuf_push(&sb, "# cluster-env dome v1 (X25519 + ChaCha20-Poly1305 / PBKDF2-SHA256)\n")
    strbuf_push(&sb, "# Safe to commit to Git. Keep your private/master key in .env.keys or CI secrets.\n")
    strbuf_push(&sb, env_serialize(vdoc))
    return write_text(vault_path, strbuf_take(&sb))

fn vault_encrypt_file(env_path: string, vault_path: string, env_name: string, master_key: string) -> int:
    if path_exists(env_path) == 0:
        return -1
    plain := read_text(env_path)
    // Validate & normalize .env
    doc := env_parse(plain)
    norm := env_serialize(doc)

    vdoc := EnvDoc(vector[string](), vector[string]())
    if path_exists(vault_path) == 1:
        vdoc = env_parse(read_text(vault_path))

    salt_b64 := env_get(vdoc, "VAULT_SALT", "")
    salt := vector[int]()
    if len(salt_b64) > 0:
        salt = base64_decode(salt_b64)
    if list_size(salt) < 16:
        salt = sys_random_bytes(16)
        salt_b64 = base64_encode(salt)

    iter := 10000
    iter_s := env_get(vdoc, "VAULT_KDF_ITER", "")
    if len(iter_s) > 0:
        iv := to_int(iter_s)
        if iv >= 1000:
            iter = iv

    key32 := pbkdf2_sha256(master_key, salt, iter, 32)
    nonce := sys_random_bytes(12)
    aad := str_to_bytes("cluster-env-v1:" + env_name)
    pt := str_to_bytes(norm)
    ct := chacha20_poly1305_seal(key32, nonce, aad, pt)

    uname := vault_to_upper(env_name)
    env_set(&vdoc, "VAULT_VERSION", "1")
    env_set(&vdoc, "VAULT_KDF_ITER", str(iter))
    env_set(&vdoc, "VAULT_SALT", salt_b64)
    env_set(&vdoc, "VAULT_NONCE_" + uname, base64_encode(nonce))
    env_set(&vdoc, "VAULT_CIPHER_" + uname, base64_encode(ct))

    sb := strbuf_new(1024)
    strbuf_push(&sb, "# cluster-env dome v1 (ChaCha20-Poly1305 + PBKDF2-SHA256)\n")
    strbuf_push(&sb, "# Safe to commit to Git. Keep your master key in .env.keys or CI secrets.\n")
    strbuf_push(&sb, env_serialize(vdoc))
    return write_text(vault_path, strbuf_take(&sb))

fn vault_decrypt_to_string(vault_path: string, env_name: string, master_key: string, &ok_out: vector[int]) -> string:
    if list_size(ok_out) == 0:
        ok_out.push(0)
    else:
        ok_out[0] = 0

    if path_exists(vault_path) == 0:
        return ""
    vdoc := env_parse(read_text(vault_path))
    uname := vault_to_upper(env_name)
    mode := env_get(vdoc, "VAULT_MODE_" + uname, "pbkdf2")
    nonce := base64_decode(env_get(vdoc, "VAULT_NONCE_" + uname, ""))
    ct := base64_decode(env_get(vdoc, "VAULT_CIPHER_" + uname, ""))
    if list_size(nonce) != 12 or list_size(ct) < 16:
        return ""

    if mode == "x25519":
        sk := base64_decode(master_key)
        eph_pk := base64_decode(env_get(vdoc, "VAULT_EPHEMERAL_" + uname, ""))
        if list_size(sk) != 32 or list_size(eph_pk) != 32:
            return ""
        shared := x25519_scalarmult(sk, eph_pk)
        prk := hkdf_extract(eph_pk, shared)
        key32_x := hkdf_expand(prk, str_to_bytes("cluster-env-x25519:" + env_name), 32)
        aad_x := str_to_bytes("cluster-env-x25519-v1:" + env_name)
        pt_x := chacha20_poly1305_open_v(key32_x, nonce, aad_x, ct, ok_out)
        if list_size(ok_out) > 0 and ok_out[0] == 1:
            return bytes_to_str(pt_x)
        return ""

    salt := base64_decode(env_get(vdoc, "VAULT_SALT", ""))
    if list_size(salt) < 16:
        return ""
    iter := to_int(env_get(vdoc, "VAULT_KDF_ITER", "10000"))
    if iter < 1000:
        iter = 1000

    key32 := pbkdf2_sha256(master_key, salt, iter, 32)
    aad := str_to_bytes("cluster-env-v1:" + env_name)
    pt := chacha20_poly1305_open_v(key32, nonce, aad, ct, ok_out)
    if list_size(ok_out) > 0 and ok_out[0] == 1:
        return bytes_to_str(pt)
    return ""
