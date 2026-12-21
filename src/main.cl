import env_parse
import vault
import scanner
import std.fs
import std.strbuf
import std.sysutil

fn _print_version():
    println("cluster-env v2.0.0 (Pure Cluster X25519 + ChaCha20-Poly1305 Secrets & Env Runner)")

fn _print_help():
    println("cluster-env v2.0.0 - Encrypted .env.dome Vault, X25519, Leak Scanner & Secret Injector")
    println("")
    println("Usage:")
    println("  cluster-env <command> [options]")
    println("")
    println("Commands:")
    println("  keygen [--asym] [--out .env.keys]       Generate 256-bit key (or X25519 keypair)")
    println("  encrypt [in.env] [-o .env.dome]         Encrypt .env into .env.dome (X25519 or PBKDF2)")
    println("  decrypt [.env.dome] [-o .env]           Decrypt .env.dome to .env (or --stdout)")
    println("  run [opts] -- <cmd...>                  Decrypt in-memory, expand $VAR & run cmd")
    println("  diff <domeA|envA> <domeB|envB>          Compare encrypted .dome files safely")
    println("  rotate [.env.dome]                      Rotate key & re-encrypt .env.dome")
    println("  export [.env.dome]                      Print 'export KEY=VAL' for shell eval")
    println("  scan [dir|file] [--json]                Scan repo for leaked keys & high-entropy secrets")
    println("  hook [--dir .git]                       Install git pre-commit secret scan hook")
    println("  get <KEY> [--file .env | --dome .env.dome]")
    println("  set <KEY> <VAL> [--file .env]           Set/update a variable in .env")
    println("  check [.env] [--example .env.example]   Verify required keys exist")
    println("")
    println("Options:")
    println("  --env <name>      Environment slot (default: default)")
    println("  --key <secret>    Master/Private key (or CLUSTER_ENV_KEY / .env.keys)")
    println("  --pubkey <pub>    X25519 public key for asymmetric encryption")
    println("  --asym            Generate X25519 public/private keypair in keygen")
    println("  --reveal          Show plaintext values in 'diff' (default: masked)")
    println("  --dome <path>     Dome file path (default: .env.dome; alias: --vault)")
    println("  --keys <path>     Keys file path (default: .env.keys)")
    println("  --stdout          Print decrypted output to stdout instead of writing file")
    println("  --json            JSON output for scan")
    println("  -v, --version     Show version")
    println("  -h, --help        Show help")

fn _shell_quote(s: string) -> string:
    sb := strbuf_new(len(s) + 4)
    strbuf_push_char(&sb, 39)
    i := 0
    while i < len(s):
        c := byte_at(s, i) & 255
        if c == 39:
            strbuf_push(&sb, "'\"'\"'")
        else:
            strbuf_push_char(&sb, c)
        i = i + 1
    strbuf_push_char(&sb, 39)
    return strbuf_take(&sb)

fn main() -> int:
    argc := sys_argc()
    if argc == 0:
        _print_help()
        return 0

    cmd := sys_arg(0)
    if cmd == "-h" or cmd == "--help":
        _print_help()
        return 0
    if cmd == "-v" or cmd == "--version":
        _print_version()
        return 0

    env_name := "default"
    explicit_key := ""
    explicit_pub := ""
    vault_path := ".env.dome"
    keys_file := ".env.keys"
    out_path := ""
    in_file := ".env"
    example_file := ".env.example"
    to_stdout := 0
    json_out := 0
    is_asym := 0
    reveal := 0
    pos := vector[string]()
    run_cmd_parts := vector[string]()
    in_run_cmd := 0

    i := 1
    while i < argc:
        a := sys_arg(i)
        if in_run_cmd == 1:
            run_cmd_parts.push(a)
        elif a == "--":
            in_run_cmd = 1
        elif a == "--env" and i + 1 < argc:
            i = i + 1
            env_name = sys_arg(i)
        elif a == "--key" and i + 1 < argc:
            i = i + 1
            explicit_key = sys_arg(i)
        elif a == "--pubkey" and i + 1 < argc:
            i = i + 1
            explicit_pub = sys_arg(i)
        elif a == "--asym":
            is_asym = 1
        elif a == "--reveal":
            reveal = 1
        elif (a == "--dome" or a == "--vault") and i + 1 < argc:
            i = i + 1
            vault_path = sys_arg(i)
        elif a == "--keys" and i + 1 < argc:
            i = i + 1
            keys_file = sys_arg(i)
        elif (a == "-o" or a == "--out") and i + 1 < argc:
            i = i + 1
            out_path = sys_arg(i)
        elif a == "--file" and i + 1 < argc:
            i = i + 1
            in_file = sys_arg(i)
        elif a == "--example" and i + 1 < argc:
            i = i + 1
            example_file = sys_arg(i)
        elif a == "--stdout":
            to_stdout = 1
        elif a == "--json":
            json_out = 1
        elif a == "-h" or a == "--help":
            _print_help()
            return 0
        else:
            pos.push(a)
        i = i + 1

    if cmd == "keygen":
        target_k := keys_file
        if len(out_path) > 0:
            target_k = out_path
        kdoc := EnvDoc(vector[string](), vector[string]())
        if path_exists(target_k) == 1:
            kdoc = env_parse(read_text(target_k))
        uname := vault_to_upper(env_name)
        if is_asym == 1:
            kp := vault_generate_x25519_pair()
            env_set(&kdoc, "CLUSTER_ENV_PUBKEY_" + uname, kp[0])
            env_set(&kdoc, "CLUSTER_ENV_PRIVKEY_" + uname, kp[1])
            if to_stdout == 1:
                println("CLUSTER_ENV_PUBKEY_" + uname + "=" + kp[0])
                println("CLUSTER_ENV_PRIVKEY_" + uname + "=" + kp[1])
                return 0
            write_text(target_k, "# cluster-env X25519 keys (KEEP PRIVKEY SECRET!)\n" + env_serialize(kdoc))
            println("Generated X25519 keypair for [" + env_name + "] -> " + target_k)
            return 0
        k := vault_generate_key()
        env_set(&kdoc, "CLUSTER_ENV_KEY_" + uname, k)
        if to_stdout == 1:
            println(k)
            return 0
        hdr := "# cluster-env keys (DO NOT COMMIT TO GIT)\n" + env_serialize(kdoc)
        write_text(target_k, hdr)
        println("Generated 256-bit key for [" + env_name + "] -> " + target_k)
        return 0

    if cmd == "encrypt":
        src_env := in_file
        if pos.len() > 0:
            src_env = pos[0]
        dst_v := vault_path
        if len(out_path) > 0:
            dst_v = out_path
        pub_k := vault_resolve_pubkey(explicit_pub, env_name, keys_file, dst_v)
        if len(pub_k) > 0 and len(explicit_key) == 0:
            rc_a := vault_encrypt_asym_file(src_env, dst_v, env_name, pub_k)
            if rc_a < 0:
                println("Error: failed to X25519-encrypt " + src_env)
                return 2
            println("Encrypted (X25519) " + src_env + " [" + env_name + "] -> " + dst_v)
            return 0
        mk := vault_resolve_key(explicit_key, env_name, keys_file)
        if len(mk) == 0:
            mk = vault_generate_key()
            kdoc2 := EnvDoc(vector[string](), vector[string]())
            if path_exists(keys_file) == 1:
                kdoc2 = env_parse(read_text(keys_file))
            env_set(&kdoc2, "CLUSTER_ENV_KEY_" + vault_to_upper(env_name), mk)
            write_text(keys_file, "# cluster-env keys (DO NOT COMMIT TO GIT)\n" + env_serialize(kdoc2))
            println("Created new key in " + keys_file)
        rc := vault_encrypt_file(src_env, dst_v, env_name, mk)
        if rc < 0:
            println("Error: failed to encrypt " + src_env)
            return 2
        println("Encrypted " + src_env + " [" + env_name + "] -> " + dst_v)
        return 0

    if cmd == "decrypt":
        src_v := vault_path
        if pos.len() > 0:
            src_v = pos[0]
        mk2 := vault_resolve_privkey(explicit_key, env_name, keys_file)
        if len(mk2) == 0:
            mk2 = vault_resolve_key(explicit_key, env_name, keys_file)
        if len(mk2) == 0:
            println("Error: missing master/private key (--key, CLUSTER_ENV_KEY, or " + keys_file + ")")
            return 2
        ok_v := [0]
        plain := vault_decrypt_to_string(src_v, env_name, mk2, &ok_v)
        if ok_v[0] != 1:
            println("Error: decryption failed (wrong key, wrong --env, or tampered dome)")
            return 2
        if to_stdout == 1:
            print(plain)
            return 0
        dst_env := ".env"
        if len(out_path) > 0:
            dst_env = out_path
        write_text(dst_env, plain)
        println("Decrypted " + src_v + " [" + env_name + "] -> " + dst_env)
        return 0

    if cmd == "run":
        if run_cmd_parts.len() == 0:
            run_cmd_parts = pos
        if run_cmd_parts.len() == 0:
            println("Error: provide a command after '--', e.g. cluster-env run -- printenv")
            return 2
        injected := 0
        if path_exists(vault_path) == 1:
            mk3 := vault_resolve_privkey(explicit_key, env_name, keys_file)
            if len(mk3) == 0:
                mk3 = vault_resolve_key(explicit_key, env_name, keys_file)
            if len(mk3) == 0:
                println("Error: missing master/private key for " + vault_path)
                return 2
            ok_r := [0]
            plain_r := vault_decrypt_to_string(vault_path, env_name, mk3, &ok_r)
            if ok_r[0] != 1:
                println("Error: dome decryption failed")
                return 2
            edoc := env_parse(plain_r)
            env_expand(&edoc)
            ei := 0
            while ei < edoc.keys.len():
                sys_env_set(edoc.keys[ei], edoc.vals[ei])
                injected = injected + 1
                ei = ei + 1
        elif path_exists(in_file) == 1:
            edoc2 := env_parse(read_text(in_file))
            env_expand(&edoc2)
            ei2 := 0
            while ei2 < edoc2.keys.len():
                sys_env_set(edoc2.keys[ei2], edoc2.vals[ei2])
                injected = injected + 1
                ei2 = ei2 + 1

        cmd_sb := strbuf_new(256)
        ci := 0
        while ci < run_cmd_parts.len():
            if ci > 0:
                strbuf_push_char(&cmd_sb, 32)
            strbuf_push(&cmd_sb, _shell_quote(run_cmd_parts[ci]))
            ci = ci + 1
        return sys_run(strbuf_take(&cmd_sb))

    if cmd == "export":
        src_ex := vault_path
        if pos.len() > 0:
            src_ex = pos[0]
        mk_ex := vault_resolve_privkey(explicit_key, env_name, keys_file)
        if len(mk_ex) == 0:
            mk_ex = vault_resolve_key(explicit_key, env_name, keys_file)
        if len(mk_ex) == 0:
            println("Error: missing key for export")
            return 2
        ok_ex := [0]
        pl_ex := vault_decrypt_to_string(src_ex, env_name, mk_ex, &ok_ex)
        if ok_ex[0] != 1:
            println("Error: decryption failed")
            return 2
        ex_doc2 := env_parse(pl_ex)
        env_expand(&ex_doc2)
        xi := 0
        while xi < ex_doc2.keys.len():
            println("export " + ex_doc2.keys[xi] + "=" + _shell_quote(ex_doc2.vals[xi]))
            xi = xi + 1
        return 0

    if cmd == "rotate":
        src_rot := vault_path
        if pos.len() > 0:
            src_rot = pos[0]
        old_k := vault_resolve_key(explicit_key, env_name, keys_file)
        if len(old_k) == 0:
            println("Error: missing current key for rotation")
            return 2
        ok_rot := [0]
        pl_rot := vault_decrypt_to_string(src_rot, env_name, old_k, &ok_rot)
        if ok_rot[0] != 1:
            println("Error: decryption failed with current key")
            return 2
        new_k := vault_generate_key()
        tmp_env := src_rot + ".rot.tmp"
        write_text(tmp_env, pl_rot)
        rc_rot := vault_encrypt_file(tmp_env, src_rot, env_name, new_k)
        remove_file(tmp_env)
        if rc_rot < 0:
            println("Error: failed to re-encrypt " + src_rot)
            return 2
        kdoc_r := EnvDoc(vector[string](), vector[string]())
        if path_exists(keys_file) == 1:
            kdoc_r = env_parse(read_text(keys_file))
        env_set(&kdoc_r, "CLUSTER_ENV_KEY_" + vault_to_upper(env_name), new_k)
        write_text(keys_file, "# cluster-env keys (DO NOT COMMIT TO GIT)\n" + env_serialize(kdoc_r))
        println("Rotated key for [" + env_name + "] in " + src_rot + " and updated " + keys_file)
        return 0

    if cmd == "diff":
        if pos.len() < 2:
            println("Error: cluster-env diff <domeA> <domeB>")
            return 2
        mk_d := vault_resolve_privkey(explicit_key, env_name, keys_file)
        if len(mk_d) == 0:
            mk_d = vault_resolve_key(explicit_key, env_name, keys_file)
        if len(mk_d) == 0:
            println("Error: missing key to decrypt dome files")
            return 2
        ok_da := [0]
        ok_db := [0]
        sa := vault_decrypt_to_string(pos[0], env_name, mk_d, &ok_da)
        sb_d := vault_decrypt_to_string(pos[1], env_name, mk_d, &ok_db)
        if ok_da[0] != 1 or ok_db[0] != 1:
            println("Error: failed to decrypt one or both dome files")
            return 2
        da := env_parse(sa)
        db := env_parse(sb_d)
        diffs := 0
        di := 0
        while di < da.keys.len():
            dk := da.keys[di]
            va := da.vals[di]
            vb := env_get(db, dk, "")
            if len(vb) == 0:
                diffs = diffs + 1
                if reveal == 1:
                    println("- " + dk + "=" + va)
                else:
                    println("- " + dk + "=***")
            elif va != vb:
                diffs = diffs + 1
                if reveal == 1:
                    println("~ " + dk + ": " + va + " -> " + vb)
                else:
                    println("~ " + dk + ": *** -> ***")
            di = di + 1
        dj := 0
        while dj < db.keys.len():
            dk2 := db.keys[dj]
            if len(env_get(da, dk2, "")) == 0:
                diffs = diffs + 1
                if reveal == 1:
                    println("+ " + dk2 + "=" + db.vals[dj])
                else:
                    println("+ " + dk2 + "=***")
            dj = dj + 1
        if diffs == 0:
            println("Identical (0 secret differences)")
            return 0
        return 1

    if cmd == "hook":
        git_dir := ".git"
        if pos.len() > 0:
            git_dir = pos[0]
        ensure_dir(git_dir + "/hooks")
        hook_path := git_dir + "/hooks/pre-commit"
        hook_body := "#!/usr/bin/env sh\ncluster-env scan .\n"
        write_text(hook_path, hook_body)
        sys_run("chmod +x " + _shell_quote(hook_path))
        println("Installed pre-commit leak scanner -> " + hook_path)
        return 0

    if cmd == "scan":
        target := "."
        if pos.len() > 0:
            target = pos[0]
        findings := vector[LeakFinding]()
        scan_path(target, &findings)
        if json_out == 1:
            jsb := strbuf_new(512)
            strbuf_push(&jsb, "{\"findings\":[")
            fi := 0
            while fi < findings.len():
                if fi > 0:
                    strbuf_push(&jsb, ",")
                f := findings[fi]
                strbuf_push(&jsb, "{\"file\":\"")
                strbuf_push(&jsb, f.file)
                strbuf_push(&jsb, "\",\"line\":")
                strbuf_push_int(&jsb, f.line)
                strbuf_push(&jsb, ",\"rule\":\"")
                strbuf_push(&jsb, f.rule)
                strbuf_push(&jsb, "\",\"preview\":\"")
                strbuf_push(&jsb, f.preview)
                strbuf_push(&jsb, "\"}")
                fi = fi + 1
            strbuf_push(&jsb, "],\"count\":")
            strbuf_push_int(&jsb, findings.len())
            strbuf_push(&jsb, "}")
            println(strbuf_take(&jsb))
        else:
            if findings.len() == 0:
                println("Clean: 0 leaked secrets found in " + target)
            else:
                println("ALERT: " + str(findings.len()) + " potential secret leak(s) found:")
                fi2 := 0
                while fi2 < findings.len():
                    f2 := findings[fi2]
                    println("  [" + f2.rule + "] " + f2.file + ":" + str(f2.line) + " -> " + f2.preview)
                    fi2 = fi2 + 1
        if findings.len() > 0:
            return 1
        return 0

    if cmd == "get":
        if pos.len() == 0:
            println("Error: cluster-env get <KEY>")
            return 2
        gkey := pos[0]
        if path_exists(in_file) == 1:
            gdoc := env_parse(read_text(in_file))
            println(env_get(gdoc, gkey, ""))
            return 0
        println("Error: file not found: " + in_file)
        return 2

    if cmd == "set":
        if pos.len() < 2:
            println("Error: cluster-env set <KEY> <VAL>")
            return 2
        sdoc := EnvDoc(vector[string](), vector[string]())
        if path_exists(in_file) == 1:
            sdoc = env_parse(read_text(in_file))
        env_set(&sdoc, pos[0], pos[1])
        write_text(in_file, env_serialize(sdoc))
        println("Set " + pos[0] + " in " + in_file)
        return 0

    if cmd == "check":
        env_f := in_file
        if pos.len() > 0:
            env_f = pos[0]
        if path_exists(example_file) == 0:
            println("Error: example file not found: " + example_file)
            return 2
        if path_exists(env_f) == 0:
            println("Error: env file not found: " + env_f)
            return 2
        ex_doc := env_parse(read_text(example_file))
        cur_doc := env_parse(read_text(env_f))
        missing := 0
        ei3 := 0
        while ei3 < ex_doc.keys.len():
            rk := ex_doc.keys[ei3]
            if len(env_get(cur_doc, rk, "")) == 0:
                println("MISSING: " + rk)
                missing = missing + 1
            ei3 = ei3 + 1
        if missing > 0:
            return 1
        println("OK: all " + str(ex_doc.keys.len()) + " required key(s) present in " + env_f)
        return 0

    println("Unknown command: " + cmd)
    _print_help()
    return 2
