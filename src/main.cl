import env_parse
import vault
import scanner
import std.fs
import std.strbuf
import std.sysutil

fn _print_version():
    println("cluster-env v1.0.0 (Pure Cluster ChaCha20-Poly1305 Secrets & Env Runner)")

fn _print_help():
    println("cluster-env v1.0.0 - Encrypted .env Vault, Leak Scanner & Secret Injector")
    println("")
    println("Usage:")
    println("  cluster-env <command> [options]")
    println("")
    println("Commands:")
    println("  keygen [--out .env.keys] [--env name]   Generate a 256-bit master key")
    println("  encrypt [in.env] [-o .env.dome]         Encrypt .env into .env.dome")
    println("  decrypt [.env.dome] [-o .env]           Decrypt .env.dome to .env (or --stdout)")
    println("  run [opts] -- <cmd...>                  Inject decrypted secrets in-memory & run cmd")
    println("  scan [dir|file] [--json]                Scan repo for leaked API keys & tokens")
    println("  get <KEY> [--file .env | --dome .env.dome]")
    println("  set <KEY> <VAL> [--file .env]           Set/update a variable in .env")
    println("  check [.env] [--example .env.example]   Verify required keys exist")
    println("")
    println("Options:")
    println("  --env <name>      Environment slot (default: default)")
    println("  --key <secret>    Master key (or set CLUSTER_ENV_KEY / .env.keys)")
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
    vault_path := ".env.dome"
    keys_file := ".env.keys"
    out_path := ""
    in_file := ".env"
    example_file := ".env.example"
    to_stdout := 0
    json_out := 0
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
        k := vault_generate_key()
        target_k := keys_file
        if len(out_path) > 0:
            target_k = out_path
        kdoc := EnvDoc(vector[string](), vector[string]())
        if path_exists(target_k) == 1:
            kdoc = env_parse(read_text(target_k))
        uname := vault_to_upper(env_name)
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
        mk2 := vault_resolve_key(explicit_key, env_name, keys_file)
        if len(mk2) == 0:
            println("Error: missing master key (--key, CLUSTER_ENV_KEY, or " + keys_file + ")")
            return 2
        ok_v := [0]
        plain := vault_decrypt_to_string(src_v, env_name, mk2, &ok_v)
        if ok_v[0] != 1:
            println("Error: decryption failed (wrong key, wrong --env, or tampered vault)")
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
            mk3 := vault_resolve_key(explicit_key, env_name, keys_file)
            if len(mk3) == 0:
                println("Error: missing master key for " + vault_path)
                return 2
            ok_r := [0]
            plain_r := vault_decrypt_to_string(vault_path, env_name, mk3, &ok_r)
            if ok_r[0] != 1:
                println("Error: vault decryption failed")
                return 2
            edoc := env_parse(plain_r)
            ei := 0
            while ei < edoc.keys.len():
                sys_env_set(edoc.keys[ei], edoc.vals[ei])
                injected = injected + 1
                ei = ei + 1
        elif path_exists(in_file) == 1:
            edoc2 := env_parse(read_text(in_file))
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
