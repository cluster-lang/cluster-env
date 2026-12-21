import std.fs
import std.strbuf
import env_parse

model LeakFinding:
    file: string
    line: int
    rule: string
    preview: string

fn _sc_find(hay: string, needle: string) -> int:
    nh := len(hay)
    nn := len(needle)
    if nn == 0 or nn > nh:
        return -1
    i := 0
    while i <= nh - nn:
        ok := 1
        j := 0
        while j < nn:
            if byte_at(hay, i + j) != byte_at(needle, j):
                ok = 0
                break
            j = j + 1
        if ok == 1:
            return i
        i = i + 1
    return -1

fn _sc_redact(line: string, pos: int) -> string:
    n := len(line)
    end_p := pos + 24
    if end_p > n:
        end_p = n
    sb := strbuf_new(32)
    i := pos
    cnt := 0
    while i < end_p:
        c := byte_at(line, i) & 255
        if c == 32 or c == 34 or c == 39 or c == 10 or c == 13:
            break
        if cnt < 6:
            strbuf_push_char(&sb, c)
        else:
            strbuf_push_char(&sb, 42)
        cnt = cnt + 1
        i = i + 1
    return strbuf_take(&sb)

fn _sc_is_skip_dir(name: string) -> int:
    if name == "." or name == ".." or name == ".git" or name == "node_modules":
        return 1
    if name == "bin" or name == "dist" or name == "target" or name == "__pycache__":
        return 1
    return 0

fn _sc_is_skip_file(name: string) -> int:
    if name == ".env.dome" or name == ".env.vault" or name == ".env.example":
        return 1
    return 0

fn _sc_scan_file(path: string, &findings: vector[LeakFinding]):
    src := read_text(path)
    if len(src) == 0 or len(src) > 2097152:
        return
    lines := _ev_split_lines(src)
    i := 0
    while i < lines.len():
        ln := lines[i]
        p := _sc_find(ln, "AKIA")
        if p >= 0 and len(ln) - p >= 20:
            findings.push(LeakFinding(path, i + 1, "AWS_ACCESS_KEY", _sc_redact(ln, p)))
        p2 := _sc_find(ln, "ghp_")
        if p2 >= 0:
            findings.push(LeakFinding(path, i + 1, "GITHUB_PAT", _sc_redact(ln, p2)))
        p3 := _sc_find(ln, "github_pat_")
        if p3 >= 0:
            findings.push(LeakFinding(path, i + 1, "GITHUB_FINE_PAT", _sc_redact(ln, p3)))
        p4 := _sc_find(ln, "sk_live_")
        if p4 >= 0:
            findings.push(LeakFinding(path, i + 1, "STRIPE_LIVE_KEY", _sc_redact(ln, p4)))
        p5 := _sc_find(ln, "sk-proj-")
        if p5 >= 0:
            findings.push(LeakFinding(path, i + 1, "OPENAI_KEY", _sc_redact(ln, p5)))
        p6 := _sc_find(ln, "sk-ant-")
        if p6 >= 0:
            findings.push(LeakFinding(path, i + 1, "ANTHROPIC_KEY", _sc_redact(ln, p6)))
        p7 := _sc_find(ln, "AIza")
        if p7 >= 0 and len(ln) - p7 >= 30:
            findings.push(LeakFinding(path, i + 1, "GOOGLE_API_KEY", _sc_redact(ln, p7)))
        p8 := _sc_find(ln, "PRIVATE KEY-----")
        if p8 >= 0:
            findings.push(LeakFinding(path, i + 1, "PRIVATE_KEY_HEADER", "-----BEGIN ... PRIVATE KEY-----"))
        p9 := _sc_find(ln, "xoxb-")
        if p9 >= 0:
            findings.push(LeakFinding(path, i + 1, "SLACK_BOT_TOKEN", _sc_redact(ln, p9)))
        // High-entropy secret assignment check
        if _sc_find(ln, "SECRET") >= 0 or _sc_find(ln, "API_KEY") >= 0 or _sc_find(ln, "PASSWORD") >= 0 or _sc_find(ln, "AUTH_TOKEN") >= 0:
            eq_p := _sc_find(ln, "=")
            if eq_p > 0 and len(ln) - eq_p >= 18:
                rhs := ev_trim(substring(ln, eq_p + 1, len(ln) - eq_p - 1))
                if len(rhs) >= 18 and _sc_find(rhs, "EXAMPLE") < 0 and _sc_find(rhs, "example") < 0 and _sc_find(rhs, "changeme") < 0 and _sc_find(rhs, "YOUR_") < 0 and _sc_find(rhs, "$") < 0:
                    has_d := 0
                    has_u := 0
                    has_l := 0
                    ri := 0
                    while ri < len(rhs):
                        rc := byte_at(rhs, ri) & 255
                        if rc >= 48 and rc <= 57: has_d = 1
                        elif rc >= 65 and rc <= 90: has_u = 1
                        elif rc >= 97 and rc <= 122: has_l = 1
                        ri = ri + 1
                    if has_d + has_u + has_l == 3:
                        findings.push(LeakFinding(path, i + 1, "HIGH_ENTROPY_SECRET", _sc_redact(rhs, 0)))
        i = i + 1

fn scan_path(target: string, &findings: vector[LeakFinding]):
    if dir_exists(target) == 0:
        if path_exists(target) == 1:
            _sc_scan_file(target, &findings)
        return
    entries := list_dir(target)
    i := 0
    while i < entries.len():
        name := entries[i]
        if _sc_is_skip_dir(name) == 0:
            full := target + "/" + name
            if dir_exists(full) == 1:
                scan_path(full, &findings)
            elif _sc_is_skip_file(name) == 0:
                _sc_scan_file(full, &findings)
        i = i + 1
