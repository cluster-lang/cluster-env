import std.strbuf

model EnvDoc:
    keys: vector[string]
    vals: vector[string]

fn ev_trim(s: string) -> string:
    n := len(s)
    a := 0
    while a < n:
        c := byte_at(s, a) & 255
        if c != 32 and c != 9 and c != 13 and c != 10:
            break
        a = a + 1
    b := n
    while b > a:
        c2 := byte_at(s, b - 1) & 255
        if c2 != 32 and c2 != 9 and c2 != 13 and c2 != 10:
            break
        b = b - 1
    if a == 0 and b == n:
        return s
    sb := strbuf_new(b - a + 2)
    i := a
    while i < b:
        strbuf_push_char(&sb, byte_at(s, i) & 255)
        i = i + 1
    return strbuf_take(&sb)

fn ev_starts_with(s: string, pre: string) -> int:
    ns := len(s)
    np := len(pre)
    if np > ns:
        return 0
    i := 0
    while i < np:
        if byte_at(s, i) != byte_at(pre, i):
            return 0
        i = i + 1
    return 1

fn _ev_split_lines(s: string) -> vector[string]:
    lines := vector[string]()
    n := len(s)
    if n == 0:
        return lines
    sb := strbuf_new(128)
    i := 0
    while i < n:
        c := byte_at(s, i) & 255
        if c == 10:
            lines.push(strbuf_finish(&sb))
            strbuf_clear(&sb)
        elif c == 13:
            if i + 1 < n and (byte_at(s, i + 1) & 255) == 10:
                i = i + 1
            lines.push(strbuf_finish(&sb))
            strbuf_clear(&sb)
        else:
            strbuf_push_char(&sb, c)
        i = i + 1
    if sb.len > 0:
        lines.push(strbuf_finish(&sb))
    strbuf_free(&sb)
    return lines

fn _ev_parse_value(raw: string) -> string:
    v := ev_trim(raw)
    n := len(v)
    if n == 0:
        return ""
    first := byte_at(v, 0) & 255
    if first == 34:
        // Double-quoted
        sb := strbuf_new(n)
        i := 1
        while i < n:
            c := byte_at(v, i) & 255
            if c == 34:
                break
            if c == 92 and i + 1 < n:
                nx := byte_at(v, i + 1) & 255
                if nx == 110: strbuf_push_char(&sb, 10)
                elif nx == 114: strbuf_push_char(&sb, 13)
                elif nx == 116: strbuf_push_char(&sb, 9)
                else: strbuf_push_char(&sb, nx)
                i = i + 2
            else:
                strbuf_push_char(&sb, c)
                i = i + 1
        return strbuf_take(&sb)
    if first == 39:
        // Single-quoted (literal)
        sb2 := strbuf_new(n)
        i2 := 1
        while i2 < n:
            c2 := byte_at(v, i2) & 255
            if c2 == 39:
                break
            strbuf_push_char(&sb2, c2)
            i2 = i2 + 1
        return strbuf_take(&sb2)
    // Unquoted: strip inline # comment preceded by whitespace
    sb3 := strbuf_new(n)
    i3 := 0
    while i3 < n:
        c3 := byte_at(v, i3) & 255
        if c3 == 35 and i3 > 0:
            prev := byte_at(v, i3 - 1) & 255
            if prev == 32 or prev == 9:
                break
        strbuf_push_char(&sb3, c3)
        i3 = i3 + 1
    return ev_trim(strbuf_take(&sb3))

fn env_set(&doc: EnvDoc, key: string, val: string):
    i := 0
    while i < doc.keys.len():
        if doc.keys[i] == key:
            doc.vals[i] = val
            return
        i = i + 1
    doc.keys.push(key)
    doc.vals.push(val)

fn env_unset(&doc: EnvDoc, key: string) -> int:
    nk := vector[string]()
    nv := vector[string]()
    found := 0
    i := 0
    while i < doc.keys.len():
        if doc.keys[i] == key:
            found = 1
        else:
            nk.push(doc.keys[i])
            nv.push(doc.vals[i])
        i = i + 1
    doc.keys = nk
    doc.vals = nv
    return found

fn env_get(doc: EnvDoc, key: string, dflt: string) -> string:
    i := 0
    while i < doc.keys.len():
        if doc.keys[i] == key:
            return doc.vals[i]
        i = i + 1
    return dflt

fn env_parse(src: string) -> EnvDoc:
    doc := EnvDoc(vector[string](), vector[string]())
    lines := _ev_split_lines(src)
    i := 0
    while i < lines.len():
        ln := ev_trim(lines[i])
        if len(ln) > 0 and (byte_at(ln, 0) & 255) != 35:
            if ev_starts_with(ln, "export ") == 1:
                ln = ev_trim(substring(ln, 7, len(ln) - 7))
            eq := -1
            j := 0
            while j < len(ln):
                if (byte_at(ln, j) & 255) == 61:
                    eq = j
                    break
                j = j + 1
            if eq > 0:
                k := ev_trim(substring(ln, 0, eq))
                raw_v := substring(ln, eq + 1, len(ln) - eq - 1)
                v := _ev_parse_value(raw_v)
                if len(k) > 0:
                    env_set(&doc, k, v)
        i = i + 1
    return doc

fn _ev_needs_quote(v: string) -> int:
    i := 0
    while i < len(v):
        c := byte_at(v, i) & 255
        if c == 32 or c == 9 or c == 10 or c == 13 or c == 35 or c == 34 or c == 39:
            return 1
        i = i + 1
    return 0

fn env_serialize(doc: EnvDoc) -> string:
    sb := strbuf_new(512)
    i := 0
    while i < doc.keys.len():
        strbuf_push(&sb, doc.keys[i])
        strbuf_push_char(&sb, 61)
        v := doc.vals[i]
        if _ev_needs_quote(v) == 1:
            strbuf_push_char(&sb, 34)
            j := 0
            while j < len(v):
                c := byte_at(v, j) & 255
                if c == 34: strbuf_push(&sb, "\\\"")
                elif c == 92: strbuf_push(&sb, "\\\\")
                elif c == 10: strbuf_push(&sb, "\\n")
                elif c == 13: strbuf_push(&sb, "\\r")
                elif c == 9: strbuf_push(&sb, "\\t")
                else: strbuf_push_char(&sb, c)
                j = j + 1
            strbuf_push_char(&sb, 34)
        else:
            strbuf_push(&sb, v)
        strbuf_push_char(&sb, 10)
        i = i + 1
    return strbuf_take(&sb)

fn _ev_is_ident(c: int) -> int:
    if c >= 65 and c <= 90: return 1
    if c >= 97 and c <= 122: return 1
    if c >= 48 and c <= 57: return 1
    if c == 95: return 1
    return 0

fn env_expand(&doc: EnvDoc):
    i := 0
    while i < doc.vals.len():
        v := doc.vals[i]
        n := len(v)
        sb := strbuf_new(n + 16)
        j := 0
        while j < n:
            c := byte_at(v, j) & 255
            if c == 36 and j + 1 < n:
                nx := byte_at(v, j + 1) & 255
                if nx == 123:
                    // ${VAR}
                    k := j + 2
                    ksb := strbuf_new(32)
                    while k < n and (byte_at(v, k) & 255) != 125:
                        strbuf_push_char(&ksb, byte_at(v, k) & 255)
                        k = k + 1
                    vname := strbuf_take(&ksb)
                    if k < n and (byte_at(v, k) & 255) == 125:
                        strbuf_push(&sb, env_get(doc, vname, ""))
                        j = k + 1
                    else:
                        strbuf_push_char(&sb, c)
                        j = j + 1
                elif _ev_is_ident(nx) == 1:
                    k2 := j + 1
                    ksb2 := strbuf_new(32)
                    while k2 < n and _ev_is_ident(byte_at(v, k2) & 255) == 1:
                        strbuf_push_char(&ksb2, byte_at(v, k2) & 255)
                        k2 = k2 + 1
                    vname2 := strbuf_take(&ksb2)
                    strbuf_push(&sb, env_get(doc, vname2, ""))
                    j = k2
                else:
                    strbuf_push_char(&sb, c)
                    j = j + 1
            else:
                strbuf_push_char(&sb, c)
                j = j + 1
        doc.vals[i] = strbuf_take(&sb)
        i = i + 1
