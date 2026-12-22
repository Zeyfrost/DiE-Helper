"""Encrypted and obfuscated test programs for Windows and Linux, and normal programs that look similar (never run; only
scanned). Needs ZIG (zig.exe) and pefile; upx on the PATH is optional. Writes crypt/<h|b>_<case>_<build>.<exe|elf>:
h = encrypted or obfuscated, b = normal. Everything is made from fixed seeds. [case...]: builds only these cases, into the folder as it is."""
import os, random, struct, subprocess, sys, zlib, shutil
from concurrent.futures import ThreadPoolExecutor
import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "crypt")
TMP = os.path.join(OUT, "tmp")
ZIG = os.environ.get("ZIG", "zig")
BUILDS = {  # name: (target, extra options, extension)
    "win64": ("x86_64-windows-gnu", [], "exe"),
    "win32": ("x86-windows-gnu", [], "exe"),
    "lin64": ("x86_64-linux-musl", ["-static"], "elf"),
    "lin32": ("x86-linux-musl", ["-static"], "elf"),
    "dyn64": ("x86_64-linux-gnu", ["-fPIE", "-pie"], "elf"),
}
TEXTS = ["connection to the server failed", "cannot open the configuration file", "user name or password is wrong", "/var/lib/service/state.db",
         "https://updates.example.org/list", "please enter the license number"]


def c_bytes(name, data):
    return "static const unsigned char %s[%d] = {%s};\n" % (name, len(data), ",".join(map(str, data)))


def ordinary(rng, count=90):
    """ordinary code: functions that call each other, loops, text output"""
    out = ["static int g_data[256];\nstatic char g_line[256];\n"]
    for i in range(count):
        body = []
        for _ in range(rng.randint(2, 5)):
            k = rng.randint(0, 5)
            a, b = rng.randint(1, 99), rng.randint(1, 250)
            if k == 0: body.append(f"for (int i = 0; i < n % {a} + 3; i++) r += g_data[(i * {a} + r) & 255] - {b};")
            elif k == 1: body.append(f"if (r > {b}) r -= n * {a}; else r += {b};")
            elif k == 2: body.append(f"g_data[(r + {b}) & 255] = r ^ n;")
            elif k == 3: body.append(f"snprintf(g_line, sizeof(g_line), \"item %d of {b}: %d\", n, r); r += (int)strlen(g_line);")
            elif i: body.append(f"r += work{rng.randrange(i)}(r % {b + 1}, n - 1);")
            else: body.append("r++;")
        out.append(f"NOINLINE static int work{i}(int n, int r)\n{{\n    if (n <= 0) return r;\n    " + "\n    ".join(body) + "\n    return r;\n}\n")
    calls = "\n    ".join(f"r += work{i}(argc + {i}, r);" for i in range(count))
    return "".join(out) + f"NOINLINE static int ordinary(int argc)\n{{\n    int r = 0;\n    {calls}\n    return r;\n}}\n"


def flattened(rng, name, blocks=9):
    """control-flow flattening: every block sets the next state, one loop dispatches on random numbers"""
    s = rng.sample(range(0x10000000, 0x7FFFFFFF), blocks + 1)
    out = [f"NOINLINE static unsigned {name}(unsigned n)\n{{\n    volatile unsigned state = {s[0]}u; unsigned a = n * 3 + 1, b = 7, i = 0;\n    for (;;) switch (state) {{\n"]
    for i in range(blocks):
        k = rng.randint(3, 99)
        nxt = f"state = {s[i + 1]}u;"
        if i == blocks - 2: nxt = f"state = (i++ < n % 9) ? {s[1]}u : {s[i + 1]}u;"
        elif i % 3 == 1: nxt = f"state = ((a * (a + 1)) & 1) ? {s[rng.randrange(blocks)]}u : {s[i + 1]}u;"  # never taken
        out.append(f"        case {s[i]}u: a = (a ^ {k}u) + 2 * (a & {k}u) + g_data[(b + i) & 255]; b = (b | a) - (~b & a) + {k * 7}u; {nxt} break;\n")
    out.append(f"        case {s[blocks]}u: return a ^ b;\n        default: state = {s[0]}u; break;\n    }}\n}}\n")
    return "".join(out)


def stream(data, seed):
    """xorshift32, as the stub does it"""
    out = bytearray(data)
    for i in range(len(out)):
        seed ^= (seed << 13) & 0xFFFFFFFF; seed ^= seed >> 17; seed ^= (seed << 5) & 0xFFFFFFFF
        out[i] ^= seed & 0xFF
    return bytes(out)


def rc4(data, key):
    s = list(range(256)); j = i = 0; out = bytearray()
    for i in range(256): j = (j + s[i] + key[i % len(key)]) & 255; s[i], s[j] = s[j], s[i]
    i = j = 0
    for c in data: i = (i + 1) & 255; j = (j + s[i]) & 255; s[i], s[j] = s[j], s[i]; out.append(c ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


STREAM_C = """NOINLINE static void unstream(unsigned char *p, const unsigned char *q, int n, unsigned x)
{ for (int i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; p[i] = q[i] ^ (unsigned char)x; } }
"""
AES_C = """static unsigned char g_sbox[256]; static unsigned g_te[4][256];
#define ROTL8(x, s) (unsigned char)((x) << (s) | (x) >> (8 - (s)))
NOINLINE static void aes_tables(void)
{ unsigned char p = 1, q = 1; do { p = p ^ (p << 1) ^ (p & 0x80 ? 0x1B : 0); q ^= q << 1; q ^= q << 2; q ^= q << 4; q ^= q & 0x80 ? 9 : 0;
  g_sbox[p] = (q ^ ROTL8(q, 1) ^ ROTL8(q, 2) ^ ROTL8(q, 3) ^ ROTL8(q, 4)) ^ 0x63; } while (p != 1); g_sbox[0] = 0x63;
  for (int i = 0; i < 256; i++) for (int t = 0; t < 4; t++) g_te[t][i] = (g_sbox[i] * 0x01010103u) << (t * 8) | (g_sbox[i] * 0x01010103u) >> (32 - t * 8 & 31); }
NOINLINE static void aes_block(unsigned *s, const unsigned *k)
{ for (int r = 0; r < 10; r++) { unsigned t[4]; for (int i = 0; i < 4; i++) t[i] = g_te[0][s[i] & 255] ^ g_te[1][s[(i + 1) & 3] >> 8 & 255] ^ g_te[2][s[(i + 2) & 3] >> 16 & 255] ^ g_te[3][s[(i + 3) & 3] >> 24] ^ k[(r * 4 + i) & 43]; memcpy(s, t, 16); } }
"""


DEBUG_C = """#ifdef _WIN32
#include <windows.h>
#else
#include <sys/ptrace.h>
#include <dlfcn.h>
#include <unistd.h>
#include <stdlib.h>
#endif
"""


def machine(rng, encrypted):
    """a virtual machine (the idea of VMProtect / Themida): own instructions, a handler table in random order, and byte code
    that is encrypted with a key that changes with every byte; not encrypted: an ordinary script interpreter"""
    ops = ["s[t++] = g_data[ARG & 255];", "s[t++] = ARG;", "t--; s[t - 1] += s[t];", "t--; s[t - 1] ^= s[t];", "t--; s[t - 1] = ~(s[t - 1] & s[t]);", "g_data[ARG & 255] = s[--t];",
           "s[t - 1] = s[t - 1] << 3 | s[t - 1] >> 29;", "s[t] = s[t - 1]; t++;", "s[t - 1] *= 0x01000193u;", "s[t - 1] -= ARG;"]
    num = rng.sample(range(256), len(ops)); code = bytearray()
    for _ in range(9000): i = rng.choice([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]); code += bytes([num[i]]) + (bytes([rng.randrange(256)]) if "ARG" in ops[i] else b"")
    if encrypted: code = stream(bytes(code), 0x5EED123)
    n = "enc" if encrypted else "plain"; get = "(k ^= k << 13, k ^= k >> 17, k ^= k << 5, g_vm[pc++] ^ (unsigned char)k)" if encrypted else "g_vm[pc++]"
    body = "".join(f"H{i}: {{ {o.replace('ARG', get)} t = t < 2 ? 2 : t & 63; NEXT; }}\n" for i, o in enumerate(ops)); table = ["&&END"] * 256
    for i, x in enumerate(num): table[x] = f"&&H{i}"
    return c_bytes("g_vm", code) + f"NOINLINE static unsigned vm_{n}(unsigned a)\n{{ static void *const h[256] = {{{','.join(table)}}}; unsigned s[80] = {{a, a}}, t = 2, k = 0x5EED123u, pc = 0;\n#define NEXT if (pc + 2 > sizeof(g_vm)) goto END; goto *h[{get}]\nNEXT;\n{body}END: return s[1]; }}\n", f"r += vm_{n}(argc);"


def case(name):
    """extra declarations and statements of main() for one case"""
    rng = random.Random("case " + name)
    rnd = lambda n: bytes(rng.randrange(256) for _ in range(n))
    text = ("".join(rng.choice(["alpha ", "server ", "value=1\n", "config ", "0x20 ", "return "]) for _ in range(40000))).encode()
    if name == "plain": return "", ""
    if name in ("flat", "flat_one", "everything"):
        n = 1 if name == "flat_one" else 12
        d = "".join(flattened(rng, f"flat{i}") for i in range(n)); m = "".join(f"r += flat{i}(argc);" for i in range(n))
        if name != "everything": return d, m
        parts = [case(x) for x in ("antidebug", "strings_xor", "data_64k", "vm")]
        return "".join(x[0] for x in parts) + d, "".join(x[1] for x in parts) + m
    if name == "strings_xor":  # its own key for every text
        d = "NOINLINE static void show(const unsigned char *p, int n, unsigned char k) { char t[80]; for (int i = 0; i < n; i++) t[i] = (char)(p[i] ^ k); puts(t); }\n"; m = ""
        for i, t in enumerate(TEXTS):
            k = rng.randrange(0x81, 0xFF); d += c_bytes(f"t{i}", bytes(c ^ k for c in t.encode() + b"\0")); m += f"show(t{i}, sizeof(t{i}), {k});"
        return d, m
    if name == "strings_stack":
        return "", "".join("{ volatile char t[64]; " + " ".join(f"t[{i}] = {b};" for i, b in enumerate(t.encode() + b"\0")) + " puts((const char *)t); }" for t in TEXTS)
    if name == "strings_stream":
        d = STREAM_C; m = ""
        for i, t in enumerate(TEXTS): d += c_bytes(f"t{i}", stream(t.encode() + b"\0", 0x1234567 + i)); m += f"{{ unsigned char t[80]; unstream(t, t{i}, sizeof(t{i}), {0x1234567 + i}u); puts((char *)t); }}"
        return d, m
    if name == "strings_rc4":  # decrypted and printed inside one function
        d = """NOINLINE static void show(const unsigned char *q, int n, const char *key) { unsigned char s[256], t[80], x; int i, j = 0, k = 0;
for (i = 0; i < 256; i++) s[i] = (unsigned char)i; for (i = 0; i < 256; i++) { j = (j + s[i] + key[i % 11]) & 255; x = s[i]; s[i] = s[j]; s[j] = x; }
for (i = j = 0; k < n; k++) { i = (i + 1) & 255; j = (j + s[i]) & 255; x = s[i]; s[i] = s[j]; s[j] = x; t[k] = q[k] ^ s[(s[i] + s[j]) & 255]; } puts((char *)t); }\n"""; m = ""
        for i, t in enumerate(TEXTS): d += c_bytes(f"t{i}", rc4(t.encode() + b"\0", b"Zq7#kP2!xW%d" % i)); m += f"show(t{i}, sizeof(t{i}), \"Zq7#kP2!xW{i}\");"
        return d, m
    if name == "strings_key":  # a key of 13 bytes, the loop is part of main()
        k = rnd(13); d = c_bytes("g_key", k); m = ""
        for i, t in enumerate(TEXTS): d += c_bytes(f"t{i}", bytes(c ^ k[j % 13] for j, c in enumerate(t.encode() + b"\0"))); m += f"{{ char t[80]; for (unsigned i = 0; i < sizeof(t{i}); i++) t[i] = (char)(t{i}[i] ^ g_key[i % 13]); puts(t); }}"
        return d, m
    if name == "strings_table":  # asked for by number, through a second function
        d = STREAM_C; m = ""
        for i, t in enumerate(TEXTS): d += c_bytes(f"t{i}", stream(t.encode() + b"\0", 0x7654321 + i)); m += f"puts(text({i}));"
        d += "static const struct { const unsigned char *p; int n; unsigned x; } g_list[] = {" + ",".join(f"{{t{i}, sizeof(t{i}), {0x7654321 + i}u}}" for i in range(len(TEXTS))) + "};\n"
        return d + "static char g_text[80];\nNOINLINE static const char *text(int i) { unstream((unsigned char *)g_text, g_list[i].p, g_list[i].n, g_list[i].x); return g_text; }\n", m
    if name in ("data_64k", "data_8k"):
        n = 65536 if name == "data_64k" else 8192
        return STREAM_C + c_bytes("g_enc", stream(text[:n], 0xBADCAFE)) + f"static unsigned char g_dec[{n}];\n", f"unstream(g_dec, g_enc, {n}, 0xBADCAFEu); r += g_dec[argc]; puts((char *)g_dec);"
    if name in ("vm", "script"): return machine(rng, name == "vm")
    if name == "antidebug":
        return DEBUG_C, """
#ifdef _WIN32
    if (IsDebuggerPresent()) ExitProcess(1);
#else
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) _exit(1);
#endif
"""
    if name == "antidebug_hidden":  # the function is looked up by an encrypted name
        f = lambda t, i: c_bytes(t, stream(i + b"\0", 0xABCDEF1))
        return DEBUG_C + STREAM_C + "#ifdef _WIN32\n" + f("g_f", b"IsDebuggerPresent") + "#else\n" + f("g_f", b"ptrace") + "#endif\n", """{ char t[40]; unstream((unsigned char *)t, g_f, sizeof(g_f), 0xABCDEF1u);
#ifdef _WIN32
    BOOL (WINAPI *f)(void) = (BOOL (WINAPI *)(void))GetProcAddress(GetModuleHandleA("kernel32.dll"), t); if (f && f()) ExitProcess(1);
#else
    long (*f)(int, int, void *, void *) = (long (*)(int, int, void *, void *))dlsym(0, t); if (f && f(0, 0, 0, 0) == -1) _exit(1);
#endif
    }"""
    # ---- normal programs
    if name == "debughelp":  # talks to a debugger, does not hide from it
        return DEBUG_C, """
#ifdef _WIN32
    if (IsDebuggerPresent()) OutputDebugStringA("started\\n");
#else
    if (getenv("DEBUG")) puts("started");
#endif
"""
    if name == "aes": return AES_C, "{ unsigned s[4] = {argc, 2, 3, 4}, k[44]; aes_tables(); for (int i = 0; i < 44; i++) k[i] = i * 0x9E3779B9u; aes_block(s, k); r += s[0]; }"
    if name == "picture":  # a real PNG file: noise with structure, compressed
        w = h = 200; raw = b"".join(b"\0" + bytes((x * y // 7 + rng.randrange(40)) & 255 for x in range(w * 3)) for y in range(h))
        chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
        return c_bytes("g_png", png), "r += g_png[argc];"
    if name == "zlib_text": return c_bytes("g_z", zlib.compress(" ".join(str(rng.random()) for _ in range(9000)).encode(), 9)), "r += g_z[argc];"
    if name == "tables":
        import math
        return "static const float g_sin[8192] = {" + ",".join("%.8ff" % math.sin(i / 100) for i in range(8192)) + "};\nstatic const unsigned g_primes[4096] = {" + ",".join(str((i * 2654435761) % 2 ** 32) for i in range(4096)) + "};\n", "r += (int)g_sin[argc] + g_primes[argc];"
    if name == "base64":
        import base64
        return 'static const char g_b64[] = "' + base64.b64encode(rnd(30000)).decode() + '";\n', "r += g_b64[argc];"
    if name == "commands":  # looks commands up by hash: many random numbers compared, never assigned
        c = "".join(f"case {rng.randrange(1 << 28, 1 << 32)}u: r += work{i}(argc, {i}); puts(\"command {i}\"); break;" for i in range(40))
        return "", "unsigned h = 2166136261u; for (const char *p = argv[0]; *p; p++) h = (h ^ *p) * 16777619u; switch (h) {" + c + "}"
    if name == "machine":  # a parser with named states, the honest relative of flattening
        c = "".join(f"case {i}: s = (*p == {rng.randrange(32, 127)}) ? {rng.randrange(30)} : {(i + 1) % 30}; r += {i}; break;" for i in range(30))
        return "", "{ int s = 0; for (const char *p = argv[0]; *p; p++) switch (s) {" + c + "} r += s; }"
    if name == "magics":  # file type numbers assigned and compared in one function, as image and archive readers do
        v = [rng.randrange(1 << 28, 1 << 32) for _ in range(12)]
        return "", "{ volatile unsigned t = (unsigned)argc; " + "".join(f"if (argc == {i + 3}) t = {x}u;" for i, x in enumerate(v)) + "".join(f"if (t == {x}u) puts(\"type {i}\");" for i, x in enumerate(v)) + "}"
    raise KeyError(name)


CASES = {"h": ["flat", "flat_one", "strings_xor", "strings_stack", "strings_stream", "strings_rc4", "strings_key", "strings_table", "data_64k", "data_8k", "vm", "antidebug", "antidebug_hidden", "everything"],
         "b": ["plain", "plain_O0", "plain_O3", "aes", "picture", "zlib_text", "tables", "base64", "commands", "machine", "magics", "script", "debughelp"]}

STUB = """.intel_syntax noprefix
.text
#ifdef X64
#define A rax
#define B rbx
#define SI rsi
    lea rbx, [rip + 0]
#else
#define A eax
#define B ebx
#define SI esi
    call 1f
1:  pop ebx
#endif
    lea SI, [B + 0x11111111]
    mov ecx, 0x22222222
#ifdef STREAM
    mov edx, 0x33333333
2:  mov eax, edx
    shl eax, 13
    xor edx, eax
    mov eax, edx
    shr eax, 17
    xor edx, eax
    mov eax, edx
    shl eax, 5
    xor edx, eax
    xor byte ptr [SI], dl
#else
    xor edx, edx
#ifdef X64
    lea rdi, [rip + key]
#else
    lea edi, [ebx + 0x66666666]
#endif
2:
#ifdef X64
    mov al, byte ptr [rdi + rdx]
#else
    mov al, byte ptr [edi + edx]
#endif
#ifdef SUB
    sub byte ptr [SI], al
#else
    xor byte ptr [SI], al
#endif
    inc edx
    and edx, 0x44444444
#endif
    inc SI
    dec ecx
    jnz 2b
    lea A, [B + 0x55555555]
    jmp A
key:
"""


def zig(*a):
    r = subprocess.run([ZIG, *a], capture_output=True, text=True)
    if r.returncode: sys.exit("zig failed: " + " ".join(a)[:200] + "\n" + r.stderr[:1500])


def stubs():
    res = {}; p = os.path.join(TMP, "stub.S"); open(p, "w").write(STUB)
    for bits, t in ((64, "x86_64-linux-musl"), (32, "x86-linux-musl")):
        for kind in ("XOR", "SUB", "STREAM"):
            o = os.path.join(TMP, f"stub{bits}{kind}.o"); zig("cc", "-target", t, "-c", "-D" + kind, *(["-DX64"] if bits == 64 else []), p, "-o", o)
            d = open(o, "rb").read(); is64 = d[4] == 2
            so = struct.unpack_from("<Q", d, 40)[0] if is64 else struct.unpack_from("<I", d, 32)[0]; es, n, six = struct.unpack_from("<HHH", d, 58 if is64 else 46)
            hdr = [struct.unpack_from("<IIQQQQ" if is64 else "<IIIIII", d, so + i * es) for i in range(n)]
            names = hdr[six][4]; code = next(h for h in hdr if d[names + h[0]:].split(b"\0")[0] == b".text"); res[bits, kind] = d[code[4]:code[4] + code[5]]
    return res


# in front of the stub: "is a debugger there? then crash or quit" (PEB.BeingDebugged; ptrace(PTRACE_TRACEME) by system call)
CHECK = {(64, "exe"): "65488B042560000000807802007402 0F0B", (32, "exe"): "64A130000000807802007402 0F0B",
         (64, "elf"): "31FF31F631D24D31D2B8650000000F05 4885C07909 31FFB83C0000000F05", (32, "elf"): "31DB31C931D231F6B81A000000CD80 85C07909 31DBB801000000CD80"}


def make_stub(st, bits, how, key, stub_va, text_va, size, entry, check=b""):
    return check + make_stub_plain(st, bits, how, key, stub_va + len(check), text_va, size, entry)


def make_stub_plain(st, bits, how, key, stub_va, text_va, size, entry):
    if how in ("pieces", "letters"): how = "stream"
    s = st[bits, "STREAM" if how == "stream" else "SUB" if how == "sub" else "XOR"]; label = stub_va + (7 if bits == 64 else 5); m = lambda v: struct.pack("<I", v & 0xFFFFFFFF)
    for a, b in ((b"\x11" * 4, m(text_va - label)), (b"\x22" * 4, m(size)), (b"\x55" * 4, m(entry - label))): assert s.count(a) == 1, (bits, how, a); s = s.replace(a, b)
    if how == "stream": return s.replace(b"\x33" * 4, m(key))
    for a in (b"\x81\xE2" + b"\x44" * 4,): assert s.count(a) == 1; s = s.replace(a, b"\x81\xE2" + m(len(key) - 1))
    return s.replace(b"\x66" * 4, m(len(s) - 5)) + key


def encrypt(data, how, key):
    if how in ("pieces", "letters"): return globals()[how](data, key)
    if how == "stream": return stream(data, key)
    if how == "sub": return bytes((b + key[i % len(key)]) & 255 for i, b in enumerate(data))  # the stub subtracts
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def pieces(data, seed):
    """layout only (no stub undoes it): every other 2 KB encrypted, as protectors that decrypt function by function leave it"""
    return b"".join(stream(data[i:i + 2048], seed + i) if i // 2048 % 2 == 0 else data[i:i + 2048] for i in range(0, len(data), 2048))


def letters(data, seed):
    """layout only: encrypted, then written as the letters a-p, so that the entropy stays low"""
    return bytes(97 + n for b in stream(data[:len(data) // 2], seed) for n in (b >> 4, b & 15)).ljust(len(data), b"a")


def crypt_pe(src, dst, st, how, key, share, check=False):
    pe = pefile.PE(src); first = min(x.PointerToRawData for x in pe.sections if x.SizeOfRawData)
    if pe.sections[-1].get_file_offset() + 80 > first:  # no room for a section header (UPX): larger headers
        for x in pe.sections: x.PointerToRawData += 0x200
        pe.OPTIONAL_HEADER.SizeOfHeaders += 0x200; d = pe.write(); pe = pefile.PE(data=bytes(d[:first]) + bytes(0x200) + bytes(d[first:]))
    e = pe.OPTIONAL_HEADER.AddressOfEntryPoint; t = pe.sections[0]
    if not t.SizeOfRawData: t = next(x for x in pe.sections if x.contains_rva(e))  # UPX: the section with its stub and data
    bits = 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32
    al, fa = pe.OPTIONAL_HEADER.SectionAlignment, pe.OPTIONAL_HEADER.FileAlignment; last = pe.sections[-1]; up = lambda v, a: (v + a - 1) // a * a
    rva = up(last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData), al); size = int(min(t.Misc_VirtualSize, t.SizeOfRawData) * share)
    s = make_stub(st, bits, how, key, rva, t.VirtualAddress, size, e, bytes.fromhex(CHECK[bits, "exe"]) if check else b"")
    end = last.get_file_offset() + 40; assert end + 40 <= min(x.PointerToRawData for x in pe.sections if x.SizeOfRawData), "no room for a section header"
    t.Characteristics |= 0x80000000; pe.FILE_HEADER.NumberOfSections += 1; pe.OPTIONAL_HEADER.AddressOfEntryPoint = rva; pe.OPTIONAL_HEADER.SizeOfImage = up(rva + len(s), al); pe.OPTIONAL_HEADER.DllCharacteristics &= ~0x40
    d = bytearray(pe.write()); raw = up(len(d), fa); d += bytes(raw - len(d)) + s + bytes(up(len(s), fa) - len(s))
    d[end:end + 40] = struct.pack("<8sIIIIIIHHI", b".boot", len(s), rva, up(len(s), fa), raw, 0, 0, 0, 0, 0x60000020)
    o = t.PointerToRawData; d[o:o + size] = encrypt(bytes(d[o:o + size]), how, key); open(dst, "wb").write(d)


def crypt_elf(src, dst, st, how, key, share, strip=False, check=False):
    d = bytearray(open(src, "rb").read()); is64 = d[4] == 2; u = lambda f, o: struct.unpack_from("<" + f, d, o)
    entry, po, so = u("QQQ", 24) if is64 else u("III", 24); ps, pn, ss, sn, sx = u("HHHHH", 54 if is64 else 42)
    P = []
    for i in range(pn):
        o = po + i * ps; v = u("IIQQQQQQ", o) if is64 else u("IIIIIIII", o); P.append((o, *((v[0], v[1], v[2], v[3], v[5], v[6]) if is64 else (v[0], v[6], v[1], v[2], v[4], v[5]))))
    sec = [u("IIQQQQ" if is64 else "IIIIII", so + i * ss) for i in range(sn)]; names = sec[sx][4]
    text = next(x for x in sec if bytes(d[names + x[0]:names + x[0] + 6]) == b".text\0"); va, off, size = text[3], text[4], int(text[5] * share); check = bytes.fromhex(CHECK[64 if is64 else 32, "elf"]) if check else b""
    top = max(p[4] + p[6] for p in P if p[1] == 1); d += bytes(-len(d) % 16); at = len(d); sva = (top + 0xFFF) // 0x1000 * 0x1000 + at % 0x1000
    s = make_stub(st, 64 if is64 else 32, how, key, sva, va, size, entry, check); d += s; d[off:off + size] = encrypt(bytes(d[off:off + size]), how, key)
    # GNU_STACK, NOTE, GNU_PROPERTY, GNU_RELRO, GNU_EH_FRAME, PHDR: programs start without them
    free = next((p[0] for t in (0x6474E551, 4, 0x6474E553, 0x6474E552, 0x6474E550, 6) for p in P if p[1] == t), None)
    assert free, "no free program header"
    for o, t, fl, f, v, fs, ms in P:
        if t == 1 and f <= off < f + fs: struct.pack_into("<I", d, o + (4 if is64 else 24), 7)
        if o == free: struct.pack_into("<IIQQQQQQ" if is64 else "<IIIIIIII", d, o, *((1, 5, at, sva, sva, len(s), len(s), 0x1000) if is64 else (1, at, sva, sva, len(s), len(s), 5, 0x1000)))
    struct.pack_into("<Q" if is64 else "<I", d, 24, sva)
    if strip: struct.pack_into("<Q" if is64 else "<I", d, 40 if is64 else 32, 0); struct.pack_into("<HHH", d, 58 if is64 else 46, 0, 0, 0)
    open(dst, "wb").write(d)


def msvc(jobs):
    """the same programs built by Visual Studio's compiler (cl), for the cases where the compiler matters"""
    vs = subprocess.run([os.path.join(os.environ["ProgramFiles(x86)"], "Microsoft Visual Studio", "Installer", "vswhere.exe"), "-latest", "-products", "*", "-property", "installationPath"], capture_output=True, text=True).stdout.strip()
    for arch, name in (("vcvars64", "msvc64"), ("vcvarsamd64_x86", "msvc32")):
        env = subprocess.run(f'"{vs}\\VC\\Auxiliary\\Build\\{arch}.bat" >nul 2>nul && set', shell=True, capture_output=True, text=True, errors="replace").stdout
        env = dict(x.split("=", 1) for x in env.splitlines() if "=" in x); cl = shutil.which("cl", path=env.get("Path") or env.get("PATH"))
        for case_name, src in jobs:
            for opt, tail in (("/O2", ""), ("/Od", "d")):
                o = os.path.join(TMP, f"{case_name}{name}{tail}.obj"); dst = os.path.join(OUT, f"h_{case_name}_{name}{tail}.exe")
                r = subprocess.run([cl, "/nologo", opt, "/MT", "/w", "/TC", "/D_CRT_SECURE_NO_WARNINGS", src, "/Fo" + o, "/Fe" + dst, "/link", "/INCREMENTAL:NO"], capture_output=True, text=True, errors="replace", env=env, cwd=TMP)
                if r.returncode: sys.exit("cl failed: " + case_name + "\n" + r.stdout[:1500])


def main():
    only = sys.argv[1:]
    if not only: shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(TMP); rng = random.Random(1); jobs = []
    head = '#include <stdio.h>\n#include <string.h>\n#ifdef _MSC_VER\n#define NOINLINE __declspec(noinline)\n#else\n#define NOINLINE __attribute__((noinline))\n#endif\n' + ordinary(rng)
    for kind, names in CASES.items():
        for name in names:
            if only and name not in only: continue
            opt = {"plain_O0": "-O0", "plain_O3": "-O3"}.get(name, "-O2"); d, m = case(name.split("_O")[0]); src = os.path.join(TMP, name + ".c")
            open(src, "w").write(head + d + "int main(int argc, char **argv)\n{\n    unsigned r = ordinary(argc);\n    " + m + "\n    printf(\"%u\\n\", r);\n    return 0;\n}\n")
            for b, (t, extra, ext) in BUILDS.items(): jobs.append(("cc", "-target", t, opt, "-s", "-fno-sanitize=undefined", *extra, src, "-o", os.path.join(OUT, f"{kind}_{name}_{b}.{ext}")))
    decoded = [n for n in CASES["h"] if n.startswith("strings_") and n not in ("strings_xor", "strings_stack") and (not only or n in only)]
    if os.name == "nt": msvc([(n, os.path.join(TMP, n + ".c")) for n in decoded])
    if only and not shutil.which(ZIG): jobs = []; print("no zig: only the Visual Studio builds")
    with ThreadPoolExecutor(8) as ex: list(ex.map(lambda a: zig(*a), jobs))
    if only: shutil.rmtree(TMP); print(len(jobs) + 4 * len(decoded), "programs"); return
    st = stubs(); r = random.Random(2); key = lambda n: bytes(r.randrange(1, 256) for _ in range(n))
    methods = {"xor1": ("xor", key(1), 1), "sub1": ("sub", key(1), 1), "xor4": ("xor", key(4), 1), "xor16": ("xor", key(16), 1), "xor64": ("xor", key(64), 1), "stream": ("stream", 0x51F15E5, 1), "half": ("stream", 0x7777123, 0.5), "pieces": ("pieces", 0x1111, 1), "letters": ("letters", 0x2222, 1)}
    for b, (_, _, ext) in BUILDS.items():
        src = os.path.join(OUT, f"b_plain_{b}.{ext}")
        for n, (how, k, share) in methods.items(): (crypt_pe if ext == "exe" else crypt_elf)(src, os.path.join(OUT, f"h_code_{n}_{b}.{ext}"), st, how, k, share)
        crypt = crypt_pe if ext == "exe" else crypt_elf; f = lambda n: os.path.join(OUT, f"{n}_{b}.{ext}")
        crypt(src, f("h_code_stubcheck"), st, "xor", key(4), 1, check=True)               # the stub looks for a debugger first
        crypt(f("h_everything"), f("h_everything_code"), st, "stream", 0x3333, 1)         # all obfuscations, then encrypted
        crypt(f("h_code_stream"), f("h_layers2"), st, "xor", key(16), 1)
        if ext == "exe": crypt(f("h_layers2"), f("h_layers3"), st, "sub", key(4), 1, check=True)
        if ext == "elf": crypt_elf(src, os.path.join(OUT, f"h_code_nosections_{b}.elf"), st, "stream", 0x99, 1, True)
        if shutil.which("upx") and b != "dyn64":
            o = os.path.join(OUT, f"h_upx_{b}.{ext}"); u = subprocess.run(["upx", "-q", "-o", o, src], capture_output=True, text=True)
            if u.returncode: print("upx:", b, (u.stdout + u.stderr).strip()[-160:]); continue
            d = open(o, "rb").read(); d = d.replace(b"UPX!", b"\x91\x17\x5A\xC3").replace(b"UPX0", b".cod").replace(b"UPX1", b".dat").replace(b"UPX2", b".res"); open(os.path.join(OUT, f"h_upxhidden_{b}.{ext}"), "wb").write(d)
            if ext == "exe": crypt(o, f("h_upx_encrypted"), st, "stream", 0x4444, 1)  # encrypted on top of UPX
    shutil.rmtree(TMP); print(len(os.listdir(OUT)), "programs"); print("CRYPT_SAMPLES_OK")


if __name__ == "__main__": main()
