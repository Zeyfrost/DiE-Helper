"""AutoIt test samples (nothing is ever run; they are only scanned):

  make_autoit_sample.py prepare   src/autoit_script.bin, the input of src/autoit.rc (RCDATA SCRIPT)
  make_autoit_sample.py finish    autoit_like64_overlay.exe: the same container after the image of hello64.exe

The container is written from the public description of Aut2Exe's EA06 format (AutoIt 3.2.6 and later): a marker,
then FILE records whose fields are encrypted with the "LAME" generator, contents optionally compressed with AutoIt's
LZSS, and the script compiled to tokens. No AutoIt code is included; the script below is our own. The expected .au3
text (EXPECTED) is what the Helper must write back."""
import os
import struct
import sys

here = os.path.dirname(os.path.abspath(__file__))

MARKER = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d") + b"AU3!EA06"
FILE_TAG = struct.pack("<I", 0x52CA436B)  # "FILE", encrypted with seed 0x18EE (checked below)
NOTE = b"a text file added with FileInstall\r\n" * 10
TOOL = b"MZ not a real program, only its name matters\r\n" + bytes(range(256)) * 4

# token numbers in AutoIt's keyword and function tables
KW = {"Local": 28, "For": 13, "To": 15, "Next": 14, "If": 4, "Then": 5, "Exit": 35, "Func": 32, "Return": 34, "EndFunc": 33}
FN = {"MsgBox": 249, "ConsoleWrite": 33}

EXPECTED = (
    'Local $sName = "sample"\r\n'
    'MsgBox ( 0 , "Title" , "Hello ""quoted"" " & $sName )\r\n'
    "For $i = 1 To 3\r\n"
    "\tConsoleWrite ( $i & @CRLF )\r\n"
    "Next\r\n"
    'If $sName = "x" Then Exit\r\n'
    "Func Greet ( $sWho )\r\n"
    '\tReturn "hi " & $sWho\r\n'
    "EndFunc\r\n"
    "Local $f = 1.5 + 4294967296\r\n"
)


def lame_stream(seed, n):
    """AutoIt EA06's generator: 17 words, two indexes, a double built from 32 bits; one byte per two steps."""
    state, out = [], bytearray()
    for _ in range(17):
        seed = (1 - seed * 0x53A9B4FB) & 0xFFFFFFFF
        state.append(seed)
    idx = [0, 10]

    def push():
        rol = lambda v, s: ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
        r = (rol(state[idx[0]], 9) + rol(state[idx[1]], 13)) & 0xFFFFFFFF
        state[idx[0]] = r
        idx[0] = 16 if idx[0] == 0 else idx[0] - 1
        idx[1] = 16 if idx[1] == 0 else idx[1] - 1
        bits = ((0x3FF00000 | (r >> 12)) << 32) | ((r << 20) & 0xFFFFFFFF)
        return struct.unpack("<d", struct.pack("<Q", bits))[0] - 1.0

    for _ in range(9):
        push()
    for _ in range(n):
        push()
        out.append(min(int(push() * 256.0), 255))
    return bytes(out)


def lame(data, seed):
    return bytes(a ^ b for a, b in zip(data, lame_stream(seed & 0xFFFF, len(data))))


def lzss(data):
    """AutoIt's LZSS (EA06): bit 1 = a literal byte, bit 0 = a copy (15-bit distance, length code), MSB first, 16-bit words."""
    bits = []

    def put(value, count):
        bits.extend((value >> (count - 1 - i)) & 1 for i in range(count))

    i = 0
    while i < len(data):
        best_len, best_dist = 0, 0
        for dist in range(1, min(i, 32767) + 1):
            n = 0
            while i + n < len(data) and n < 400 and data[i + n] == data[i + n - dist]:
                n += 1
            if n > best_len:
                best_len, best_dist = n, dist
        if best_len >= 3:
            put(0, 1)
            put(best_dist, 15)
            m = best_len - 3
            if m < 3:
                put(m, 2)
            elif m < 10:
                put(3, 2), put(m - 3, 3)
            elif m < 41:
                put(3, 2), put(7, 3), put(m - 10, 5)
            elif m < 296:
                put(3, 2), put(7, 3), put(31, 5), put(m - 41, 8)
            else:
                put(3, 2), put(7, 3), put(31, 5), put(255, 8)
                rest = m - 296
                while rest >= 255:
                    put(255, 8)
                    rest -= 255
                put(rest, 8)
            i += best_len
        else:
            put(1, 1)
            put(data[i], 8)
            i += 1
    bits.extend([0] * (-len(bits) % 16))
    packed = bytes(int("".join(map(str, bits[k:k + 8])), 2) for k in range(0, len(bits), 8))
    return b"EA06" + struct.pack(">I", len(data)) + packed


def xs(text):
    """a name or string token: its length, then UTF-16 characters XOR-ed with that length"""
    return struct.pack("<I", len(text)) + b"".join(struct.pack("<H", ord(c) ^ len(text)) for c in text)


def tokens():
    kw = lambda k: b"\x00" + struct.pack("<i", KW[k])
    kwn = lambda k: b"\x30" + xs(k.upper())  # keyword by name (stored in capitals)
    var = lambda v: b"\x33" + xs(v)
    s = lambda t: b"\x36" + xs(t)
    num = lambda n: b"\x05" + struct.pack("<I", n)
    op = {",": 0x40, "=": 0x41, "(": 0x47, ")": 0x48, "+": 0x49, "&": 0x4D}
    o = lambda c: bytes([op[c]])
    end = b"\x7F"
    lines = [
        kw("Local") + var("sName") + o("=") + s("sample"),
        b"\x01" + struct.pack("<i", FN["MsgBox"]) + o("(") + num(0) + o(",") + s("Title") + o(",") + s('Hello "quoted" ') + o("&") + var("sName") + o(")"),
        kwn("For") + var("i") + o("=") + num(1) + kw("To") + num(3),
        b"\x31" + xs("CONSOLEWRITE") + o("(") + var("i") + o("&") + b"\x32" + xs("CRLF") + o(")"),
        kw("Next"),
        kw("If") + var("sName") + o("=") + s("x") + kw("Then") + kw("Exit"),
        kw("Func") + b"\x34" + xs("Greet") + o("(") + var("sWho") + o(")"),
        kw("Return") + s("hi ") + o("&") + var("sWho"),
        kwn("EndFunc"),
        kw("Local") + var("f") + o("=") + b"\x20" + struct.pack("<d", 1.5) + o("+") + b"\x10" + struct.pack("<Q", 4294967296),
    ]
    return struct.pack("<I", len(lines)) + b"".join(line + end for line in lines)


def record(subtype, name, content, compress):
    stored = lzss(content) if compress else content
    sub = subtype.encode("utf-16-le")
    nam = name.encode("utf-16-le")
    out = FILE_TAG
    out += struct.pack("<I", len(subtype) ^ 0xADBC) + lame(sub, len(subtype) + 0xB33F)
    out += struct.pack("<I", len(name) ^ 0xF820) + lame(nam, len(name) + 0xF479)
    out += bytes([1 if compress else 0]) + struct.pack("<III", len(stored) ^ 0x87BC, len(content) ^ 0x87BC, 0 ^ 0xA685)
    out += b"\0" * 16  # creation and change time
    return out + lame(stored, 0x2477)


def container():
    assert lame(b"FILE", 0x18EE) == FILE_TAG, "the LAME generator does not match AutoIt's"
    body = MARKER + b"\0" * 16
    body += record(">>>AUTOIT SCRIPT<<<", "C:\\build\\sample.au3", tokens(), True)
    body += record("C:\\build\\data\\note.txt", "note.txt", NOTE, False)
    body += record("C:\\build\\bin\\tool.exe", "tool.exe", TOOL, True)
    return body


def write(name, data):
    with open(os.path.join(here, name), "wb") as f:
        f.write(data)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        write("src/autoit_script.bin", container())
    elif sys.argv[1:] == ["finish"]:
        with open(os.path.join(here, "hello64.exe"), "rb") as f:
            write("autoit_like64_overlay.exe", f.read() + container())
    elif sys.argv[1:] == ["expected"]:
        sys.stdout.write(EXPECTED.replace("\r\n", "\n"))
    else:
        sys.exit(__doc__)
