"""Test samples with something inside (nothing is ever run; they are only scanned):

  make_wrapped_samples.py prepare   the .bin inputs of src/payload.rc, from the hello builds
  make_wrapped_samples.py finish    payload64.exe: fill the .data slot, append the overlay
                                    pyinstaller_like64.exe, pyinstaller_like64_tail.exe
                                    electron_like/electron_like64.exe + resources/app.asar
  make_wrapped_samples.py upx       pyinstaller_like64_upx.exe: the same archive behind a UPX-packed starter

The containers are written from the public format descriptions (PyInstaller's CArchive and PYZ, Electron's asar) around
our own hello64.exe and the small scripts below; no PyInstaller or Electron code is included."""
import gzip
import importlib.util
import json
import lzma
import marshal
import os
import struct
import sys
import zlib

here = os.path.dirname(os.path.abspath(__file__))

# the Python "program": the test compares the extracted byte code with a fresh compile of these
SCRIPTS = {
    "hello_main": "import helper_mod\nfrom pkg import inner\nprint(helper_mod.greet('sample'), inner.VALUE)\n",
    "pyiboot01_bootstrap": "import sys\nSTART = 'stand-in for the bootstrap script'\n",
    "pyi_rth_sample": "HOOK = 'stand-in for a runtime hook'\n",
}
MODULES = {  # name -> (is package, source)
    "helper_mod": (False, "SECRET = 'text from the module'\n\ndef greet(name):\n    return 'hello ' + name\n"),
    "pkg": (True, "# package\n"),
    "pkg.inner": (False, "VALUE = [n * n for n in range(5)]\n"),
}
BOOT_MODULE = ("pyimod01_archive", "MARK = 'stand-in for the archive module'\n")
DATA = {"data/readme.txt": b"a data file of the program\n" * 20, "tool.exe": b"MZ not a real program, only its name matters\n"}
ASAR = {
    "package.json": json.dumps({"name": "electron-like", "version": "1.0.0", "main": "main.js"}).encode(),
    "main.js": b"const util = require('./lib/util');\nconsole.log(util.hello('sample'));\n",
    "lib/util.js": b"exports.hello = (n) => 'hello ' + n;\n",
    "start.bat": b"@echo off\r\necho only its name matters\r\n",
    "img/logo.svg": b"<svg xmlns='http://www.w3.org/2000/svg'/>\n",
}


def read(name):
    with open(os.path.join(here, name), "rb") as f:
        return f.read()


def write(name, data):
    path = os.path.join(here, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def xor(data, key):
    return bytes(b ^ key for b in data)


def xor_keep_zeros(data, key):
    return bytes(b if b in (0, key) else b ^ key for b in data)


def prepare():
    write("src/payload_plain.bin", read("hello32.exe"))
    write("src/payload_xor.bin", xor(read("hello_dll64.dll"), 0x5A))
    write("src/payload_zlib.bin", zlib.compress(read("hello64.exe"), 9))
    write("src/payload_lzma.bin", lzma.compress(read("hello_dll32.dll"), format=lzma.FORMAT_ALONE))
    write("src/payload_gzip.bin", gzip.compress(read("hello32.exe"), 9, mtime=0))
    write("src/payload_decoy1.bin", b"MZ is how programs start, but this is only text. This program cannot be run in DOS mode. PE\0\0" * 40)
    write("src/payload_decoy2.bin", zlib.compress(b"compressed, but not a program. " * 200, 9))


def finish_payload():
    data = bytearray(read("payload64.exe"))
    at = data.find(b"PAYLOAD_SLOT")
    assert at > 0 and data.count(b"PAYLOAD_SLOT") == 1
    dll = xor_keep_zeros(read("hello_dll32.dll"), 0x21)
    assert len(dll) <= 0x40000 - 0x100
    data[at:at + 0x40000] = b"\0" * 0x40000
    data[at + 0x100:at + 0x100 + len(dll)] = dll
    data += xor(read("hello64.exe"), 0xC3) + b"END OF THE OVERLAY\0\0"
    write("payload64.exe", bytes(data))


def pyz(magic):
    body, toc = bytearray(b"PYZ\0" + magic + b"\0\0\0\0" + b"\0" * 5), []
    for name, (is_package, source) in MODULES.items():
        blob = zlib.compress(marshal.dumps(compile(source, name.replace(".", "/") + ".py", "exec")), 6)
        toc.append((name, (1 if is_package else 0, len(body), len(blob))))
        body += blob
    struct.pack_into("!I", body, 8, len(body))
    return bytes(body) + marshal.dumps(toc)


def pyinstaller_archive():
    magic = importlib.util.MAGIC_NUMBER
    items = [  # (type, name, data, compressed), in the order PyInstaller uses
        ("m", BOOT_MODULE[0], marshal.dumps(compile(BOOT_MODULE[1], BOOT_MODULE[0] + ".py", "exec")), True),
        ("s", "pyiboot01_bootstrap", None, True),
        ("s", "pyi_rth_sample", None, True),
        ("s", "hello_main", None, True),
        ("x", "data\\readme.txt", DATA["data/readme.txt"], True),
        ("b", "tool.exe", DATA["tool.exe"], False),
        ("o", "pyi-contents-directory _internal", b"", False),
        ("z", "PYZ.pyz", pyz(magic), False),
    ]
    body, toc = bytearray(), bytearray()
    for kind, name, data, compressed in items:
        if data is None:
            data = marshal.dumps(compile(SCRIPTS[name], name + ".py", "exec"))
        stored = zlib.compress(data, 9) if compressed else data
        raw = name.encode() + b"\0"
        raw += b"\0" * (-(18 + len(raw)) % 16)
        toc += struct.pack("!IIIIBc", 18 + len(raw), len(body), len(stored), len(data), int(compressed), kind.encode()) + raw
        body += stored
    version = sys.version_info[0] * 100 + sys.version_info[1]
    library = ("python%d%d.dll" % sys.version_info[:2]).encode()
    length = len(body) + len(toc) + 88
    cookie = struct.pack("!8sIIII64s", b"MEI\014\013\012\013\016", length, len(body), len(toc), version, library)
    return bytes(body) + bytes(toc) + cookie


def pyinstaller():
    program = read("hello64.exe") + pyinstaller_archive()
    write("pyinstaller_like64.exe", program)
    write("pyinstaller_like64_tail.exe", program + b"\0" * 8 + b"stands in for a signature " * 60)


def electron():
    tree, blob = {"files": {}}, bytearray()
    for name, data in ASAR.items():
        node = tree
        *folders, leaf = name.split("/")
        for folder in folders:
            node = node["files"].setdefault(folder, {"files": {}})
        node["files"][leaf] = {"size": len(data), "offset": str(len(blob))}
        blob += data
    text = json.dumps(tree, separators=(",", ":")).encode()
    padded = text + b"\0" * (-len(text) % 4)
    header = struct.pack("<II", 4 + len(padded), len(text)) + padded  # Chromium pickle: payload size, string size, string
    write("electron_like/resources/app.asar", struct.pack("<II", 4, len(header)) + header + bytes(blob))
    # Chromium's "CPADinfo" section marks an Electron EXE; updater64.exe is another program in the same folder
    program = read("hello64.exe")
    assert 0 < program.find(b".fptable") < 0x400  # the section header
    write("electron_like/electron_like64.exe", program.replace(b".fptable", b"CPADinfo", 1))
    write("electron_like/updater64.exe", program)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] == ["finish"]:
        finish_payload()
        pyinstaller()
        electron()
    elif sys.argv[1:] == ["upx"]:
        write("pyinstaller_like64_upx.exe", read("hello64_upx.exe") + pyinstaller_archive())
    else:
        sys.exit(__doc__)
