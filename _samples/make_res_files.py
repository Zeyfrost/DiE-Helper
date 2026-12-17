"""Writes src/hello_res.ico and src/hello_res.txt, the two generated inputs of src/hello_res.rc (the resource test
sample hello_res32/64.exe). They are made here so that no binary file has to be kept in the repository."""
import os
import struct

src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")

# 32x32 32-bit icon: a colour gradient (BITMAPINFOHEADER, pixels, empty AND mask)
w = h = 32
pixels = b"".join(struct.pack("<BBBB", (x * 8) & 255, (y * 8) & 255, 128, 255) for y in range(h) for x in range(w))
mask = b"\0" * (4 * h)
header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, len(pixels) + len(mask), 0, 0, 0, 0)
image = header + pixels + mask

with open(os.path.join(src, "hello_res.ico"), "wb") as f:
    f.write(struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(image), 22) + image)

# text that compresses well: UPX packs it into the image, the unpacked copy must have it back byte for byte
with open(os.path.join(src, "hello_res.txt"), "w", newline="\n") as f:
    for i in range(400):
        f.write("Line %04d of the RCDATA blob: the same words over and over compress well.\n" % i)
