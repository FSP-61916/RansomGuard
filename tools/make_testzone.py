r"""Create a TEST ZONE: a folder of real, ordinary documents (txt, csv, md, json, log, docx, zip, png)
plus the marker file that allows test_attacker.py to run inside it.

    py -3 tools\make_testzone.py C:\RG_TestZone
"""
import argparse
import json
import os
import random
import struct
import sys
import zipfile
import zlib

MARKER = ".ransomguard_testzone"
WORDS = ("budget report quarter revenue customer invoice project meeting schedule policy security review draft final approval vendor contract "
         "payment employee training network server backup update release feature roadmap analysis summary risk audit compliance").split()


def text(rng, n):
    return " ".join(rng.choice(WORDS) for _ in range(n))


def png_bytes(rng):
    w = h = 48
    raw = b"".join(b"\x00" + bytes(rng.choice((40, 90, 160, 220)) for _ in range(w * 3)) for _ in range(h))
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def write_docx(path, body):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{body}</w:t></w:r></w:p></w:body></w:document>')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--count", type=int, default=80, help="number of documents (default 80)")
    a = ap.parse_args()
    rng = random.Random(7)
    root = os.path.abspath(a.folder)
    for sub in ("", "Finance", "Projects", "Photos"):
        os.makedirs(os.path.join(root, sub), exist_ok=True)
    open(os.path.join(root, MARKER), "w").write("RansomGuard test zone. test_attacker.py may encrypt files in this folder.\n")
    kinds = ["txt", "csv", "md", "json", "log", "docx", "zip", "png"]
    for i in range(a.count):
        k, d = kinds[i % len(kinds)], ("Finance", "Projects", "Photos", "")[i % 4]
        p = os.path.join(root, d, f"{'doc' if k not in ('png',) else 'img'}_{i:03d}.{k}")
        if k in ("txt", "md", "log"):
            open(p, "w").write(text(rng, 3000))
        elif k == "csv":
            open(p, "w").write("id,item,amount\n" + "\n".join(f"{j},{rng.choice(WORDS)},{rng.randint(10, 9999)}" for j in range(900)))
        elif k == "json":
            json.dump({"records": [{"id": j, "name": rng.choice(WORDS), "value": rng.random()} for j in range(500)]}, open(p, "w"))
        elif k == "docx":
            write_docx(p, text(rng, 400))
        elif k == "zip":
            with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("notes.txt", text(rng, 2500))
        elif k == "png":
            open(p, "wb").write(png_bytes(rng))
    print(f"Test zone ready: {root} ({a.count} documents). Protect this folder in RansomGuard.")


if __name__ == "__main__":
    sys.exit(main())
