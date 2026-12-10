r"""RansomGuard TEST ATTACKER.

This program REALLY encrypts files (a stream cipher built from SHA-256, producing the same random-looking
output real ransomware produces), renames them with a new extension and drops a ransom-note file.
Running real ransomware to test a detector would be dangerous, so this tool has safety rules:

  * it only runs inside a folder that contains the marker file  .ransomguard_testzone
  * it never touches files outside that folder, files larger than 5 MB, or the marker itself
  * it saves the key to  .ransomguard_testzone_key  so you can decrypt with  --decrypt

    py -3 tools\test_attacker.py C:\RG_TestZone               # attack at 10 files/second
    py -3 tools\test_attacker.py C:\RG_TestZone --rate 25
    py -3 tools\test_attacker.py C:\RG_TestZone --decrypt     # undo (if RansomGuard did not)
"""
import argparse
import hashlib
import os
import secrets
import sys
import time

MARKER = ".ransomguard_testzone"
KEYFILE = ".ransomguard_testzone_key"
NOTE = "README_DECRYPT_YOUR_FILES.txt"
NOTE_TEXT = ("YOUR FILES HAVE BEEN ENCRYPTED\n\nThis is a RansomGuard TEST. Your files are encrypted. To decrypt, send 0.5 bitcoin to the wallet address "
             "below and email your ID. (No real payment, no real attacker: test zone only.)\n")
MAX = 5 * 1024 * 1024


def keystream(key: bytes, n: int) -> bytes:
    out, i = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(key + i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])


def xor(data: bytes, key: bytes) -> bytes:
    ks = keystream(key, len(data))
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(data), "big") if data else data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--rate", type=float, default=10.0, help="files per second")
    ap.add_argument("--ext", default=".locked")
    ap.add_argument("--decrypt", action="store_true")
    a = ap.parse_args()
    root = os.path.abspath(a.folder)
    if not os.path.isfile(os.path.join(root, MARKER)):
        print(f"REFUSED: {root} has no {MARKER} marker. Create a test zone with tools/make_testzone.py.")
        return 2
    keypath = os.path.join(root, KEYFILE)
    if a.decrypt:
        key = bytes.fromhex(open(keypath).read().strip())
        n = 0
        for d, _, files in os.walk(root):
            for f in files:
                if f.endswith(a.ext):
                    p = os.path.join(d, f)
                    data = open(p, "rb").read()
                    open(p[: -len(a.ext)], "wb").write(xor(data, key))
                    os.remove(p)
                    n += 1
        print(f"Decrypted {n} files.")
        return 0
    key = secrets.token_bytes(32)
    open(keypath, "w").write(key.hex())
    targets = []
    for d, _, files in os.walk(root):
        for f in sorted(files):
            p = os.path.join(d, f)
            if f in (MARKER, KEYFILE, NOTE):
                continue
            if f.endswith(a.ext) or os.path.getsize(p) > MAX:
                continue
            targets.append(p)
    targets.sort(key=lambda p: (os.path.basename(p)))      # alphabetical, like many real families
    print(f"[attacker] pid {os.getpid()} encrypting {len(targets)} files at {a.rate}/s in {root}", flush=True)
    for i, p in enumerate(targets):
        try:
            data = open(p, "rb").read()
            open(p, "wb").write(xor(data, key))
            os.rename(p, p + a.ext)
        except OSError as exc:
            print(f"[attacker] skip {p}: {exc}", flush=True)
        if i == 4:
            open(os.path.join(root, NOTE), "w").write(NOTE_TEXT)
        time.sleep(1.0 / a.rate)
    print("[attacker] finished", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
