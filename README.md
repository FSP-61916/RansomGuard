# RansomGuard

**Behaviour-based ransomware detection, containment and recovery for Windows.**
It watches folders you choose, recognises the *behaviour* of ransomware (not a signature), finds the process doing it,
stops it, and restores your files from a backup vault. Python standard library only (nothing to `pip install`).

## 1. Problem

Signature antivirus misses new ransomware. But every ransomware family has to do the same things: rewrite many files
with random-looking (encrypted) data, rename them, and leave a ransom note. RansomGuard detects *those behaviours* in real time.

## 2. What it really does

```
 protected folders --scan every 1 s--> monitor.py   created / modified / renamed / deleted
                                          | per file: Shannon entropy + file-type signature (magic bytes)
                                          v
                                      detector.py   7 behavioural signals -> threat score 0-100 (explained)
                                          |
                                   score >= 50 -> INCIDENT opened
                                          |
                  score >= 75 (critical) -> responder.py  which process wrote the most bytes? -> kill it
                                          |
                  engine.py  ->  vault.py  clean backups  ->  RESTORE + quarantine encrypted files
                                          |
                                      server.py (127.0.0.1:8081)  ->  animated dashboard
```

| Signal | Why it indicates ransomware | Points |
|---|---|---|
| Decoy (canary) file touched | Nothing legitimate edits the hidden decoy files RansomGuard plants | +60 |
| Files turned into random-looking data | Encrypted data has entropy near 8 bits/byte; normal text is ~4-5 | 15 / 40 / 55 |
| Documents lost their file-type signature | A real `.docx` starts with `PK`, a PDF with `%PDF`; encryption destroys that (this also catches Office/zip files, whose entropy is naturally high) | 15 / 40 / 55 |
| Mass renaming / new extensions | `report.docx` -> `report.docx.locked` | +30 |
| Ransom-note file appeared | New `README_DECRYPT*.txt` containing "bitcoin / decrypt / your files..." | +40 |
| Many files modified quickly | 10+ / 30+ files in 15 s | 25 / 40 |
| Many files deleted | 10+ deletions in 15 s | +20 |

Several weak signals add up, so a single legitimate event (a big zip copied in, a bulk text edit) stays below the alert threshold.

**Containment:** on a critical incident the engine samples bytes written per process for one second
(Linux: `/proc/<pid>/io`; Windows: `Win32_Process.WriteTransferCount` via `scripts\top-writers.ps1`), picks the top writer
and terminates it. It never touches protected system processes (`svchost`, `lsass`, `explorer`, anything under `C:\Windows`, itself and its parents).
**Auto-contain is OFF by default**; switch it on in the dashboard, or press *Contain now* yourself.

**Recovery:** while the folder is calm, every file is copied to `data\vault`. The vault never overwrites a clean copy with content that
looks encrypted. *Restore* puts the clean copies back and moves encrypted files to `data\quarantine` (nothing is deleted).

## 3. Install and run (desktop program)

RansomGuard is a local program: everything runs on your PC and the dashboard only listens on `127.0.0.1`. It opens in its own
app-style window (Edge/Chrome `--app` mode: no tabs, no address bar), plus a small status window.

Requirements: Windows 10/11 and Python 3.10+ from python.org (tick **"Add python.exe to PATH"**; keep **tcl/tk** ticked, it is the default).

1. Extract the folder anywhere, e.g. `C:\RansomGuard`.
2. **Double-click `RansomGuard.pyw`** (or `RansomGuard.bat`). Click **Yes** on the Windows (UAC) prompt: Administrator rights let it stop a malicious process.
3. In the dashboard click **Browse...**, pick a folder (for example *Documents*), click **Protect**.
4. Optional: right-click `create_shortcut.ps1` > *Run with PowerShell* to get a Desktop / Start-menu shortcut.

* Closing the dashboard window does **not** stop protection; the status window stays. **Quit** in the status window stops it.
* Starting it a second time just re-opens the dashboard.
* Log file: `data\ransomguard.log`. Settings, backup vault and quarantine live in `data\`.
* Optional single `.exe`: run `build_exe.bat` (needs internet once, installs PyInstaller) > `dist\RansomGuard.exe`; its data goes to `%LOCALAPPDATA%\RansomGuard`.
* Old console way still works: `.\start.ps1 -Folder C:\RG_TestZone` (dashboard in your normal browser).

To try it safely, create a test zone first: `py -3 tools\make_testzone.py C:\RG_TestZone`, then protect `C:\RG_TestZone`.

## 4. How to demonstrate it (3 minutes)

1. Start RansomGuard and protect `C:\\RG_TestZone`. Wait until **"files backed up"** equals the **"files watched"** count (about 10 seconds).
2. Switch **Auto-contain** on.
3. In a second elevated PowerShell: `py -3 tools\test_attacker.py C:\RG_TestZone --rate 7`
4. Watch: the radar turns red and speeds up, the score jumps, the feed lists `*.locked` files, the signals explain *why*,
   the attacker window dies ("Killed"/exits), and the incident timeline says which process was stopped.
5. Click **Restore**. Open the folder: the originals are back, encrypted files are in `data\quarantine`.
6. Run the attacker again with Auto-contain **off**: nothing is killed; press **Contain now**.

**The test attacker is real, not a mock:** it genuinely encrypts files with a SHA-256 stream cipher and renames them, because running
real ransomware to test a detector would be dangerous. It refuses to run anywhere except a folder containing the `.ransomguard_testzone`
marker (made by `make_testzone.py`), skips files over 5 MB, and keeps its key in the folder so `--decrypt` can undo it.

## 5. Verification status (read this)

| Part | Status |
|---|---|
| Entropy / signature logic, scanner, rename detection, detector scoring, false-positive cases | **33 automated tests pass** (Linux sandbox, Python 3.12) |
| **End-to-end with real files and a real separate attacker process**: detect -> find top-writer PID -> SIGKILL -> restore, checked byte-for-byte; manual contain; decoy trigger; no kill when auto-contain is off | **Pass on Linux** |
| Dashboard against the real server + real attack in headless Chromium, no browser errors | **Pass on Linux** |
| `scripts\top-writers.ps1`, `taskkill` containment, Windows file-ID rename detection, `start.ps1` | **NOT run**: the build environment has no Windows. Python code paths are shared with the tested Linux ones; the PowerShell parts need your first run |

First-run checklist on Windows: (1) start as Administrator, (2) wait for the vault to fill, (3) run the attacker with Auto-contain **off** and press **Contain now**.
If *Contain now* reports "No process was writing enough data", send me the incident text. On Windows the process lookup takes about 3 seconds (two WMI samples).

Run the tests anywhere: `python -m unittest discover -s tests -t .` (about 25 seconds).

## 6. Security design

Server binds to `127.0.0.1`; Host header checked; POST requires a custom header and same-origin `Origin`. Folder paths are validated
(no drive roots, no system folders, not overlapping RansomGuard's own data). The only commands run are a fixed PowerShell script and `taskkill /PID <number>`. Nothing leaves your computer.

## 7. Limitations (honest)

- It watches only folders you choose; it is not a whole-disk antivirus.
- Detection takes 1-3 seconds, so a few files are lost before the process is stopped; the **vault restores those**, but only files that were already backed up (the first backup of a large folder takes time; the dashboard shows the progress).
- Very fast ransomware that finishes in under a second can encrypt small folders completely before it is stopped; the vault is the safety net.
- Process identification is by write volume: if a legitimate program is also writing heavily at that moment, it could be misidentified; protected processes are never killed and auto-contain is off by default.
- Ransomware that encrypts only part of each file or intentionally mimics normal entropy may score lower; the decoy files catch most of those.
- Data in the vault is a plain copy (not encrypted); ransomware running as the same user could in theory delete `data\vault`. Production tools protect the vault with a driver.
- Polling (1 s) instead of kernel file-system hooks (ETW/minifilter): simpler and portable, but less immediate.

## 8. Team split (one module each)

| Member | Module | Be ready to explain |
|---|---|---|
| 1 | `monitor.py`, `entropy.py` | scanning, entropy, magic bytes, rename detection by file ID |
| 2 | `detector.py`, `tests/test_core.py` | signals, thresholds, false-positive design |
| 3 | `responder.py`, `engine.py` (incident/containment) | process attribution, safety rules, incident lifecycle |
| 4 | `vault.py`, `server.py`, `static/index.html`, `desktop.py`, `tools/` | backups, restore, API security, UI, testing method |

Likely questions: *Why entropy? Why is a .docx different? How do you avoid false positives? Why not just kill every busy process? What if the attacker is fast? Why polling?* (answers are in sections 2 and 7).

## 9. Changes in this revision

* Fixed: on Windows PowerShell 5.1 the process-lookup script could prefix its JSON with a UTF-8 BOM, so Python failed to parse it and *Contain now* silently reported "no suspect". The script now writes BOM-less UTF-8 and Python also accepts a BOM.
* Fixed: protected-system-process check assumed Windows is on `C:`; it now uses `%SystemRoot%`.
* Fixed: the vault size limit counted a re-backed-up file twice.
* Added: warning banner when a protected folder holds more than 50,000 files (files beyond the limit are not watched).
* Added: desktop mode (`ransomguard desktop`, `RansomGuard.pyw`), folder Browse dialog, single-instance check, log file, optional `.exe` build.
* Tests: 4 new regression tests (BOM, system root, vault accounting, single-instance probe); 33 total.
