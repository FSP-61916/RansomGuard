"""Double-click to start RansomGuard as a desktop program (no console window).
Windows asks for Administrator rights once (UAC) so RansomGuard can stop a malicious process."""
import os
import sys

if getattr(sys, "frozen", False):
    sys.path.insert(0, getattr(sys, "_MEIPASS", os.path.dirname(sys.executable)))
else:
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.getcwd())

from ransomguard.cli import main  # noqa: E402

if __name__ == "__main__":
    # no arguments -> desktop mode; the packaged .exe is also called with "pick-folder ..." by the Browse button
    sys.exit(main(sys.argv[1:] or ["desktop"]))
