from __future__ import annotations

import argparse
import logging
import webbrowser

from . import __version__, config
from .engine import Engine, EngineError
from .server import serve
from .store import Store
from .vault import Vault


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ransomguard", description="Behaviour-based ransomware detection and containment.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="start the dashboard and the monitor")
    s.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    s.add_argument("--folder", action="append", default=[], help="folder to protect (repeatable)")
    s.add_argument("--no-browser", action="store_true")
    d = sub.add_parser("desktop", help="run as a desktop program (app window + status window); this is what RansomGuard.pyw starts")
    d.add_argument("--port", type=int, default=config.DEFAULT_PORT)
    d.add_argument("--folder", action="append", default=[], help="folder to protect (repeatable)")
    d.add_argument("--no-elevate", action="store_true", help="do not ask Windows for Administrator rights")
    d.add_argument("--no-window", action="store_true", help="do not open the dashboard window at start")
    k = sub.add_parser("pick-folder", help="open the folder dialog (used by the dashboard Browse button)")
    k.add_argument("--out", help="write the chosen folder to this file")
    a = p.parse_args(argv)
    if a.cmd == "pick-folder":
        from .pick import pick_folder
        chosen = pick_folder()
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(chosen)
        else:
            print(chosen)
        return 0
    if a.cmd == "desktop":
        from .desktop import run
        return run(a.port, a.folder, elevate=not a.no_elevate, open_window=not a.no_window)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    store = Store(config.DB_PATH)
    engine = Engine(store, Vault(store))
    try:
        for f in a.folder:
            try:
                engine.add_folder(f)
            except EngineError as e:
                if e.status != 409:
                    print(f"Error: {e}")
                    return 3
        srv = serve(engine, a.port)
    except OSError as e:
        print(f"Error: {e} (is port {a.port} already in use?)")
        return 3
    if engine.cfg["folders"]:
        engine.start()
    url = f"http://127.0.0.1:{a.port}"
    print(f"RansomGuard {__version__} running at {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping...")
    engine.stop()
    return 0
