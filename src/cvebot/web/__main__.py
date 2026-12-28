"""Lancement local du tableau de bord, accessible uniquement depuis la machine."""
from __future__ import annotations

import argparse

from .app import create_app, hash_password


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m cvebot.web")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("command", nargs="?", choices=["hash-password"])
    args = parser.parse_args()
    if args.command == "hash-password":
        hash_password()
        return
    app = create_app(local=True)
    app.run(host="127.0.0.1", port=args.port, debug=False)


if __name__ == "__main__":
    main()
