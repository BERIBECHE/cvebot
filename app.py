"""Entrée Vercel : Flask reste en mode hébergé et protégé."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from cvebot.web.app import create_app  # noqa: E402

app = create_app(local=False)
