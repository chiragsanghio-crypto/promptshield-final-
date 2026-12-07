"""One-click launcher for the PromptShield Command Center Web UI."""

from __future__ import annotations

import os

from promptshield.server import serve

if __name__ == "__main__":
    host = os.getenv("PROMPTSHIELD_HOST", "127.0.0.1")
    port = int(os.getenv("PROMPTSHIELD_PORT", "8000"))
    serve(host=host, port=port, open_browser=True)
