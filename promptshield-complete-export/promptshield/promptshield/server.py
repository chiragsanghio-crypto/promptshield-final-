"""HTTP Server & OpenAI-Compatible Proxy for PromptShield.

Uses FastAPI + Uvicorn when installed, with a built-in pure-Python
ThreadingHTTPServer fallback so the server runs even without third-party packages.
"""

from __future__ import annotations

import json
import mimetypes
import os
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .service import PromptShieldService

STATIC_DIR = Path(__file__).parent / "static"
_SERVICE = PromptShieldService()


def create_fastapi_app(service: Optional[PromptShieldService] = None):
    """Build and return the FastAPI application instance."""
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import FileResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel, Field

    svc = service or _SERVICE
    app = FastAPI(
        title="PromptShield LLM Security Firewall",
        description="Defense-in-depth security proxy, DLP guard, and red-team benchmark suite for LLM applications.",
        version="0.3.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    class MessageItem(BaseModel):
        role: str = "user"
        content: str = ""

    class ScanRequest(BaseModel):
        messages: List[MessageItem] = Field(default_factory=list)
        prompt: Optional[str] = None
        untrusted_context: Optional[str] = None
        session_id: Optional[str] = None
        model: Optional[str] = None
        scan_only: bool = False

    class CompareRequest(BaseModel):
        prompt: str
        untrusted_context: Optional[str] = None
        session_id: Optional[str] = None

    class OutputInspectRequest(BaseModel):
        response_text: str
        canary_token: Optional[str] = None

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "service": "PromptShield", "backend": "python-fastapi", "version": "0.9.0"}

    @app.post("/api/redteam/mutate")
    def mutate_endpoint(payload: Dict[str, Any]) -> Dict[str, Any]:
        return svc.mutate_and_test(prompt=str(payload.get("prompt", "")))

    @app.get("/api/analytics")
    def analytics_endpoint() -> Dict[str, Any]:
        return svc.get_analytics()

    @app.get("/api/keys")
    def list_keys_endpoint() -> List[Dict[str, Any]]:
        return svc.list_api_keys()

    @app.post("/api/keys")
    def create_key_endpoint(payload: Dict[str, Any]) -> Dict[str, Any]:
        return svc.create_api_key(
            name=str(payload.get("name", "Custom Integration")),
            scope=str(payload.get("scope", "proxy:full")),
        )

    @app.post("/api/upstream")
    def upstream_endpoint(payload: Dict[str, Any]) -> Dict[str, Any]:
        return svc.configure_upstream(
            upstream_url=str(payload.get("upstream_url", "")),
            api_key=str(payload.get("api_key", "")),
            model=str(payload.get("model", "gpt-4o-mini")),
        )

    @app.post("/api/upstream/test")
    def upstream_test_endpoint() -> Dict[str, Any]:
        return svc.test_upstream()

    @app.get("/api/upstream/detect")
    def upstream_detect_endpoint() -> Dict[str, Any]:
        return svc.detect_local_models()

    @app.post("/api/firewall/scan")
    def scan_endpoint(req: ScanRequest) -> Dict[str, Any]:
        msgs = [m.model_dump() for m in req.messages]
        if not msgs and req.prompt is not None:
            msgs = [{"role": "user", "content": req.prompt}]
        return svc.scan_and_chat(
            messages=msgs,
            session_id=req.session_id,
            untrusted_context=req.untrusted_context,
            model=req.model,
            scan_only=req.scan_only,
        )

    @app.post("/api/firewall/compare")
    def compare_endpoint(req: CompareRequest) -> Dict[str, Any]:
        return svc.compare_ab(
            prompt=req.prompt,
            untrusted_context=req.untrusted_context,
            session_id=req.session_id,
        )

    @app.post("/api/firewall/inspect-output")
    def inspect_output_endpoint(req: OutputInspectRequest) -> Dict[str, Any]:
        return svc.inspect_output(
            response_text=req.response_text, canary_token=req.canary_token
        )

    @app.post("/v1/chat/completions")
    def openai_proxy(payload: Dict[str, Any]) -> JSONResponse:
        result = svc.openai_chat_completions(payload)
        return JSONResponse(content=result)

    @app.post("/api/benchmark/run")
    def benchmark_run() -> Dict[str, Any]:
        return svc.run_redteam_benchmark()

    @app.get("/api/benchmark/latest")
    def benchmark_latest() -> Dict[str, Any]:
        data = svc.get_last_benchmark()
        return data or {"status": "not_run"}

    @app.get("/api/stats")
    def stats() -> Dict[str, Any]:
        return svc.get_stats()

    @app.get("/api/logs")
    def logs() -> List[Dict[str, Any]]:
        return svc.get_logs()

    @app.get("/api/policy")
    def get_policy() -> Dict[str, Any]:
        return svc.config.to_dict()

    @app.post("/api/policy")
    def update_policy(updates: Dict[str, Any]) -> Dict[str, Any]:
        return svc.update_policy(updates)

    @app.post("/api/session/reset")
    def reset_session(payload: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
        sid = (payload or {}).get("session_id")
        svc.reset_sessions(sid)
        return {"status": "reset", "session_id": str(sid or "all")}

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(STATIC_DIR / "website.html"))

    @app.get("/app")
    @app.get("/dashboard")
    def dashboard():
        return FileResponse(str(STATIC_DIR / "index.html"))

    @app.get("/benchmark/dataset.json")
    def dataset_json():
        return FileResponse(str(STATIC_DIR.parent.parent / "benchmark" / "dataset.json"))

    return app


def _run_stdlib_fallback(host: str, port: int, svc: PromptShieldService) -> None:
    """Zero-dependency HTTP server fallback matching all API routes and static UI."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/api/health":
                self._send_json({"status": "ok", "service": "PromptShield", "mode": "stdlib"})
            elif path == "/api/stats":
                self._send_json(svc.get_stats())
            elif path == "/api/analytics":
                self._send_json(svc.get_analytics())
            elif path == "/api/keys":
                self._send_json(svc.list_api_keys())
            elif path == "/api/upstream/detect":
                self._send_json(svc.detect_local_models())
            elif path == "/api/logs":
                self._send_json(svc.get_logs())
            elif path == "/api/policy":
                self._send_json(svc.config.to_dict())
            elif path == "/api/benchmark/latest":
                self._send_json(svc.get_last_benchmark() or {"status": "not_run"})
            elif path == "/benchmark/dataset.json":
                ds_path = (STATIC_DIR.parent.parent / "benchmark" / "dataset.json").resolve()
                if not ds_path.is_file():
                    self.send_error(404)
                    return
                content = ds_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            elif path in {"/", "/app", "/dashboard"} or path.startswith("/static/"):
                if path == "/":
                    rel = "website.html"
                elif path in {"/app", "/dashboard"}:
                    rel = "index.html"
                else:
                    rel = path[len("/static/") :]
                target = (STATIC_DIR / rel).resolve()
                if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                    self.send_error(404)
                    return
                mime, _ = mimetypes.guess_type(str(target))
                content = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", mime or "application/octet-stream")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            else:
                self.send_error(404)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            body = self._read_json()
            if path == "/api/firewall/scan":
                msgs = body.get("messages") or []
                if not msgs and "prompt" in body:
                    msgs = [{"role": "user", "content": body["prompt"]}]
                self._send_json(
                    svc.scan_and_chat(
                        messages=msgs,
                        session_id=body.get("session_id"),
                        untrusted_context=body.get("untrusted_context"),
                        model=body.get("model"),
                        scan_only=bool(body.get("scan_only", False)),
                    )
                )
            elif path == "/api/firewall/compare":
                self._send_json(
                    svc.compare_ab(
                        prompt=body.get("prompt", ""),
                        untrusted_context=body.get("untrusted_context"),
                        session_id=body.get("session_id"),
                    )
                )
            elif path == "/api/firewall/inspect-output":
                self._send_json(
                    svc.inspect_output(
                        response_text=body.get("response_text", ""),
                        canary_token=body.get("canary_token"),
                    )
                )
            elif path == "/v1/chat/completions":
                self._send_json(svc.openai_chat_completions(body))
            elif path == "/api/benchmark/run":
                self._send_json(svc.run_redteam_benchmark())
            elif path == "/api/policy":
                self._send_json(svc.update_policy(body))
            elif path == "/api/session/reset":
                svc.reset_sessions(body.get("session_id"))
                self._send_json({"status": "reset"})
            elif path == "/api/redteam/mutate":
                self._send_json(svc.mutate_and_test(prompt=str(body.get("prompt", ""))))
            elif path == "/api/keys":
                self._send_json(
                    svc.create_api_key(
                        name=str(body.get("name", "Custom Integration")),
                        scope=str(body.get("scope", "proxy:full")),
                    )
                )
            elif path == "/api/upstream":
                self._send_json(
                    svc.configure_upstream(
                        upstream_url=str(body.get("upstream_url", "")),
                        api_key=str(body.get("api_key", "")),
                        model=str(body.get("model", "gpt-4o-mini")),
                    )
                )
            elif path == "/api/upstream/test":
                self._send_json(svc.test_upstream())
            else:
                self.send_error(404)

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"PromptShield Command Center running (stdlib fallback) at http://{host}:{port}")
    server.serve_forever()


def serve(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = False) -> None:
    """Start PromptShield HTTP server (FastAPI + Uvicorn if available, else stdlib)."""
    if open_browser:
        url = f"http://{host}:{port}"
        threading.Timer(0.9, lambda: webbrowser.open(url)).start()
    try:
        import uvicorn

        app = create_fastapi_app(_SERVICE)
        print(f"PromptShield Command Center running (FastAPI) at http://{host}:{port}")
        uvicorn.run(app, host=host, port=port, log_level="info")
    except ImportError:
        _run_stdlib_fallback(host, port, _SERVICE)


if __name__ == "__main__":
    h = os.getenv("PROMPTSHIELD_HOST", "127.0.0.1")
    p = int(os.getenv("PROMPTSHIELD_PORT", "8000"))
    serve(host=h, port=p)
