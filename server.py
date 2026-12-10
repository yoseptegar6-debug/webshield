"""
WebShield - Local Web Server (Standalone .exe & Python)
Menjalankan antarmuka web dan API pemindaian malware website secara lokal di Windows.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scanner import scan_url

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    BASE_DIR = Path(sys._MEIPASS)
else:
    BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


class WebShieldHandler(BaseHTTPRequestHandler):
    server_version = "WebShield/1.0"

    def log_message(self, format: str, *args) -> None:
        print(f"[WebShield] {self.address_string()} - {format % args}")

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "index.html"
        rel_path = rel_path.lstrip("/")
        target = (STATIC_DIR / rel_path).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(404, "File tidak ditemukan")
            return

        mime_type, _ = mimetypes.guess_type(str(target))
        if not mime_type:
            mime_type = "application/octet-stream"
        if mime_type.startswith("text/") or mime_type in ("application/javascript", "application/json"):
            mime_type += "; charset=utf-8"

        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/health":
            self._send_json(200, {"status": "ok", "app": "WebShield", "version": "1.0"})
            return
        self._serve_static(path)

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/api/scan":
            self._send_json(404, {"error": "Endpoint tidak ditemukan"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(min(content_length, 65536)).decode("utf-8")
            data = json.loads(raw_body) if raw_body else {}
        except Exception:
            self._send_json(400, {"error": "Format permintaan JSON tidak valid."})
            return

        url = str(data.get("url", "")).strip()
        vt_api_key = str(data.get("vt_api_key", "")).strip()
        deep_scan = bool(data.get("deep_scan", True))

        if not url:
            self._send_json(400, {"error": "Silakan tempelkan alamat website (URL) terlebih dahulu."})
            return

        try:
            result = scan_url(url, vt_api_key=vt_api_key, deep_scan=deep_scan)
            self._send_json(200, result)
        except ValueError as e:
            self._send_json(400, {"error": str(e)})
        except Exception as e:
            self._send_json(500, {"error": f"Terjadi kesalahan saat memindai URL: {e}"})


def run_server(host: str = "127.0.0.1", port: int = 8765, auto_open: bool = False) -> None:
    httpd = None
    bound_port = port
    for candidate_port in range(port, port + 15):
        try:
            httpd = ThreadingHTTPServer((host, candidate_port), WebShieldHandler)
            bound_port = candidate_port
            break
        except OSError:
            continue

    if httpd is None:
        print("[WebShield] Gagal membuka port lokal (8765-8779 sedang dipakai).")
        input("Tekan Enter untuk keluar...")
        return

    url = f"http://{host}:{bound_port}"
    print("=" * 62)
    print("  WebShield — Pendeteksi Trojan, Malware & Ancaman Website")
    print(f"  Aktif di : {url}")
    print("  Biarkan jendela ini terbuka selama menggunakan aplikasi.")
    print("  Tutup jendela ini atau tekan Ctrl+C untuk berhenti.")
    print("=" * 62)

    if auto_open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[WebShield] Server dihentikan. Sampai jumpa!")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    is_frozen = getattr(sys, "frozen", False)
    parser = argparse.ArgumentParser(description="WebShield Local Web Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port server (default: 8765)")
    parser.add_argument("--open", action="store_true", help="Buka browser otomatis saat mulai")
    parser.add_argument("--no-open", action="store_true", help="Jangan buka browser otomatis")
    args = parser.parse_args()
    should_open = (args.open or is_frozen) and not args.no_open
    run_server(host=args.host, port=args.port, auto_open=should_open)
