"""Box access through the Sprites connector gateway.

The Box OAuth token never enters the Sprite. The gateway identifies the
calling Sprite and attaches the credential; only still-valid-worker is on
the connector access policy, so the public demo Sprite gets `restricted`
from discovery and cannot call Box at all. Box Sign is never used.
"""
from __future__ import annotations

import json
import subprocess
import urllib.request
import uuid


def discover_gateway() -> dict:
    """Ask sprite-env for the Box connector. Returns match + gateway base."""
    out = subprocess.run(["sprite-env", "connectors", "find", "box"],
                         capture_output=True, text=True, timeout=30)
    data = json.loads(out.stdout)
    conn = data.get("connector") or {}
    return {"match": data.get("match"),
            "gateway_base_url": conn.get("gateway_base_url"),
            "display_name": conn.get("display_name")}


class BoxGateway:
    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")

    def _request(self, method: str, path: str, body: bytes | None = None,
                 headers: dict | None = None) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base + path, data=body,
                                     method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def list_folder(self, folder_id: str = "0") -> dict:
        status, body = self._request(
            "GET", f"/2.0/folders/{folder_id}/items?fields=id,name,type,size,sha1,created_at,modified_at")
        if status != 200:
            raise RuntimeError(f"Box list folder {folder_id} failed: {status} {body[:200]!r}")
        return json.loads(body)

    def find_folder(self, parent_id: str, name: str) -> dict | None:
        for entry in self.list_folder(parent_id).get("entries", []):
            if entry.get("type") == "folder" and entry.get("name") == name:
                return entry
        return None

    def upload(self, folder_id: str, name: str, content: bytes,
               content_type: str = "application/json") -> dict:
        """Multipart upload. The attributes field must precede the file
        field, and the path is upload/files/content through the gateway."""
        boundary = "----stillvalid" + uuid.uuid4().hex
        attributes = json.dumps({"name": name, "parent": {"id": str(folder_id)}})
        parts = []
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; "
                     f"name=\"attributes\"\r\n\r\n{attributes}\r\n".encode())
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; "
                     f"name=\"file\"; filename=\"{name}\"\r\n"
                     f"Content-Type: {content_type}\r\n\r\n".encode())
        parts.append(content)
        parts.append(f"\r\n--{boundary}--\r\n".encode())
        body = b"".join(parts)
        status, resp = self._request(
            "POST", "/upload/files/content", body,
            {"Content-Type": f"multipart/form-data; boundary={boundary}"})
        if status not in (200, 201):
            raise RuntimeError(f"Box upload failed: {status} {resp[:300]!r}")
        return json.loads(resp)

    def download(self, file_id: str) -> bytes:
        status, body = self._request("GET", f"/2.0/files/{file_id}/content")
        if status != 200:
            raise RuntimeError(f"Box download {file_id} failed: {status} {body[:200]!r}")
        return body
