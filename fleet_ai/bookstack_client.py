"""Lightweight BookStack REST API client for reading wiki pages and archiving Fleet AI reports."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import Config

log = logging.getLogger("fleet_ai.bookstack")


class BookStackClient:
    def __init__(self, cfg: Config) -> None:
        self.base_url = cfg.bookstack_url.rstrip("/")
        self.token_id = cfg.bookstack_token_id
        self.token_secret = cfg.bookstack_token_secret

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.token_id and self.token_secret)

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: int = 15) -> Any:
        if not self.configured:
            raise RuntimeError("BookStack API credentials are not configured")
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"{self.base_url}/api{path}",
            data=data,
            method=method,
            headers={
                "Authorization": f"Token {self.token_id}:{self.token_secret}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}

    def list_books(self) -> list[dict[str, Any]]:
        return (self._request("GET", "/books?count=100") or {}).get("data") or []

    def list_pages(self, book_id: int | None = None) -> list[dict[str, Any]]:
        if book_id is not None:
            qs = urllib.parse.urlencode({"filter[book_id]": str(book_id), "count": "100"})
            return (self._request("GET", f"/pages?{qs}") or {}).get("data") or []
        return (self._request("GET", "/pages?count=200") or {}).get("data") or []

    def get_page(self, page_id: int) -> dict[str, Any]:
        return self._request("GET", f"/pages/{page_id}") or {}

    def ensure_book(self, name: str, description: str) -> dict[str, Any]:
        for b in self.list_books():
            if str(b.get("name") or "").strip().lower() == name.strip().lower():
                return b
        log.info("Creating BookStack book '%s'", name)
        return self._request("POST", "/books", payload={"name": name, "description": description})

    def upsert_page(self, book_id: int, name: str, markdown: str) -> dict[str, Any]:
        """Create or update a page with exact name inside book_id. Returns page dict with url."""
        existing_id: int | None = None
        for p in self.list_pages(book_id=book_id):
            if str(p.get("name") or "").strip().lower() == name.strip().lower():
                existing_id = int(p["id"])
                break

        if existing_id is not None:
            res = self._request("PUT", f"/pages/{existing_id}", payload={"name": name, "markdown": markdown})
            log.info("Updated BookStack page #%d: %s", existing_id, name)
        else:
            res = self._request("POST", "/pages", payload={"book_id": book_id, "name": name, "markdown": markdown})
            log.info("Created BookStack page #%s: %s", res.get("id"), name)

        slug = res.get("slug") or ""
        book_slug = ""
        for b in self.list_books():
            if int(b["id"]) == book_id:
                book_slug = b.get("slug") or ""
                break
        if book_slug and slug:
            res["web_url"] = f"{self.base_url}/books/{book_slug}/page/{slug}"
        else:
            res["web_url"] = f"{self.base_url}/books"
        return res
