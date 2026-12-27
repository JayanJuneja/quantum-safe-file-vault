"""The web app. It only handles requests; all security decisions are in store.py.

Run it with:  python -m vault.app
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .crypto import VaultError
from .store import NO_FILE, Session, Vault

STATIC = Path(__file__).parent / "static"
MAX_FILE = 25 * 1024 * 1024
SESSION_SECONDS = 30 * 60
MAX_WRONG = 5
LOCKOUT_SECONDS = 60
COOKIE = "vault_session"


class Credentials(BaseModel):
    name: str = Field(max_length=64)
    password: str = Field(max_length=256)


class Reader(BaseModel):
    reader: str = Field(max_length=64)


class Sessions:
    """Unlocked keys stay in memory only, and only while someone is signed in."""

    def __init__(self) -> None:
        self._open: dict[str, tuple[Session, float]] = {}
        self._wrong: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def start(self, session: Session) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._open[token] = (session, time.monotonic() + SESSION_SECONDS)
            self._wrong.pop(session.user, None)
        return token

    def get(self, token: str | None) -> Session | None:
        with self._lock:
            session, expires = self._open.get(token or "", (None, 0.0))
            if session and time.monotonic() > expires:
                del self._open[token]
                return None
            return session

    def end(self, token: str | None) -> None:
        with self._lock:
            self._open.pop(token or "", None)

    def blocked(self, name: str) -> bool:
        with self._lock:
            count, since = self._wrong.get(name, (0, 0.0))
            return count >= MAX_WRONG and time.monotonic() - since < LOCKOUT_SECONDS

    def wrong(self, name: str) -> None:
        with self._lock:
            count, since = self._wrong.get(name, (0, 0.0))
            if time.monotonic() - since > LOCKOUT_SECONDS:
                count = 0
            self._wrong[name] = (count + 1, time.monotonic())


def create_app(vault: Vault) -> FastAPI:
    app = FastAPI(title="Quantum-Safe File Vault", docs_url=None, redoc_url=None, openapi_url=None)
    sessions = Sessions()

    @app.middleware("http")
    async def protect(request: Request, call_next):
        # A page on another site can't add this header, so it can't act as you.
        if request.method not in ("GET", "HEAD") and request.headers.get("x-vault") != "1":
            return JSONResponse({"detail": "Missing X-Vault header."}, 403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(VaultError)
    async def refused(_: Request, error: VaultError):
        return JSONResponse({"detail": str(error)}, 404 if str(error) == NO_FILE else 400)

    def signed_in(request: Request) -> Session:
        session = sessions.get(request.cookies.get(COOKIE))
        if session is None:
            raise HTTPException(401, "Please sign in.")
        return session

    def begin(request: Request, response: Response, who: Credentials) -> dict:
        if sessions.blocked(who.name):
            raise HTTPException(429, "Too many wrong passwords. Wait a minute.")
        try:
            session = vault.login(who.name, who.password)
        except VaultError as error:
            sessions.wrong(who.name)
            raise HTTPException(401, str(error)) from None
        response.set_cookie(
            COOKIE, sessions.start(session), max_age=SESSION_SECONDS, httponly=True,
            samesite="strict", secure=request.url.scheme == "https",
        )
        return {"user": session.user, "fingerprint": session.identity.public().fingerprint()}

    @app.post("/api/signup")
    def signup(request: Request, response: Response, who: Credentials):
        vault.create_user(who.name, who.password)
        return begin(request, response, who)

    @app.post("/api/login")
    def login(request: Request, response: Response, who: Credentials):
        return begin(request, response, who)

    @app.post("/api/logout")
    def logout(request: Request, response: Response):
        sessions.end(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE)
        return {}

    @app.get("/api/me")
    def me(session: Session = Depends(signed_in)):
        return {"user": session.user, "fingerprint": session.identity.public().fingerprint()}

    @app.get("/api/files")
    def files(session: Session = Depends(signed_in)):
        return vault.list_files(session)

    @app.post("/api/files")
    def upload(session: Session = Depends(signed_in), file: UploadFile = File()):
        data = file.file.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise HTTPException(413, "Files can be up to 25 MB.")
        return {"id": vault.upload(session, (file.filename or "untitled")[:255], data)}

    @app.get("/api/files/{file_id}")
    def download(file_id: str, session: Session = Depends(signed_in)):
        name, data = vault.open(session, file_id)
        return Response(
            data, media_type="application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name, safe='')}"},
        )

    @app.post("/api/files/{file_id}/share")
    def share(file_id: str, to: Reader, session: Session = Depends(signed_in)):
        vault.share(session, file_id, to.reader)
        return {"fingerprint": vault.public_identity(to.reader).fingerprint()}

    @app.post("/api/files/{file_id}/revoke")
    def revoke(file_id: str, to: Reader, session: Session = Depends(signed_in)):
        vault.revoke(session, file_id, to.reader)
        return {}

    @app.delete("/api/files/{file_id}")
    def delete(file_id: str, session: Session = Depends(signed_in)):
        vault.delete(session, file_id)
        return {}

    one_at_a_time = threading.Lock()

    @app.post("/api/lab/{n}")
    def lab(n: int):
        """Run the quantum attack. It uses throwaway files, never the real vault."""
        from proof.demo import SIZES, run_demo

        if n not in SIZES:
            raise HTTPException(404, "Pick 15, 21, 33 or 35.")
        if not one_at_a_time.acquire(blocking=False):
            raise HTTPException(429, "The attack is already running.")
        try:
            return run_demo(n, seed=secrets.randbelow(2**31))
        finally:
            one_at_a_time.release()

    @app.get("/")
    def home():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def main() -> None:
    import uvicorn

    path = Path(os.environ.get("VAULT_DB", "data/vault.db"))
    path.parent.mkdir(parents=True, exist_ok=True)
    print("Open http://127.0.0.1:8000")
    uvicorn.run(create_app(Vault(str(path))), host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
