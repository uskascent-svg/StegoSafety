from __future__ import annotations

import os
import secrets
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response

from .core import (
    MAX_IMAGE_BYTES, MAX_PAYLOAD_BYTES, CapacityError, DecryptionError,
    InvalidImageError, InvalidStegoImageError, StegoSafetyError,
    decode_png, encode_png, inspect_png,
)

app = FastAPI(title="ASCENT StegoSafety API", version="0.1.0",
              description="Encrypt payloads before embedding them into PNG carrier images.")
WEB_INDEX = Path(__file__).resolve().parent.parent / "web" / "index.html"
API_TOKEN = os.getenv("STEGO_API_TOKEN", "").strip()
ALLOW_INSECURE_LOCAL = os.getenv("STEGO_ALLOW_INSECURE_LOCAL", "false").lower() == "true"


def _authorize(authorization: str | None) -> None:
    if not API_TOKEN:
        if ALLOW_INSECURE_LOCAL:
            return
        raise HTTPException(status_code=503, detail="API is locked. Set STEGO_API_TOKEN, or explicitly enable STEGO_ALLOW_INSECURE_LOCAL for loopback-only development.")
    expected = f"Bearer {API_TOKEN}"
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


async def _read_limited(upload: UploadFile, limit: int) -> bytes:
    data = await upload.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the configured size limit.")
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    return data


def _raise_http(exc: StegoSafetyError) -> None:
    if isinstance(exc, CapacityError):
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    if isinstance(exc, (InvalidImageError, InvalidStegoImageError, DecryptionError)):
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/", include_in_schema=False)
async def home():
    return FileResponse(WEB_INDEX, media_type="text/html")


@app.get("/api/v1/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "ascent-stegosafety", "version": "0.1.0"}


@app.post("/api/v1/encode")
async def encode_endpoint(
    image: UploadFile = File(...), password: str = Form(...),
    message: str | None = Form(default=None), payload: UploadFile | None = File(default=None),
    authorization: str | None = Header(default=None),
):
    _authorize(authorization)
    try:
        image_data = await _read_limited(image, MAX_IMAGE_BYTES)
        if (message is None) == (payload is None):
            raise HTTPException(status_code=400, detail="Provide exactly one of 'message' or 'payload'.")
        if message is not None:
            payload_data = message.encode("utf-8")
            metadata = {"kind": "text", "filename": "message.txt", "media_type": "text/plain; charset=utf-8"}
        else:
            assert payload is not None
            payload_data = await _read_limited(payload, MAX_PAYLOAD_BYTES)
            metadata = {"kind": "file", "filename": payload.filename or "payload.bin",
                        "media_type": payload.content_type or "application/octet-stream"}
        if len(payload_data) > MAX_PAYLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Payload exceeds the configured size limit.")
        output, stats = encode_png(image_data, payload_data, password, metadata)
    except StegoSafetyError as exc:
        _raise_http(exc)
    headers = {"Content-Disposition": 'attachment; filename="ascent-stegosafety.png"',
               "X-StegoSafety-Capacity-Bytes": str(stats["capacity_bytes"]),
               "X-StegoSafety-Envelope-Bytes": str(stats["envelope_bytes"]),
               "X-StegoSafety-Payload-Bytes": str(stats["payload_bytes"])}
    return Response(content=output, media_type="image/png", headers=headers)


@app.post("/api/v1/decode")
async def decode_endpoint(
    image: UploadFile = File(...), password: str = Form(...),
    authorization: str | None = Header(default=None),
):
    _authorize(authorization)
    try:
        image_data = await _read_limited(image, MAX_IMAGE_BYTES)
        decoded = decode_png(image_data, password)
    except StegoSafetyError as exc:
        _raise_http(exc)
    headers = {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(decoded.metadata['filename'])}"}
    return Response(content=decoded.data, media_type=decoded.metadata["media_type"], headers=headers)


@app.post("/api/v1/inspect")
async def inspect_endpoint(
    image: UploadFile = File(...), authorization: str | None = Header(default=None),
):
    _authorize(authorization)
    try:
        image_data = await _read_limited(image, MAX_IMAGE_BYTES)
        return inspect_png(image_data)
    except StegoSafetyError as exc:
        _raise_http(exc)


@app.exception_handler(HTTPException)
async def http_error_handler(request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)
