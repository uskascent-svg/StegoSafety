from __future__ import annotations

import io
import numpy as np
from fastapi.testclient import TestClient
from PIL import Image
from stegosafety.api import app


def carrier_png() -> bytes:
    buffer = io.BytesIO()
    Image.fromarray(np.full((800, 800, 3), 127, dtype=np.uint8)).save(buffer, format="PNG")
    return buffer.getvalue()


def test_api_encode_decode_and_inspect_flow(monkeypatch) -> None:
    import stegosafety.api as api_module
    monkeypatch.setattr(api_module, "ALLOW_INSECURE_LOCAL", True)
    client = TestClient(app)
    carrier = carrier_png()
    password = "correct horse battery staple"
    encoded = client.post("/api/v1/encode",
        files={"image": ("carrier.png", carrier, "image/png")},
        data={"password": password, "message": "API integration round trip"})
    assert encoded.status_code == 200
    assert encoded.headers["content-type"] == "image/png"
    inspected = client.post("/api/v1/inspect", files={"image": ("stego.png", encoded.content, "image/png")})
    assert inspected.status_code == 200
    assert inspected.json()["supported_stegosafety_envelope_found"] is True
    decoded = client.post("/api/v1/decode",
        files={"image": ("stego.png", encoded.content, "image/png")},
        data={"password": password})
    assert decoded.status_code == 200
    assert decoded.content == b"API integration round trip"


def test_api_processing_is_locked_without_token_or_local_override(monkeypatch) -> None:
    import stegosafety.api as api_module
    monkeypatch.setattr(api_module, "API_TOKEN", "")
    monkeypatch.setattr(api_module, "ALLOW_INSECURE_LOCAL", False)
    client = TestClient(app)
    response = client.post("/api/v1/inspect", files={"image": ("carrier.png", carrier_png(), "image/png")})
    assert response.status_code == 503


def test_web_interface_is_served() -> None:
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert "ASCENT STEGOSAFETY" in response.text
    assert "Extract information" in response.text
