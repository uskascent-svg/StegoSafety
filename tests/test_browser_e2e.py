from __future__ import annotations

import io
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import numpy as np
import pytest
from PIL import Image
from playwright.sync_api import sync_playwright
from stegosafety.core import decode_png, encode_png

ROOT = Path(__file__).resolve().parents[1]
PAGE_DIR = ROOT / "web"
BASE = "http://127.0.0.1:8765"
PASSWORD = "correct horse battery staple"


@pytest.fixture(scope="module")
def server():
    proc = subprocess.Popen(
        [sys.executable, "-m", "http.server", "8765", "--bind", "127.0.0.1", "--directory", str(PAGE_DIR)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            try:
                import urllib.request
                urllib.request.urlopen(BASE, timeout=1).read(50)
                break
            except Exception:
                time.sleep(0.1)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.fixture
def carrier(tmp_path):
    path = tmp_path / "carrier.png"
    rng = np.random.default_rng(42)
    Image.fromarray(rng.integers(20, 235, size=(800, 800, 3), dtype=np.uint8), "RGB").save(path)
    return path


@pytest.fixture
def browser_page(server):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(accept_downloads=True)
        page.goto(BASE, wait_until="domcontentloaded")
        yield page
        browser.close()


def test_text_roundtrip_wrong_password_and_inspection(browser_page, carrier, tmp_path):
    page = browser_page
    requests = []
    page_errors = []
    downloads = []
    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
    page.on("download", lambda item: downloads.append(item))
    page.on("request", lambda request: requests.append((request.method, request.url)))
    page.locator("#image").set_input_files(str(carrier))
    page.locator("#password").fill(PASSWORD)
    page.locator("#message").fill("Browser-side round-trip 🔐")
    page.get_by_role("button", name="Encrypt & hide in image").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('Success') || document.querySelector('#status').classList.contains('error')", timeout=45000)
    assert "Success" in page.locator("#status").inner_text(), f"{page.locator('#status').inner_text()} | page errors: {page_errors}"
    assert downloads, f"No PNG download event. Page errors: {page_errors}"
    stego = tmp_path / "stego.png"
    downloads[-1].save_as(stego)
    assert decode_png(stego.read_bytes(), PASSWORD).data == "Browser-side round-trip 🔐".encode("utf-8")

    # A fresh page must still extract the portable PNG; hidden Hide-only fields
    # must not block the browser from dispatching the form submit event.
    page.reload(wait_until="domcontentloaded")
    page.get_by_role("button", name="Extract").click()
    assert page.locator("#message").is_hidden()
    assert page.locator("#message").evaluate("(el) => el.required") is False
    assert page.locator("#payload").evaluate("(el) => el.required") is False
    page.locator("#image").set_input_files(str(stego))
    page.locator("#password").fill(PASSWORD)
    page.get_by_role("button", name="Decrypt & extract information").click()
    page.wait_for_function("document.querySelector('#recovered').value === 'Browser-side round-trip 🔐'")
    assert page.locator("#recovered").input_value() == "Browser-side round-trip 🔐"

    # Verify that browser extraction accepts the Python engine's exact v1 envelope.
    py_stego, _ = encode_png(carrier.read_bytes(), b"Python-originated message", PASSWORD, {"kind": "text", "filename": "message.txt", "media_type": "text/plain; charset=utf-8"})
    py_path = tmp_path / "python-stego.png"
    py_path.write_bytes(py_stego)
    page.locator("#image").set_input_files(str(py_path))
    page.locator("#password").fill(PASSWORD)
    page.locator("#submit").click()
    page.wait_for_function("document.querySelector('#recovered').value === 'Python-originated message'")
    assert page.locator("#recovered").input_value() == "Python-originated message"

    page.locator("#password").fill("wrong password passphrase")
    page.get_by_role("button", name="Decrypt & extract information").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('Incorrect password')")
    assert "Incorrect password" in page.locator("#status").inner_text()

    page.locator("#inspectTab").click()
    page.locator("#submit").click()
    page.wait_for_function("document.querySelector('#metrics').innerText.includes('Detected')")
    assert "Detected" in page.locator("#metrics").inner_text()
    assert not any(method == "POST" for method, _ in requests)


def test_file_roundtrip_and_tamper_detection(browser_page, carrier, tmp_path):
    page = browser_page
    source = tmp_path / "evidence.bin"
    source.write_bytes(bytes(range(256)) * 5)
    page.locator("#image").set_input_files(str(carrier))
    page.locator("#payloadType").select_option("file")
    page.locator("#payload").set_input_files(str(source))
    page.locator("#password").fill(PASSWORD)
    downloads = []
    page.on("download", lambda item: downloads.append(item))
    page.get_by_role("button", name="Encrypt & hide in image").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('Success') || document.querySelector('#status').classList.contains('error')", timeout=45000)
    assert "Success" in page.locator("#status").inner_text(), page.locator("#status").inner_text()
    assert downloads, "No PNG download event"
    stego = tmp_path / "stego-file.png"
    downloads[-1].save_as(stego)

    page.get_by_role("button", name="Extract").click()
    page.locator("#image").set_input_files(str(stego))
    page.locator("#password").fill(PASSWORD)
    recovered_downloads = []
    page.on("download", lambda item: recovered_downloads.append(item))
    page.get_by_role("button", name="Decrypt & extract information").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('File recovered') || document.querySelector('#status').classList.contains('error')")
    assert recovered_downloads, page.locator("#status").inner_text()
    output = tmp_path / "recovered.bin"
    recovered_downloads[-1].save_as(output)
    assert output.read_bytes() == source.read_bytes()

    img = Image.open(stego).convert("RGB")
    arr = np.array(img, copy=True)
    bit_index = 32 + 57 * 8
    pixel, channel = divmod(bit_index, 3)
    y, x = divmod(pixel, img.width)
    arr[y, x, channel] ^= 1
    tampered = tmp_path / "tampered.png"
    Image.fromarray(arr).save(tampered)

    page.locator("#image").set_input_files(str(tampered))
    page.locator("#password").fill(PASSWORD)
    page.get_by_role("button", name="Decrypt & extract information").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('damaged/tampered')")
    assert "damaged/tampered" in page.locator("#status").inner_text()



def test_browser_multi_file_bundle_roundtrip(browser_page, carrier, tmp_path):
    page = browser_page
    page.locator("#image").set_input_files(str(carrier))
    page.locator("#payloadType").select_option("bundle")
    page.locator("#payload").set_input_files([
        {"name": "readme.txt", "mimeType": "text/plain", "buffer": b"ASCENT multi-file bundle"},
        {"name": "settings.json", "mimeType": "application/json", "buffer": b'{"mode":"secure"}'},
        {"name": "sample.bin", "mimeType": "application/octet-stream", "buffer": bytes(range(128))},
    ])
    page.locator("#password").fill(PASSWORD)
    downloads = []
    page.on("download", lambda item: downloads.append(item))
    page.get_by_role("button", name="Encrypt & hide in image").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('Success') || document.querySelector('#status').classList.contains('error')", timeout=45000)
    assert "Success" in page.locator("#status").inner_text(), page.locator("#status").inner_text()
    assert downloads, "No encrypted PNG download"
    stego = tmp_path / "bundle-stego.png"
    downloads[-1].save_as(stego)

    page.get_by_role("button", name="Extract").click()
    page.locator("#image").set_input_files(str(stego))
    page.locator("#password").fill(PASSWORD)
    recovered = []
    page.on("download", lambda item: recovered.append(item))
    page.get_by_role("button", name="Decrypt & extract information").click()
    page.wait_for_function("document.querySelector('#status').innerText.includes('bundle recovered') || document.querySelector('#status').classList.contains('error')")
    assert recovered, page.locator("#status").inner_text()
    archive_path = tmp_path / "recovered.zip"
    recovered[-1].save_as(archive_path)
    with zipfile.ZipFile(archive_path) as archive:
        assert archive.read("readme.txt") == b"ASCENT multi-file bundle"
        assert archive.read("settings.json") == b'{"mode":"secure"}'
        assert archive.read("sample.bin") == bytes(range(128))
