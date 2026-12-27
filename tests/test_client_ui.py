from pathlib import Path
import re
import subprocess

PAGE = Path(__file__).resolve().parents[1] / "web" / "index.html"


def test_browser_crypto_and_modes_are_present():
    html = PAGE.read_text(encoding="utf-8")
    assert "libsodium-wrappers-sumo@0.7.15" in html
    assert "crypto_pwhash_ALG_ARGON2ID13" in html
    assert "crypto_aead_xchacha20poly1305_ietf_encrypt" in html
    assert "crypto_aead_xchacha20poly1305_ietf_decrypt" in html
    assert all(f'id="{name}"' in html for name in ("hideTab", "extractTab", "inspectTab"))
    assert "Transparent PNGs are not supported" in html


def test_browser_does_not_post_secrets_to_api():
    html = PAGE.read_text(encoding="utf-8")
    assert "/api/v1/" not in html
    assert "fetch(" not in html
    assert "FormData(" not in html
    assert "Your password, image and secret payload are processed locally" in html


def test_inline_browser_javascript_parses():
    html = PAGE.read_text(encoding="utf-8")
    scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.DOTALL)
    assert scripts, "Expected inline application script"
    result = subprocess.run(
        ["node", "--check", "-"],
        input=scripts[-1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
