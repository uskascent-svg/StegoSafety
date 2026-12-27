$ErrorActionPreference = "Stop"
if (-not (Test-Path ".\.venv\Scripts\python.exe")) { throw "Virtual environment not found. Follow the README setup steps first." }
$env:STEGO_ALLOW_INSECURE_LOCAL = "true"
& .\.venv\Scripts\python.exe -m uvicorn stegosafety.api:app --host 127.0.0.1 --port 8000
