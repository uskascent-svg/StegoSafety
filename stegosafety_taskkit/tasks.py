from __future__ import annotations
import hashlib, json, re
from pathlib import Path
FORMAT = "ASCENT_TASK_V1"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_TEXT = 4000
class TaskError(ValueError): pass
def validate_manifest(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_MANIFEST_BYTES: raise TaskError("Task manifest is empty or exceeds 64 KiB.")
    try: obj = json.loads(raw.decode("utf-8"))
    except Exception as exc: raise TaskError("Manifest must be valid UTF-8 JSON.") from exc
    if not isinstance(obj, dict) or obj.get("format") != FORMAT: raise TaskError("Unsupported task manifest format.")
    if obj.get("consent_required") is not True: raise TaskError("Recipient consent must be required.")
    task, args = obj.get("task"), obj.get("args")
    if task not in {"display_message", "create_note"} or not isinstance(args, dict): raise TaskError("Task is not in the built-in allowlist.")
    value = args.get("text")
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT: raise TaskError("Task text must be 1–4000 characters.")
    if task == "create_note":
        name = args.get("filename", "recipient-note.txt")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\.txt", name): raise TaskError("Filename must be a simple .txt name without path components.")
        args = {"text": value, "filename": name}
    else: args = {"text": value}
    return {"format": FORMAT, "consent_required": True, "task": task, "args": args}
def make_manifest(task: str, text: str, filename: str = "recipient-note.txt") -> bytes:
    obj = {"format": FORMAT, "consent_required": True, "task": task, "args": {"text": text, **({"filename": filename} if task == "create_note" else {})}}
    return json.dumps(validate_manifest(json.dumps(obj).encode()), separators=(",", ":"), ensure_ascii=False).encode()
def run_approved_task(manifest: dict, workspace: Path) -> dict:
    clean = validate_manifest(json.dumps(manifest, ensure_ascii=False).encode())
    workspace = Path(workspace).resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    if clean["task"] == "display_message":
        value = clean["args"]["text"]
        return {"status":"completed","task":clean["task"],"message":value,"sha256":hashlib.sha256(value.encode()).hexdigest()}
    target = (workspace / clean["args"]["filename"]).resolve()
    if target.parent != workspace: raise TaskError("Path escaped recipient workspace.")
    if target.exists(): raise TaskError("Refusing to overwrite an existing file.")
    target.write_text(clean["args"]["text"], encoding="utf-8", newline="\n")
    return {"status":"completed","task":clean["task"],"created_file":target.name,"sha256":hashlib.sha256(target.read_bytes()).hexdigest()}
