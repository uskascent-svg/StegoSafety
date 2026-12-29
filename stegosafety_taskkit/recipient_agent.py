from __future__ import annotations
import argparse, getpass, json
from pathlib import Path
from stegosafety.core import decode_png
from .tasks import validate_manifest, run_approved_task
def main():
    p=argparse.ArgumentParser(description="Recipient-side consent agent for ASCENT StegoSafety.")
    p.add_argument("png"); p.add_argument("--workspace",default="./ascent-recipient-workspace")
    a=p.parse_args(); password=getpass.getpass("PNG passphrase: ")
    decoded=decode_png(Path(a.png).read_bytes(),password)
    if decoded.metadata.get("filename")!="ascent-task.json" or decoded.metadata.get("media_type")!="application/json":
        raise SystemExit("This PNG does not contain an ASCENT task descriptor.")
    manifest=validate_manifest(decoded.data)
    print("\n--- Task preview ---"); print("Task:",manifest["task"])
    print("Arguments:",json.dumps(manifest["args"],ensure_ascii=False,indent=2))
    print("\nNothing has run yet.")
    if input("Approve this listed task? [y/N]: ").strip().lower()!="y":
        print("Declined. No task was run."); return
    print(json.dumps(run_approved_task(manifest,Path(a.workspace)),ensure_ascii=False,indent=2))
if __name__=="__main__": main()
