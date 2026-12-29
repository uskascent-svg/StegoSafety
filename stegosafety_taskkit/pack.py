from __future__ import annotations
import argparse, getpass
from pathlib import Path
from stegosafety.core import encode_png
from .tasks import make_manifest
def main():
    p=argparse.ArgumentParser(description="Embed a consent-based ASCENT task descriptor in a PNG.")
    p.add_argument("--carrier",required=True); p.add_argument("--output",required=True)
    p.add_argument("--task",choices=["display_message","create_note"],required=True)
    p.add_argument("--text",required=True); p.add_argument("--filename",default="recipient-note.txt")
    a=p.parse_args(); password=getpass.getpass("PNG passphrase (minimum 12 characters): ")
    manifest=make_manifest(a.task,a.text,a.filename)
    png,stats=encode_png(Path(a.carrier).read_bytes(),manifest,password,{"kind":"file","filename":"ascent-task.json","media_type":"application/json"})
    Path(a.output).write_bytes(png)
    print(f"Created {a.output}; encrypted task descriptor {stats['payload_bytes']} bytes.")
    print("The PNG does not execute anything when opened in an image viewer.")
if __name__=="__main__": main()
