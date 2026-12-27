from __future__ import annotations

import argparse
import getpass
import mimetypes
import sys
from pathlib import Path

from .core import StegoSafetyError, decode_png, encode_png, inspect_png


def _ask_password(confirm: bool = False) -> str:
    password = getpass.getpass("StegoSafety passphrase: ")
    if confirm and password != getpass.getpass("Repeat passphrase: "):
        raise SystemExit("Passphrases do not match.")
    return password


def main() -> None:
    parser = argparse.ArgumentParser(prog="stegosafety", description="ASCENT StegoSafety PNG encryption/steganography CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    encode = sub.add_parser("encode", help="encrypt a message or file and embed it in a PNG")
    encode.add_argument("--image", required=True, type=Path)
    encode.add_argument("--output", required=True, type=Path)
    group = encode.add_mutually_exclusive_group(required=True)
    group.add_argument("--message")
    group.add_argument("--payload", type=Path)
    decode = sub.add_parser("decode", help="extract and decrypt a StegoSafety PNG")
    decode.add_argument("--image", required=True, type=Path)
    decode.add_argument("--output", type=Path)
    inspect = sub.add_parser("inspect", help="inspect PNG dimensions, capacity, and marker")
    inspect.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "encode":
            image_data = args.image.read_bytes()
            password = _ask_password(confirm=True)
            if args.message is not None:
                payload_data = args.message.encode("utf-8")
                metadata = {"kind": "text", "filename": "message.txt", "media_type": "text/plain; charset=utf-8"}
            else:
                payload_data = args.payload.read_bytes()
                metadata = {"kind": "file", "filename": args.payload.name,
                            "media_type": mimetypes.guess_type(args.payload.name)[0] or "application/octet-stream"}
            output, stats = encode_png(image_data, payload_data, password, metadata)
            args.output.write_bytes(output)
            print(f"Created: {args.output}")
            print(f"Payload: {stats['payload_bytes']} bytes | Envelope: {stats['envelope_bytes']} bytes | Capacity: {stats['capacity_bytes']} bytes")
        elif args.command == "decode":
            decoded = decode_png(args.image.read_bytes(), _ask_password())
            if args.output:
                args.output.write_bytes(decoded.data)
                print(f"Recovered: {args.output}")
            elif decoded.metadata["kind"] == "text":
                sys.stdout.write(decoded.data.decode("utf-8", errors="replace") + "\n")
            else:
                destination = Path(decoded.metadata["filename"])
                destination.write_bytes(decoded.data)
                print(f"Recovered: {destination}")
        else:
            for key, value in inspect_png(args.image.read_bytes()).items():
                print(f"{key}: {value}")
    except (OSError, StegoSafetyError) as exc:
        raise SystemExit(f"Error: {exc}") from exc


if __name__ == "__main__":
    main()
