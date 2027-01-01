#!/usr/bin/env python3
"""
push_config.py -- M4 admin tool: sign a config and publish it to Mobius as
the new latest contentInstance under <device>/config, ready for the ESP32's
configUpdate_checkAndApply() to fetch on its next 30s check.

This wraps sign_config.py's exact signing logic (same envelope format,
same "<version>|<data_json>" byte layout) so you don't have to hand-escape
JSON-inside-JSON while running the live demo.

First time only, create the container (ignore the error if it already exists):
    python3 push_config.py --create-container --device esp32-node-01 \
        --cse https://10.32.212.186:7579/Mobius --origin Cbridge01 \
        --cafile ~/wifi-defense-certs/ca.crt \
        --certfile ~/wifi-defense-certs/esp32-node-01.crt \
        --keyfile ~/wifi-defense-certs/esp32-node-01.key

Push a signed update:
    python3 push_config.py --in esp32_config_v2.json --version 2 \
        --key ~/wifi-defense-certs/config_signing.key \
        --device esp32-node-01 \
        --cse https://10.32.212.186:7579/Mobius --origin Cbridge01 \
        --cafile ~/wifi-defense-certs/ca.crt \
        --certfile ~/wifi-defense-certs/esp32-node-01.crt \
        --keyfile ~/wifi-defense-certs/esp32-node-01.key

Replay an OLD already-signed envelope verbatim (for the rollback-attack demo
-- note this takes --signed, an existing signed_*.json file, NOT --in/--version,
since you're replaying exactly what was already signed, not creating something new):
    python3 push_config.py --signed signed_esp32_v1.json --device esp32-node-01 ...
"""
import argparse
import base64
import json
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import uuid


def payload_bytes(version, data_json_str):
    return f"{version}|{data_json_str}".encode()


def sign(infile, version, keyfile):
    with open(infile) as f:
        data = json.load(f)
    data_json_str = json.dumps(data, sort_keys=True, separators=(",", ":"))
    payload = payload_bytes(version, data_json_str)
    with tempfile.NamedTemporaryFile() as payload_f, tempfile.NamedTemporaryFile() as sigfile:
        payload_f.write(payload)
        payload_f.flush()
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", keyfile, "-out", sigfile.name, payload_f.name],
            capture_output=True,
        )
        if proc.returncode != 0:
            print("Signing failed:", proc.stderr.decode(), file=sys.stderr)
            sys.exit(1)
        sig_b64 = base64.b64encode(sigfile.read()).decode()
    return {"version": version, "data_json": data_json_str, "sig_b64": sig_b64}


def m2m_request(url, origin, ctx, method="GET", body=None, extra_headers=None):
    headers = {
        "X-M2M-Origin": origin,
        "X-M2M-RI": "push-" + uuid.uuid4().hex[:10],
        "X-M2M-RVI": "3",
        "Accept": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main():
    ap = argparse.ArgumentParser(description="Sign (or replay) a config and push it to Mobius")
    ap.add_argument("--cse", default="https://10.32.212.186:7579/Mobius")
    ap.add_argument("--origin", default="Cbridge01")
    ap.add_argument("--device", required=True, help="AE name, e.g. esp32-node-01")
    ap.add_argument("--cafile", default="/home/kali/wifi-defense-certs/ca.crt")
    ap.add_argument("--certfile", default="/home/kali/wifi-defense-certs/esp32-node-01.crt")
    ap.add_argument("--keyfile", default="/home/kali/wifi-defense-certs/esp32-node-01.key")
    ap.add_argument("--create-container", action="store_true",
                     help="create the 'config' container under --device first (safe to re-run; "
                          "a 4105 'already exists' response is expected and fine on repeat runs)")
    ap.add_argument("--in", dest="infile", help="plain JSON config body to sign (with --version/--key)")
    ap.add_argument("--version", type=int, help="monotonically increasing version number")
    ap.add_argument("--key", help="ECDSA P-256 private signing key")
    ap.add_argument("--signed", help="an already-signed envelope JSON file to push verbatim "
                                      "(use this to replay an old version for the rollback-attack demo)")
    ap.add_argument("--save-signed", help="when signing a new config (--in/--version/--key), also write "
                                           "the resulting envelope to this path, so you can --signed-replay "
                                           "it later for the rollback-attack demo")
    args = ap.parse_args()

    ctx = ssl.create_default_context(cafile=args.cafile)
    ctx.load_cert_chain(certfile=args.certfile, keyfile=args.keyfile)
    host = args.cse.rstrip("/")

    if args.create_container:
        status, body = m2m_request(
            host + "/" + args.device, args.origin, ctx, method="POST",
            body={"m2m:cnt": {"rn": "config"}},
            extra_headers={"Content-Type": "application/vnd.onem2m-res+json;ty=3"},
        )
        print(f"create container -> HTTP {status}: {body.decode(errors='replace')}")
        if not args.infile and not args.signed:
            return

    if args.signed:
        with open(args.signed) as f:
            envelope = json.load(f)
        print(f"Replaying existing signed envelope verbatim (version {envelope.get('version')}) "
              f"-- this is the file as originally signed, unmodified.")
    elif args.infile and args.version is not None and args.key:
        envelope = sign(args.infile, args.version, args.key)
        print(f"Signed v{args.version}: {envelope['data_json']}")
        if args.save_signed:
            with open(args.save_signed, "w") as f:
                json.dump(envelope, f, indent=2)
            print(f"Saved signed envelope -> {args.save_signed} (replay it later with --signed {args.save_signed})")
    else:
        print("Need either --signed <file>, or --in/--version/--key to sign a new one.", file=sys.stderr)
        sys.exit(1)

    con_str = json.dumps(envelope, separators=(",", ":"))
    status, body = m2m_request(
        host + f"/{args.device}/config", args.origin, ctx, method="POST",
        body={"m2m:cin": {"con": con_str}},
        extra_headers={"Content-Type": "application/vnd.onem2m-res+json;ty=4"},
    )
    print(f"push CIN -> HTTP {status}: {body.decode(errors='replace')}")
    print(f"\nThe ESP32 will pick this up on its next 30s config check -- watch its Serial monitor for "
          f"ACCEPTED/REJECTED.")


if __name__ == "__main__":
    main()
