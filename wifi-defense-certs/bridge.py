#!/usr/bin/env python3
"""
MQTT -> Mobius bridge
---------------------
Subscribes to devices/+/telemetry and devices/+/events on the local
Mosquitto broker, and for each message:
  1. Ensures an AE (Application Entity) exists for that device under
     the Mobius CSEBase (creates it once, ignores 4105 "already exists").
  2. Ensures a "telemetry" (or "events") Container exists under that AE.
  3. Posts the MQTT payload as a ContentInstance under that container.

This keeps the ESP32/node-2 side untouched (same custom topics, same
TLS/client-cert security path) while making the data actually show up
in Mobius's resource tree.

Run this on the broker/Mobius VM itself:
  pip install paho-mqtt requests
  python3 bridge.py

Connects to the broker over localhost:1883 (anonymous, same as
Mobius's own internal client) since it's running on the same trusted
VM — not exposed externally, so this doesn't weaken M2/M3.

NOTE on origins: each device registers its AE using its own derived
oneM2M originator ID (see device_origin()) instead of one shared
origin for every device. Mobius assigns an AE's `aei` from whatever
X-M2M-Origin created it, and `aei` is UNIQUE in Mobius's DB — so if
every device's AE-create request reused the same origin, only the
first device could ever register; every other device would collide
on that origin and get a false "already exists" (4105) even though
its own resource name was never created. esp32-node-01 is special-
cased to keep using the original BRIDGE_ORIGIN since its AE and 500+
existing CINs were already created under that identity, and Mobius's
default self-privilege ACL only trusts a resource's own registered
aei for subsequent container/CIN operations on it.

NOTE on transport (M8): Mobius's own CSE HTTP interface now requires
mutual TLS (see app.js's https.createServer options — requestCert +
rejectUnauthorized), using the same project CA as the MQTT broker.
So this bridge now talks to Mobius over https:// with its own client
cert, not plain http://. The TLS client identity (which cert/key this
process presents) is a separate, transport-layer concern from the
per-device X-M2M-Origin header used at the oneM2M layer above — one
process-level cert is enough here, reusing Cbridge01's existing
cert/key since that's already the bridge's own established identity.
"""

import json
import os
import re
import requests
import paho.mqtt.client as mqtt

MOBIUS_BASE = "https://10.32.212.186:7579/Mobius"  # real IP — matches the server cert's SAN
BRIDGE_ORIGIN = "Cbridge01"  # kept only for esp32-node-01 (see device_origin)
MQTT_BROKER_HOST = "localhost"
MQTT_BROKER_PORT = 1883

CERTS_DIR = os.path.expanduser("~/wifi-defense-certs")
CA_CERT_PATH = os.path.join(CERTS_DIR, "ca.crt")
BRIDGE_TLS_CERT_PATH = os.path.join(CERTS_DIR, "esp32-node-01.crt")
BRIDGE_TLS_KEY_PATH = os.path.join(CERTS_DIR, "esp32-node-01.key")

# One mTLS-configured session for every Mobius HTTP call this bridge makes.
_session = requests.Session()
_session.cert = (BRIDGE_TLS_CERT_PATH, BRIDGE_TLS_KEY_PATH)
_session.verify = CA_CERT_PATH

TOPIC_RE = re.compile(r"^devices/([^/]+)/(telemetry|events)$")

# Track which (device, container) pairs we've already ensured exist,
# so we don't re-POST the AE/container creation on every message.
_known = set()


def _ri():
    import uuid
    return "br-" + uuid.uuid4().hex[:10]


def device_origin(device_id):
    """Each device gets its own oneM2M originator ID so AE registrations
    don't collide on Mobius's unique `aei` constraint. esp32-node-01 keeps
    the original BRIDGE_ORIGIN value since its AE/containers/CINs already
    exist under that identity — changing it would start failing with
    4103 access-denied on its existing resources."""
    if device_id == "esp32-node-01":
        return BRIDGE_ORIGIN
    if device_id == "simulated-node-02":
        return "Csimnode02"  # matches the AE's existing aei + the M7 ACP's acor entry
    return "C" + re.sub(r"[^A-Za-z0-9]", "", device_id)


def _headers(device_id, content_type):
    return {
        "X-M2M-Origin": device_origin(device_id),
        "X-M2M-RVI": "3",
        "Accept": "application/json",
        "X-M2M-RI": _ri(),
        "Content-Type": content_type,
    }


def ensure_ae(device_id):
    """Create the AE for this device if it doesn't already exist."""
    body = {
        "m2m:ae": {
            "rn": device_id,
            "api": f"Ngrp3.wifidefense.{device_id}",
            "rr": True,
            "srv": ["3"],
        }
    }
    headers = _headers(device_id, "application/json;ty=2")
    r = _session.post(MOBIUS_BASE, headers=headers, json=body, timeout=5)
    rsc = r.headers.get("X-M2M-RSC")
    if rsc in ("2001", "4105"):  # created, or already exists
        return True
    print(f"[bridge] WARN: AE create for {device_id} -> HTTP {r.status_code} RSC {rsc}: {r.text}")
    return False


def ensure_container(device_id, container_name):
    """Create a Container under the device's AE if it doesn't exist."""
    body = {
        "m2m:cnt": {
            "rn": container_name,
            "mni": 500,  # keep the last 500 readings
        }
    }
    headers = _headers(device_id, "application/json;ty=3")
    url = f"{MOBIUS_BASE}/{device_id}"
    r = _session.post(url, headers=headers, json=body, timeout=5)
    rsc = r.headers.get("X-M2M-RSC")
    if rsc in ("2001", "4105"):
        return True
    print(f"[bridge] WARN: container create for {device_id}/{container_name} -> HTTP {r.status_code} RSC {rsc}: {r.text}")
    return False


def ensure_resources(device_id, container_name):
    key = (device_id, container_name)
    if key in _known:
        return True
    if ensure_ae(device_id) and ensure_container(device_id, container_name):
        _known.add(key)
        return True
    return False


def push_content_instance(device_id, container_name, payload_str):
    body = {"m2m:cin": {"cnf": "application/json", "con": payload_str}}
    headers = _headers(device_id, "application/json;ty=4")
    url = f"{MOBIUS_BASE}/{device_id}/{container_name}"
    r = _session.post(url, headers=headers, json=body, timeout=5)
    rsc = r.headers.get("X-M2M-RSC")
    ok = rsc == "2001"
    print(f"[bridge] cin -> {device_id}/{container_name}: HTTP {r.status_code} RSC {rsc} {'ok' if ok else r.text}")
    return ok


def on_connect(client, userdata, flags, rc, properties=None):
    print(f"[mqtt] connected, rc={rc}")
    client.subscribe("devices/+/telemetry")
    client.subscribe("devices/+/events")


def on_message(client, userdata, msg):
    m = TOPIC_RE.match(msg.topic)
    if not m:
        return
    device_id, kind = m.group(1), m.group(2)
    container_name = "telemetry" if kind == "telemetry" else "events"
    payload_str = msg.payload.decode("utf-8", "replace")

    if not ensure_resources(device_id, container_name):
        print(f"[bridge] skipping message, AE/container not ready for {device_id}")
        return
    push_content_instance(device_id, container_name, payload_str)


def main():
    client = mqtt.Client(client_id="mqtt-mobius-bridge", protocol=mqtt.MQTTv311)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(MQTT_BROKER_HOST, MQTT_BROKER_PORT, keepalive=30)
    client.loop_forever()


if __name__ == "__main__":
    main()
