#!/usr/bin/env python3
"""
Wi-Fi Defense — Simulated Second Sensor Node (Node 2), software version
------------------------------------------------------------------------
No ESP32 hardware needed. Run this on your laptop or the broker/Mobius VM
(NOT the attacker VM, to keep roles clean) while connected to the same
network as your real ESP32 (your phone hotspot).

It mirrors Node 1's current security behaviour:
  - Mutual TLS (M1/M2): validates the broker's server certificate
    AND presents its own client cert/key, matching Node 1's hardened
    posture (require_certificate + use_identity_as_username on the
    broker derive this device's ACL identity from the cert's CN).
  - Publishes only to its own per-device topic, same pattern as Node 1

FILL IN before running (defaults below assume you're running this on
the same Kali VM as the broker — adjust paths if running elsewhere):
  - MQTT_BROKER_HOST              -> your broker/Mobius VM's IP
  - CA_CERT_PATH / CLIENT_CERT_PATH / CLIENT_KEY_PATH

Install dependency once:
  pip install paho-mqtt
"""

import json
import os
import random
import ssl
import time

import paho.mqtt.client as mqtt

# ---------- Config ----------
MQTT_BROKER_HOST = "10.32.212.186"        # TODO: confirm this matches your VM
MQTT_BROKER_PORT = 8883                   # TLS port

CERTS_DIR = os.path.expanduser("~/wifi-defense-certs")
DEVICE_ID = "simulated-node-02"           # must differ from Node 1's device_id
# NOTE: renamed from "sim-node-02" -> "simulated-node-02" to sidestep a
# stale/orphaned AE registration under the old name in Mobius's database
# (it returned "already exists" on create but "does not exist" on read —
# an internal inconsistency, not a problem with the bridge or firmware).
CA_CERT_PATH = os.path.join(CERTS_DIR, "ca.crt")
CLIENT_CERT_PATH = os.path.join(CERTS_DIR, f"{DEVICE_ID}.crt")
CLIENT_KEY_PATH = os.path.join(CERTS_DIR, f"{DEVICE_ID}.key")
TOPIC_TELEMETRY = f"devices/{DEVICE_ID}/telemetry"

PUBLISH_INTERVAL_S = 10


def make_payload():
    return json.dumps({
        "device_id": DEVICE_ID,
        "ts": int(time.time()),
        "temp_c": round(24.0 + random.uniform(0, 4), 2),
        "humidity_pct": round(50.0 + random.uniform(0, 20), 2),
    })


def on_connect(client, userdata, flags, rc, properties=None):
    if rc == 0:
        print(f"[mqtt] connected as {DEVICE_ID}")
    else:
        print(f"[mqtt] connect failed, rc={rc}")


def on_disconnect(client, userdata, rc, properties=None):
    print(f"[mqtt] disconnected, rc={rc}")


def main():
    client = mqtt.Client(client_id=DEVICE_ID, protocol=mqtt.MQTTv311)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect

    # Mutual TLS (M1/M2): validate the broker's server cert against our
    # pinned CA, AND present our own client cert/key — same as Node 1.
    client.tls_set(
        ca_certs=CA_CERT_PATH,
        certfile=CLIENT_CERT_PATH,
        keyfile=CLIENT_KEY_PATH,
        tls_version=ssl.PROTOCOL_TLSv1_2,
    )

    client.connect(MQTT_BROKER_HOST, MQTT_BROKER_PORT, keepalive=30)
    client.loop_start()

    try:
        while True:
            payload = make_payload()
            result = client.publish(TOPIC_TELEMETRY, payload)
            status = "ok" if result.rc == mqtt.MQTT_ERR_SUCCESS else "FAILED"
            print(f"[mqtt] publish {TOPIC_TELEMETRY} -> {payload} : {status}")
            time.sleep(PUBLISH_INTERVAL_S)
    except KeyboardInterrupt:
        print("\n[mqtt] stopping")
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
