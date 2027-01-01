/*
 * Wi-Fi Defense — Node 1 (real ESP32 sensor node, the defender)
 * ----------------------------------------------------------------
 * Implements: R-01 (SSID+BSSID allow-list join check), R-02 (server
 * cert validation against pinned CA), R-03 (fail-closed: no publish
 * on validation failure, local alert + backoff retry), R-04 (log
 * BSSID mismatches / cert failures / deauth counts, publish on
 * reconnect), R-07 (publish only to its own topic), R-08 (TLS 1.2+
 * only, plaintext 1883 never used), R-11 (reconnect to legitimate AP
 * within 30s after a deauth attack ends), plus M1/M2 client-cert
 * mutual TLS to match the broker's require_certificate config, plus
 * M4 (signed configuration updates, ECDSA P-256, with anti-rollback
 * persisted in NVS — see config_update.h/.cpp).
 *
 * FILL IN before flashing:
 *   - WIFI_SSID
 *   - ALLOWED_BSSIDS[]      -> phone hotspot's BSSID
 *   - MQTT_BROKER_HOST      -> 10.32.212.186
 *   - CA_CERT               -> contents of ~/wifi-defense-certs/ca.crt
 *   - CLIENT_CERT           -> contents of ~/wifi-defense-certs/esp32-node-01.crt
 *   - CLIENT_KEY            -> contents of ~/wifi-defense-certs/esp32-node-01.key
 *   - CONFIG_SIGNING_PUBKEY_PEM -> contents of ~/wifi-defense-certs/config_signing.pub
 *     (generate with: openssl ecparam -name prime256v1 -genkey -noout -out config_signing.key
 *                      openssl ec -in config_signing.key -pubout -out config_signing.pub
 *      keep config_signing.key off the device, only on the admin/broker VM)
 *
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <time.h>
#include "config_update.h"

// ---------- Device identity ----------
const char *DEVICE_ID = "esp32-node-01";
const char *FIRMWARE_VERSION = "1.0.0";

// ---------- Wi-Fi config ----------
const char *WIFI_SSID     = "WIFI APPSEC";
const char *WIFI_PASSWORD = "IOTapp536";

// Allow-listed BSSID(s) of the phone hotspot.
// This is now a MUTABLE runtime table, not a const array: the compiled-in
// value below is the boot-time default, but a validly-signed, newer config
// (see M4 / config_update.cpp) can replace entry [0] at runtime. If the
// device has never received a config update, this compiled-in value is
// exactly what's used — behavior is unchanged from before M4.
uint8_t allowedBssids[4][6] = {
    {0xce, 0x90, 0x8a, 0xdf, 0xb1, 0xb9},
};
size_t numAllowedBssids = 1;

// ---------- MQTT / broker config ----------
const char *MQTT_BROKER_HOST = "10.32.212.186";
const uint16_t MQTT_BROKER_PORT = 8883;

// ---------- Mobius / M4 config-fetch settings ----------
// Mobius's CSE HTTP(S) interface is a *separate* port/service from the MQTT
// broker above, even though it's the same host in this deployment.
const uint16_t MOBIUS_CSE_PORT = 7579;
const char *MOBIUS_CSE_ROOT = "Mobius";
const char *MOBIUS_ORIGIN = "Cbridge01"; // same origin esp32-node-01's AE/ACP already trusts

char TOPIC_TELEMETRY[64];
char TOPIC_EVENTS[64];

// ---------- TLS material ----------
// Server CA (validates the broker's cert)
const char *CA_CERT = R"EOF(
-----BEGIN CERTIFICATE-----
MIIDETCCAfmgAwIBAgIUftXVz8AQYAB2NbGTM+YtUrhdnPMwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNV2lGaURlZmVuc2VDQTAeFw0yNjEyMjMwODExMzlaFw0y
NzEyMjMwODExMzlaMBgxFjAUBgNVBAMMDVdpRmlEZWZlbnNlQ0EwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDQZvsvAIu0ZG25WJE7Ph7VW+HeMRJSeJuc
pqcglRHLRqvgMzE2urQkdyTv+uSX/L2OQ2TQjGg64kCt5tzoEtxQCzOPQWddukHl
YdDkJ7FOwKmg5wNOhR44NdwYD6VUAaAcdr1Go8CBUsPoZhcxCNBLnCJqsIxr+78u
grmSzFcHzmGdBvJLvqlT3vG7ZwwXF34iziAYEuJtNzEmbg0TbC5ivXjK7oYIHFcr
7+NxdBuOg/U2XAM+QV8t7PSpZOVd+QVsebNTB4+4Azw7T5xCfBY7ZERpv+BBbIZD
WxeIJ1XUZa0B+8UtfLQGshXh0kiR8T0Yn1c7Sax4uPtnzuaHnpm3AgMBAAGjUzBR
MB0GA1UdDgQWBBSkDPIKmuyFhLokaB3Hp4RxnxwNFjAfBgNVHSMEGDAWgBSkDPIK
muyFhLokaB3Hp4RxnxwNFjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUA
A4IBAQAjelOQwRhMN/nWVtJa2ymb6SHOgOYQE9OcKHPmpoMJzvNtZXXT2FL90i75
tBogbx3HSBmsUE8IpWo0PWdoL/OUt4ryxPBVVxZd+TVje6Tj3225LKHD/PwWJfa5
BRY72PdXoB5X5SDl3J1TKsf92eOpjijcVxUxcF+ZV2EYLcSLe/C2lhjWFN81zQfY
/GvQO4iCW0/XUhLnmHkudiJhJ1Z6ASWM3vn/+wBP83Ah6aO2o/eVMnl+PK5BW4kO
2fu7qUMUl9biKKwlBMhhZFHvMzhn5cD10OsBw4aFXlaFTsM/YmNX/sC4eTOxd+U3
YUNJSUHhuLdjac0F5HDF96rVLGdW
-----END CERTIFICATE-----
)EOF";

// The device's own client cert + key
const char *CLIENT_CERT = R"EOF(
-----BEGIN CERTIFICATE-----
MIIDADCCAeigAwIBAgIUR1akE5HJUgPuIi+QwdYqxQoJ5xgwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNV2lGaURlZmVuc2VDQTAeFw0yNjEyMjMwODExMzlaFw0y
NzEyMjMwODExMzlaMBgxFjAUBgNVBAMMDWVzcDMyLW5vZGUtMDEwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDm0gaI/MYl6IrBtkFvvQTAMFdh6ztqLxts
3JsrO3bNayOb8xbmtor5jv9Q78D3WPHJ3JWUXfyphVv/yD16U/sFbKszcmcjt6zp
aQUUwmKd+AhYQHeAhXtMuhT2gyFe1C2S9J5B47kCEOMeq2rsPwVF/hMcGKdfbJzd
3km52/BQcEIx9W3sqX3mv2OlH5wtpFfA8fN9B7tNeu1XxYQuoJsTzjaslQ6UvA6o
FYWKUV8hBjd7lJJroc1Wya83YaBUupaOMi0BCyMKesZN6refLTnvNBWcVYHkoPA7
cli+4zIgEC/hz7mCm1UrrP+UW9+QosDuK9eiVXDnvDeveahlgEF5AgMBAAGjQjBA
MB0GA1UdDgQWBBSA+z23AvjhFzrgbpYWd1wngl4iWzAfBgNVHSMEGDAWgBSkDPIK
muyFhLokaB3Hp4RxnxwNFjANBgkqhkiG9w0BAQsFAAOCAQEAmH6CjYCdYcFlIbeY
Nymnd1lI5KoO9iXUuSLj1oiuZK0D8SchqzIblSTdvBZxYEdpxmxoSjoxMFcO2Lat
BI0t0+9N2VIkmPrSavrRuHur+kkJhyoQ5pkzhZRq2RALgg4zfSlJSNWGnuChU7m5
ipM89bX1tb6Y56594DMvsikKthb8PhnHdz205RkDY9GSiQMvyeMYNK1yeQWYHksG
oKYSPcmTS9+/tyjCO69FgxApHWVTs7KBcEo/CwSLS7IL6qQhPXf9+PazjuGCbWAQ
ESLMwUkZRcaV9OC57wxDUMzG/6k4Tv5Z5shciXnYMtMYiS3/Clgnz21C9idHu6dT
DlF8Gg==
-----END CERTIFICATE-----
)EOF";

const char *CLIENT_KEY = R"EOF(
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDm0gaI/MYl6IrB
tkFvvQTAMFdh6ztqLxts3JsrO3bNayOb8xbmtor5jv9Q78D3WPHJ3JWUXfyphVv/
yD16U/sFbKszcmcjt6zpaQUUwmKd+AhYQHeAhXtMuhT2gyFe1C2S9J5B47kCEOMe
q2rsPwVF/hMcGKdfbJzd3km52/BQcEIx9W3sqX3mv2OlH5wtpFfA8fN9B7tNeu1X
xYQuoJsTzjaslQ6UvA6oFYWKUV8hBjd7lJJroc1Wya83YaBUupaOMi0BCyMKesZN
6refLTnvNBWcVYHkoPA7cli+4zIgEC/hz7mCm1UrrP+UW9+QosDuK9eiVXDnvDev
eahlgEF5AgMBAAECggEAA4nMaxjp3i6lguDs+Z4lhp8vFbuOBHuOoXFzyPq/QFig
Of2k2BpMANWX9RkJxZjl0vT4T4cNzpjyXzZF9/w11MBU0wPx0A66njTbjLUKnzaM
RTMOyefx6wwOsnUx46LfxHkOvH6VyVHyM1gIGnFAXtFtYFDB7xDqii2kRm64TTlV
3ETqaRCzXTYSSy9IVe9rLLRqgzdbt5mUnhfxkjhKLliNIS1+FDRRpCfaKxEfecDD
TQtA+VGbzGakA7x4M84KJmRdFkyeChewLKlEnNIg49OQy9ZnJJ+udzOY9fiTkwvu
ntLnApzJUxiZbadvXU/9zqhE6Tw47tCT37Y/hwMzoQKBgQD3VFaehwe3PEr1iiLf
olt+Q8UHrx8/gBMjdw0pUBsFl2YoGkxwXJrovDbvgIcXaQOS1nsrbAbYmzicERSf
hBhR2J/FKV7BFlM4w+IXosqG188r8AuZnMDeR6NjCiIGS+QKVkvuHtl2rRLKHe5C
KytOIK5zbBUaiGAlYdAEwAfyGQKBgQDu6YbPqByugxnvdSSMEo/SOho7XtbCNRsI
K02zunfZTC+exhvU3DJjTtZhkM2dJb7pHRsueSp8dFwPxdK0XMF+25m8sDgxe/K8
n71yUX+JR8IEzef/RYfxXXKb/dCsASWTBWjDEoVlnJha66YmC4T8uABqfFtejJZ5
HR6zWNZ2YQKBgDsXcWKKzHMg+p/TkyVvOwDd3DNLyeF4DhqJFSHru6kIVSX7soud
9Hzqiw2J3bzgIDRy/haPxsr1uv6+rfi2rMDRSsrmaXckiFmlo10WTeENqrfKsFrR
Mttorka5YwuyEhfOKnIH+Nj73ONhZ01z1vLhqAx3pEskjiQgTHz2DG/xAoGAc4N3
yhlnXL1Ioe3KsOscnLG5EzGktpvEqSt+00J6Rhc/Aw6YUE/zEO8CWoQP1kZ0yvNm
vA6bizcbeAjW+pvKdpKo/4FYehyK3caCa66Z8n8+gOIppNQyiXH8Qw3ygefAChjY
cVEYLGwNghBj8gspzqMMmG/uIYXqDz8UI/T1JKECgYEAvgjrABeQkWYGDLjzIihg
vZc9xV8FroXKBvvUZv6vDoVjb5nMqeejkxx2t7CjVNh+8VRoz+sUozPXkcfQl5uI
bPGM+c1HLfAdcfy5HDKt8MPPyadgwpOaX0uuBuXUwCaHaDe/k87T/EjqG4DUC37A
KkzPTZ+K1H5xuvpTNTPb9Pg=
-----END PRIVATE KEY-----
)EOF";

// Ops team's ECDSA P-256 PUBLIC key, used ONLY to verify signed config
// updates fetched from Mobius (see config_update.cpp). This is intentionally
// a separate keypair from the mTLS CA above: that CA proves *network
// identity*, this key proves *authorship of a config change*. The matching
// PRIVATE key must never be on this device -- only on the admin/broker VM.
const char *CONFIG_SIGNING_PUBKEY_PEM = R"EOF(
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1mFb0tzeLGRhSfbN4BO+ZXCQdrNq
ipsv1dP8+lta6HwEKz5/b7NuGdPXCm5EmCebV87CF6EOPkFWFPPmSODC1g==
-----END PUBLIC KEY-----
)EOF";

WiFiClientSecure tlsClient;
PubSubClient mqttClient(tlsClient);

// Separate TLS client dedicated to the periodic Mobius config-fetch (M4).
// Using tlsClient for this too would risk disrupting the live MQTT session
// that's already using it -- WiFiClientSecure isn't meant to juggle two
// unrelated connections to two different hosts/ports at once.
WiFiClientSecure configTlsClient;
DeviceConfig deviceConfig;

// ---------- Local indicators ----------
// Green  = system healthy & running (Wi-Fi + broker both validated, no active alarm)
// Red + buzzer = unauthorized access attempt detected (rogue AP / evil twin,
//                or a cert/MITM failure on the broker link) — latches for
//                ALARM_DURATION_MS so a brief event is still visible/audible.
const int GREEN_LED_PIN = 25; // "running" indicator
const int RED_LED_PIN   = 26; // "breach" indicator
const int BUZZER_PIN    = 27; // active buzzer module (HIGH = on)

unsigned long alarmUntil = 0;
const unsigned long ALARM_DURATION_MS = 5000; // how long red+buzzer stay on per event

// ---------- Fail-closed state ----------
bool wifiValidated = false;   // SSID+BSSID matched allow-list
bool brokerValidated = false; // TLS handshake + client-cert auth succeeded

// ---------- Small ring buffer of security events (R-04) ----------
// Published once the broker connection is (re)established.
struct SecurityEvent {
  char type[24];
  unsigned long timestamp;
};
const size_t EVENT_BUF_SIZE = 20;
SecurityEvent eventBuf[EVENT_BUF_SIZE];
size_t eventCount = 0;

uint32_t bssidMismatchCount = 0;
uint32_t certFailureCount = 0;
uint32_t disconnectCount = 0;

void logEvent(const char *type) {
  if (eventCount < EVENT_BUF_SIZE) {
    strncpy(eventBuf[eventCount].type, type, sizeof(eventBuf[eventCount].type) - 1);
    eventBuf[eventCount].timestamp = millis();
    eventCount++;
  }
  Serial.printf("[event] %s at %lu ms\n", type, millis());
}

// Latches the red LED + buzzer on for ALARM_DURATION_MS. Non-blocking —
// just records a deadline; updateIndicators() (called every loop()) does
// the actual pin writes so the rest of the sketch keeps running normally
// (Wi-Fi scans, MQTT reconnects, publishes) while the alarm is "sounding".
void updateIndicators() {
  bool alarmActive = millis() < alarmUntil;
  digitalWrite(RED_LED_PIN, alarmActive ? HIGH : LOW);
  digitalWrite(BUZZER_PIN, alarmActive ? HIGH : LOW);
  // Green only shows "all clear": both checks passed AND no alarm sounding.
  bool healthy = wifiValidated && brokerValidated && !alarmActive;
  digitalWrite(GREEN_LED_PIN, healthy ? HIGH : LOW);
}

void triggerBreachAlarm() {
  alarmUntil = millis() + ALARM_DURATION_MS;
  updateIndicators();
}

// ---------- ESP32 time sync ----------

void waitForTime() {
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  Serial.print("[time] waiting for NTP sync");
  time_t now = time(nullptr);

  while (now < 1700000000) {
    delay(500);
    Serial.print(".");
    now = time(nullptr);
  }
  Serial.println();
  Serial.print("[time] synced: ");
  Serial.print(ctime(&now));
}

// ---------- Wi-Fi allow-list join ----------
bool bssidIsAllowed(const uint8_t *bssid) {
  for (size_t i = 0; i < numAllowedBssids; i++) {
    if (memcmp(bssid, allowedBssids[i], 6) == 0) return true;
  }
  return false;
}

void periodicBssidRevalidate() { 
  int n = WiFi.scanNetworks();
  bool matchedAllowed = false;
  bool matchedDisallowed = false;

  for (int i = 0; i < n; i++) {
    if (WiFi.SSID(i) == WIFI_SSID) {
      uint8_t *bssid = WiFi.BSSID(i);
      if (bssidIsAllowed(bssid)) {
        matchedAllowed = true;
      } else {
        matchedDisallowed = true;
      }
    }
  }

  if (matchedDisallowed) {
    Serial.println(matchedAllowed
      ? "[wifi] live re-scan: rogue BSSID also broadcasting this SSID (possible evil twin nearby)"
      : "[wifi] live re-scan: allow-listed BSSID no longer present, impostor detected (possible AP takeover)");
    bssidMismatchCount++;
    logEvent("bssid_mismatch");
    triggerBreachAlarm();
    if (!matchedAllowed) {
      wifiValidated = false;
      WiFi.disconnect();
    }
  }
}

bool connectWifiWithBssidCheck() {
  wifiValidated = false;
  Serial.println("[wifi] scanning for allow-listed AP...");
  int n = WiFi.scanNetworks();
  int matchIndex = -1;

  for (int i = 0; i < n; i++) {
    if (WiFi.SSID(i) == WIFI_SSID) {
      uint8_t *bssid = WiFi.BSSID(i);
      if (bssidIsAllowed(bssid)) {
        matchIndex = i;
        break;
      } else {
        Serial.println("[wifi] REJECTED: SSID matched but BSSID not allow-listed (possible evil twin)");
        bssidMismatchCount++;
        logEvent("bssid_mismatch");
        triggerBreachAlarm(); // unauthorized AP detected — sound the alarm
      }
    }
  }

  if (matchIndex == -1) {
    Serial.println("[wifi] no allow-listed AP found — refusing to join, staying fail-closed");
    return false;
  }

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD, 0, WiFi.BSSID(matchIndex));
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 15000) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    wifiValidated = true;
    waitForTime(); // re-sync every (re)connect — cheap no-op if already synced,
                    // and guarantees it happens even if Wi-Fi only connects
                    // later (not at boot), before any TLS attempt follows
    return true;
  }
  return false;
}

// ---------- MQTT / TLS connect ----------
void mqttReconnect() {
  while (!mqttClient.connected()) {
    if (WiFi.status() != WL_CONNECTED) {
      // Deauth likely in progress — go back and re-validate Wi-Fi first
      disconnectCount++;
      logEvent("wifi_disconnect");
      if (!connectWifiWithBssidCheck()) {
        delay(3000);
        continue;
      }
    }

    Serial.print("[mqtt] attempting TLS connect + client-cert auth as ");
    Serial.println(DEVICE_ID);

    if (mqttClient.connect(DEVICE_ID)) {
      Serial.println("[mqtt] connected — server cert and client cert both accepted");
      brokerValidated = true;
      // Publish any buffered security events now that the broker connection is up
      for (size_t i = 0; i < eventCount; i++) {
        char payload[96];
        snprintf(payload, sizeof(payload), "{\"type\":\"%s\",\"ts\":%lu}",
                  eventBuf[i].type, eventBuf[i].timestamp);
        mqttClient.publish(TOPIC_EVENTS, payload);
      }
      eventCount = 0;
    } else {
      // Could be a bad/expired/self-signed server cert, or a client
      // cert the broker doesn't recognize; fail closed either way.
      brokerValidated = false;
      certFailureCount++;
      logEvent("cert_or_auth_failure");
      triggerBreachAlarm(); // possible MITM/rogue broker on the TLS link
      Serial.print("[mqtt] REJECTED, rc=");
      Serial.print(mqttClient.state());
      Serial.println(" — not publishing, retrying with back-off");

      char tlsErr[150];
      tlsClient.lastError(tlsErr, sizeof(tlsErr));
      Serial.print("[tls] last error: ");
      Serial.println(tlsErr);

      delay(3000);
    }
  }
}

void publishTelemetry() {
  if (!wifiValidated || !brokerValidated) {
    // Fail-closed: never publish unless both checks passed
    return;
  }

  float simTemp = 24.0 + (float)(esp_random() % 400) / 100.0;
  float simHumidity = 50.0 + (float)(esp_random() % 2000) / 100.0;

  char payload[320];
  snprintf(payload, sizeof(payload),
           "{\"device_id\":\"%s\",\"ts\":%lu,\"firmware_version\":\"%s\","
           "\"rssi\":%d,\"bssid_check_result\":\"pass\",\"cert_check_result\":\"pass\","
           "\"temp_c\":%.2f,\"humidity_pct\":%.2f,"
           "\"bssid_mismatch_count\":%lu,\"cert_failure_count\":%lu,\"disconnect_count\":%lu}",
           DEVICE_ID, (unsigned long)millis(), FIRMWARE_VERSION, WiFi.RSSI(),
           simTemp, simHumidity, bssidMismatchCount, certFailureCount, disconnectCount);

  bool ok = mqttClient.publish(TOPIC_TELEMETRY, payload);
  Serial.print("[mqtt] publish ");
  Serial.print(payload);
  Serial.print(" : ");
  Serial.println(ok ? "ok" : "FAILED");
}

// ---------- M4: apply a verified, anti-rollback-checked config ----------
// Called only after config_update.cpp has already confirmed the signature
// is valid AND the version is newer than whatever's persisted -- by the
// time this runs, cfg is trusted. This function's only job is to translate
// trusted config fields into the device's actual runtime behavior.
bool parseBssidString(const String &s, uint8_t out[6]) {
  int b[6];
  if (sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
    return false;
  }
  for (int i = 0; i < 6; i++) out[i] = (uint8_t)b[i];
  return true;
}

unsigned long publishIntervalMs = 10000; // was a const; now adjustable via signed config

void applyConfigToRuntime(const DeviceConfig &cfg) {
  if (cfg.allowed_bssid.length() > 0) {
    uint8_t parsed[6];
    if (parseBssidString(cfg.allowed_bssid, parsed)) {
      memcpy(allowedBssids[0], parsed, 6);
      numAllowedBssids = 1; // a signed config fully replaces the allow-list for now
      Serial.printf("[config] allow-listed BSSID updated to %s\n", cfg.allowed_bssid.c_str());
    } else {
      Serial.printf("[config] WARNING: allowed_bssid '%s' didn't parse as AA:BB:CC:DD:EE:FF -- ignored\n",
                    cfg.allowed_bssid.c_str());
    }
  }
  if (cfg.sample_rate_sec > 0) {
    publishIntervalMs = (unsigned long)cfg.sample_rate_sec * 1000UL;
    Serial.printf("[config] telemetry publish interval updated to %lu ms\n", publishIntervalMs);
  }
}

void setup() {
  Serial.begin(115200);
  delay(500);
  pinMode(GREEN_LED_PIN, OUTPUT);
  pinMode(RED_LED_PIN, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(GREEN_LED_PIN, LOW);
  digitalWrite(RED_LED_PIN, LOW);
  digitalWrite(BUZZER_PIN, LOW);

  snprintf(TOPIC_TELEMETRY, sizeof(TOPIC_TELEMETRY), "devices/%s/telemetry", DEVICE_ID);
  snprintf(TOPIC_EVENTS, sizeof(TOPIC_EVENTS), "devices/%s/events", DEVICE_ID);

  // M4: load whatever config survived the last reboot (or safe compiled-in
  // defaults if this device has never accepted one) and apply it immediately,
  // before anything else tries to use the BSSID allow-list or publish timing.
  configUpdate_loadPersisted(deviceConfig);
  if (deviceConfig.version > 0) {
    applyConfigToRuntime(deviceConfig);
  }

  if (!connectWifiWithBssidCheck()) {
    Serial.println("[wifi] staying fail-closed — will keep retrying in loop()");
  } else {
    Serial.print("[wifi] connected, IP: ");
    Serial.println(WiFi.localIP());
  }

  tlsClient.setCACert(CA_CERT);                       // R-02: validate broker's server cert
  tlsClient.setCertificate(CLIENT_CERT);              // M1/M2: present own client cert
  tlsClient.setPrivateKey(CLIENT_KEY);
  mqttClient.setServer(MQTT_BROKER_HOST, MQTT_BROKER_PORT);
  mqttClient.setBufferSize(512); // enough for telemetry JSON payloads

  // M4: the dedicated config-fetch TLS client gets the same CA/client
  // identity -- it's the same device talking to the same CSE, just over
  // HTTPS to Mobius's port instead of MQTTS to the broker's port.
  configTlsClient.setCACert(CA_CERT);
  configTlsClient.setCertificate(CLIENT_CERT);
  configTlsClient.setPrivateKey(CLIENT_KEY);
}

unsigned long lastPublish = 0;
const unsigned long BSSID_RECHECK_INTERVAL_MS = 5000;
unsigned long lastBssidCheck = 0;
unsigned long lastConfigCheck = 0;
const unsigned long CONFIG_CHECK_INTERVAL_MS = 30000; // check for a new signed config every 30s

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    connectWifiWithBssidCheck();
  }
  if (!mqttClient.connected()) {
    mqttReconnect();
  }
  mqttClient.loop();

  updateIndicators();

  if (wifiValidated && millis() - lastBssidCheck > BSSID_RECHECK_INTERVAL_MS) {
    lastBssidCheck = millis();
    periodicBssidRevalidate();
  }

  if (millis() - lastPublish > publishIntervalMs) {
    lastPublish = millis();
    publishTelemetry();
  }

  if (wifiValidated && brokerValidated && millis() - lastConfigCheck > CONFIG_CHECK_INTERVAL_MS) {
    lastConfigCheck = millis();
    bool applied = configUpdate_checkAndApply(configTlsClient, MQTT_BROKER_HOST, MOBIUS_CSE_PORT,
                                               MOBIUS_CSE_ROOT, DEVICE_ID, MOBIUS_ORIGIN, deviceConfig);
    if (applied) {
      applyConfigToRuntime(deviceConfig);
      logEvent("config_updated");
    }
  }
}