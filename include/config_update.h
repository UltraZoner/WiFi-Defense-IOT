// config_update.h -- M4: signed configuration updates with anti-rollback, for ESP32.
//
// Verifies an ECDSA P-256 signature over a config fetched from Mobius, and
// enforces a monotonic version counter persisted in NVS (flash) so a
// validly-signed but OLD config can never be replayed to downgrade the
// device, even across reboots. This mirrors sign_config.py / apply_config.py
// exactly: same envelope, same "<version>|<data_json>" byte layout that gets
// hashed and verified, same reject-on-replay logic.
//
// Dependencies (install via Library Manager):
//   - ArduinoJson (for parsing the envelope fields only -- NOT for
//     re-serializing config data, see the .cpp file's comment on why)
//   - Preferences.h (bundled with the ESP32 Arduino core)
//   - mbedtls/pk.h, mbedtls/md.h (bundled with the ESP32 Arduino core)
//
// Integration: this module does NOT open its own TLS connection. Pass it
// your project's existing, already-configured WiFiClientSecure (the same
// one used for mTLS to Mobius elsewhere in main.cpp) so it reuses your
// existing CA/cert/key setup rather than duplicating it.

#pragma once
#include <Arduino.h>
#include <WiFiClientSecure.h>

struct DeviceConfig {
    String allowed_bssid;      // example field -- extend to match your real config schema
    uint32_t sample_rate_sec;
    uint32_t version;          // 0 = no config ever applied (firmware defaults in effect)
};

// Call once at boot. Loads the last-applied version + config from NVS, or
// leaves outConfig.version == 0 and outConfig fields at your compiled-in
// defaults if no config has ever been accepted.
void configUpdate_loadPersisted(DeviceConfig &outConfig);

// Embed the ops team's ECDSA P-256 PUBLIC key here (PEM text). Generate the
// matching private key on the Kali/broker VM, NEVER on the device:
//   openssl ecparam -name prime256v1 -genkey -noout -out config_signing.key
//   openssl ec -in config_signing.key -pubout -out config_signing.pub
// Then paste the contents of config_signing.pub below.
extern const char *CONFIG_SIGNING_PUBKEY_PEM;

// Fetches the latest signed config contentInstance from
//   https://<broker>/<cseRoot>/<deviceId>/config/la
// over the given (already mTLS-configured) client, verifies its signature,
// enforces anti-rollback against the persisted version, and -- only if both
// checks pass -- updates outConfig and persists the new version to NVS.
//
// Returns true only when a genuinely NEW, validly-signed config was applied
// this call. Returns false on any rejection (network error, bad signature,
// rollback attempt, malformed envelope) -- outConfig is left untouched, and
// the specific reason is printed to Serial for the event log / writeup.
bool configUpdate_checkAndApply(WiFiClientSecure &mobiusClient,
                                 const char *brokerHost, uint16_t brokerPort,
                                 const char *cseRoot, const char *deviceId,
                                 const char *originHeader,
                                 DeviceConfig &outConfig);
