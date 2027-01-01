// config_update.cpp -- M4 implementation. See config_update.h for the
// integration contract and sign_config.py for the matching host-side signer.
//
// IMPORTANT DESIGN NOTE (read before changing the JSON handling):
// We verify the signature over the LITERAL "data_json" string exactly as
// received -- we never re-serialize the config object back into JSON on
// this device. ArduinoJson (and every embedded JSON library) does not
// guarantee byte-identical re-encoding to Python's json.dumps (key order,
// spacing, number formatting can all differ). If we re-encoded before
// hashing, a perfectly legitimate, correctly-signed update could fail
// verification for a reason that has nothing to do with security -- or
// worse, two different encodings of the same semantic content could hash
// differently and someone could end up trusting serialization behavior
// instead of a cryptographic signature. Keeping data_json as a string and
// hashing those exact bytes avoids that whole class of bugs.

#include "config_update.h"
#include <ArduinoJson.h>
#include <Preferences.h>
#include <HTTPClient.h>
#include <mbedtls/pk.h>
#include <mbedtls/md.h>
#include <mbedtls/base64.h>

static const char *NVS_NAMESPACE = "cfgupd";
static const char *NVS_KEY_VERSION = "ver";
static const char *NVS_KEY_BSSID = "bssid";
static const char *NVS_KEY_RATE = "rate";

void configUpdate_loadPersisted(DeviceConfig &outConfig) {
    Preferences prefs;
    prefs.begin(NVS_NAMESPACE, /*readOnly=*/true);
    outConfig.version = prefs.getUInt(NVS_KEY_VERSION, 0);
    outConfig.allowed_bssid = prefs.getString(NVS_KEY_BSSID, "");
    outConfig.sample_rate_sec = prefs.getUInt(NVS_KEY_RATE, 0);
    prefs.end();
    Serial.printf("[config] loaded persisted config: version=%lu\n", outConfig.version);
}

static void persistConfig(const DeviceConfig &cfg) {
    Preferences prefs;
    prefs.begin(NVS_NAMESPACE, /*readOnly=*/false);
    prefs.putUInt(NVS_KEY_VERSION, cfg.version);
    prefs.putString(NVS_KEY_BSSID, cfg.allowed_bssid);
    prefs.putUInt(NVS_KEY_RATE, cfg.sample_rate_sec);
    prefs.end();
}

// Verifies an ECDSA-P256/SHA256 signature (DER-encoded, as produced by
// `openssl dgst -sha256 -sign`) over `payload` using the embedded public key.
static bool verifyEcdsaSignature(const uint8_t *payload, size_t payloadLen,
                                  const uint8_t *sigDer, size_t sigLen) {
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);

    int ret = mbedtls_pk_parse_public_key(
        &pk,
        reinterpret_cast<const unsigned char *>(CONFIG_SIGNING_PUBKEY_PEM),
        strlen(CONFIG_SIGNING_PUBKEY_PEM) + 1);
    if (ret != 0) {
        Serial.printf("[config] ERROR: failed to parse embedded public key (mbedtls -0x%04x)\n", -ret);
        mbedtls_pk_free(&pk);
        return false;
    }

    uint8_t hash[32];
    ret = mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), payload, payloadLen, hash);
    if (ret != 0) {
        Serial.println("[config] ERROR: SHA-256 hashing failed");
        mbedtls_pk_free(&pk);
        return false;
    }

    ret = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sigDer, sigLen);
    mbedtls_pk_free(&pk);

    if (ret != 0) {
        // This branch fires for BOTH tampered content and a wrong/garbage
        // signature -- which is exactly the behavior we want: no detail
        // beyond "invalid" is given to anything that isn't holding the key.
        Serial.printf("[config] signature verification FAILED (mbedtls -0x%04x)\n", -ret);
        return false;
    }
    return true;
}

bool configUpdate_checkAndApply(WiFiClientSecure &mobiusClient,
                                 const char *brokerHost, uint16_t brokerPort,
                                 const char *cseRoot, const char *deviceId,
                                 const char *originHeader,
                                 DeviceConfig &outConfig) {
    HTTPClient http;
    String url = String("https://") + brokerHost + ":" + brokerPort + "/" +
                 cseRoot + "/" + deviceId + "/config/la";

    if (!http.begin(mobiusClient, url)) {
        Serial.println("[config] ERROR: http.begin() failed");
        return false;
    }
    http.addHeader("X-M2M-Origin", originHeader);
    http.addHeader("X-M2M-RI", String("cfgchk-") + millis());
    http.addHeader("X-M2M-RVI", "3");
    http.addHeader("Accept", "application/json");

    int status = http.GET();
    if (status != 200) {
        Serial.printf("[config] fetch failed, HTTP %d (no config container yet, ACP denial, or network issue)\n", status);
        http.end();
        return false;
    }
    String body = http.getString();
    http.end();

    // Mobius wraps the contentInstance as {"m2m:cin": {... "con": <envelope> ...}}.
    // IMPORTANT: "con" can come back EITHER as a JSON object OR as a JSON string
    // containing the same content -- observed in practice, Mobius auto-detects
    // that the string value we sent (push_config.py's con_str) parses as valid
    // JSON and stores/returns it as a nested object rather than an opaque string.
    // We handle both shapes rather than assume one, since this is Mobius's own
    // behavior and not something this firmware controls.
    StaticJsonDocument<2048> outer;
    DeserializationError err = deserializeJson(outer, body);
    if (err) {
        Serial.printf("[config] ERROR: could not parse Mobius response: %s\n", err.c_str());
        return false;
    }
    JsonVariantConst cinWrapper = outer.as<JsonObjectConst>().begin()->value();
    JsonVariantConst conField = cinWrapper["con"];

    if (conField.isNull()) {
        Serial.println("[config] ERROR: response had no 'con' field. Raw body was:");
        Serial.println(body);
        return false;
    }

    // A second, separate document to hold the envelope ONLY in the string-con
    // case (where we must re-parse); kept alive for the rest of this function
    // so dataJson/sigB64 below remain valid pointers into it either way.
    StaticJsonDocument<1024> envelopeDoc;
    JsonVariantConst envelope;

    if (conField.is<JsonObjectConst>()) {
        // con came back as a real object -- use it directly, no re-parsing needed.
        envelope = conField;
    } else if (conField.is<const char *>()) {
        // con came back as a string -- it IS the envelope JSON, parse it.
        err = deserializeJson(envelopeDoc, conField.as<const char *>());
        if (err) {
            Serial.printf("[config] ERROR: could not parse config envelope string: %s\n", err.c_str());
            return false;
        }
        envelope = envelopeDoc.as<JsonVariantConst>();
    } else {
        Serial.println("[config] ERROR: 'con' was neither an object nor a string. Raw body was:");
        Serial.println(body);
        return false;
    }

    if (!envelope.containsKey("version") || !envelope.containsKey("data_json") ||
        !envelope.containsKey("sig_b64")) {
        Serial.println("[config] REJECTED: malformed envelope (missing version/data_json/sig_b64)");
        return false;
    }

    uint32_t version = envelope["version"].as<uint32_t>();
    const char *dataJson = envelope["data_json"];       // kept as a literal string -- see file header note
    const char *sigB64 = envelope["sig_b64"];

    // Build the exact "<version>|<data_json>" byte sequence sign_config.py signed.
    String payloadStr = String(version) + "|" + dataJson;

    // base64-decode the DER signature.
    size_t sigDerCap = (strlen(sigB64) * 3) / 4 + 4;
    uint8_t *sigDer = (uint8_t *)malloc(sigDerCap);
    size_t sigDerLen = 0;
    int b64rc = mbedtls_base64_decode(sigDer, sigDerCap, &sigDerLen,
                                       reinterpret_cast<const unsigned char *>(sigB64), strlen(sigB64));
    if (b64rc != 0) {
        Serial.println("[config] REJECTED: signature is not valid base64");
        free(sigDer);
        return false;
    }

    bool sigOk = verifyEcdsaSignature(
        reinterpret_cast<const uint8_t *>(payloadStr.c_str()), payloadStr.length(),
        sigDer, sigDerLen);
    free(sigDer);

    if (!sigOk) {
        Serial.printf("[config] REJECTED v%lu: invalid signature -- tampered content or wrong/missing key. "
                      "Keeping current config (v%lu).\n", version, outConfig.version);
        return false;
    }

    // Anti-rollback: reject even a validly-signed update if it isn't newer
    // than what's already persisted. This is the actual "rollback
    // protection" the control asks for -- it stops an attacker from
    // replaying an old, legitimately-signed config to undo a fix, even
    // though that old config's signature is perfectly valid on its own.
    if (version <= outConfig.version) {
        Serial.printf("[config] REJECTED v%lu: signature valid, but version <= current (v%lu) "
                      "-- rollback/replay attempt. Keeping current config.\n", version, outConfig.version);
        return false;
    }

    // Both checks passed -- parse the (now-trusted) data_json for real and apply it.
    StaticJsonDocument<512> data;
    err = deserializeJson(data, dataJson);
    if (err) {
        Serial.printf("[config] REJECTED v%lu: signature/version OK but data_json itself doesn't parse: %s\n",
                      version, err.c_str());
        return false;
    }

    outConfig.allowed_bssid = data["allowed_bssid"] | outConfig.allowed_bssid.c_str();
    outConfig.sample_rate_sec = data["sample_rate_sec"] | outConfig.sample_rate_sec;
    outConfig.version = version;
    persistConfig(outConfig);

    Serial.printf("[config] ACCEPTED v%lu -- config applied and persisted to NVS.\n", version);
    return true;
}
