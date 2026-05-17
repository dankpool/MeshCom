#include <HardwareSerial.h>
#include <string.h>
#include "lora.h"
#include "crypto.h"
#include "config.h"

static HardwareSerial _lora(2);

// ─── hex utils ────────────────────────────────────────────────────────────────

static void _bytes_to_hex(const uint8_t* src, size_t len, char* dst) {
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        dst[i * 2]     = hex[src[i] >> 4];
        dst[i * 2 + 1] = hex[src[i] & 0x0F];
    }
    dst[len * 2] = '\0';
}

static int8_t _nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static bool _hex_to_bytes(const char* src, size_t hex_len, uint8_t* dst) {
    if (hex_len % 2 != 0) return false;
    for (size_t i = 0; i < hex_len; i += 2) {
        int8_t hi = _nibble(src[i]);
        int8_t lo = _nibble(src[i + 1]);
        if (hi < 0 || lo < 0) return false;
        dst[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

// ─── packet serialise / deserialise ──────────────────────────────────────────

// wire format (binary):
//  [to:4][from:4][ttl:1][type:1][ts:4][plen:1][hdr_crc:1] = 16 bytes
//  [iv:16]
//  [payload:plen]
//  [payload_crc:2]

static size_t _pack(const Packet* pkt, uint8_t* buf, size_t buf_len) {
    size_t total = 16 + AES_IV_BYTES + pkt->hdr.payload_len + 2;
    if (total > buf_len) return 0;

    uint8_t* p = buf;
    memcpy(p, pkt->hdr.to,   ADDR_LEN); p += ADDR_LEN;
    memcpy(p, pkt->hdr.from, ADDR_LEN); p += ADDR_LEN;
    *p++ = pkt->hdr.ttl;
    *p++ = pkt->hdr.type;
    *p++ = (pkt->hdr.timestamp >> 24) & 0xFF;
    *p++ = (pkt->hdr.timestamp >> 16) & 0xFF;
    *p++ = (pkt->hdr.timestamp >>  8) & 0xFF;
    *p++ = (pkt->hdr.timestamp      ) & 0xFF;
    *p++ = pkt->hdr.payload_len;
    *p++ = pkt->hdr.hdr_crc;
    memcpy(p, pkt->iv, AES_IV_BYTES);       p += AES_IV_BYTES;
    memcpy(p, pkt->payload, pkt->hdr.payload_len); p += pkt->hdr.payload_len;
    *p++ = (pkt->payload_crc >> 8) & 0xFF;
    *p++ = (pkt->payload_crc     ) & 0xFF;

    return total;
}

static bool _unpack(const uint8_t* buf, size_t len, Packet* pkt) {
    if (len < 16 + AES_IV_BYTES + 2) return false;

    const uint8_t* p = buf;
    memcpy(pkt->hdr.to,   p, ADDR_LEN); pkt->hdr.to[ADDR_LEN]   = '\0'; p += ADDR_LEN;
    memcpy(pkt->hdr.from, p, ADDR_LEN); pkt->hdr.from[ADDR_LEN] = '\0'; p += ADDR_LEN;
    pkt->hdr.ttl         = *p++;
    pkt->hdr.type        = *p++;
    pkt->hdr.timestamp   = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
                         | ((uint32_t)p[2] <<  8) |  (uint32_t)p[3];
    p += 4;
    pkt->hdr.payload_len = *p++;
    pkt->hdr.hdr_crc     = *p++;

    if (len < 16 + AES_IV_BYTES + pkt->hdr.payload_len + 2) return false;
    if (pkt->hdr.payload_len > sizeof(pkt->payload))         return false;

    memcpy(pkt->iv,      p, AES_IV_BYTES);            p += AES_IV_BYTES;
    memcpy(pkt->payload, p, pkt->hdr.payload_len);    p += pkt->hdr.payload_len;
    pkt->payload_crc = ((uint16_t)p[0] << 8) | p[1];

    return true;
}

// compute header CRC over the first 15 bytes (everything except hdr_crc itself)
static uint8_t _header_crc(const Packet* pkt) {
    uint8_t buf[15];
    uint8_t* p = buf;
    memcpy(p, pkt->hdr.to,   ADDR_LEN); p += ADDR_LEN;
    memcpy(p, pkt->hdr.from, ADDR_LEN); p += ADDR_LEN;
    *p++ = pkt->hdr.ttl;
    *p++ = pkt->hdr.type;
    *p++ = (pkt->hdr.timestamp >> 24) & 0xFF;
    *p++ = (pkt->hdr.timestamp >> 16) & 0xFF;
    *p++ = (pkt->hdr.timestamp >>  8) & 0xFF;
    *p++ = (pkt->hdr.timestamp      ) & 0xFF;
    *p++ = pkt->hdr.payload_len;
    return crc8_xor(buf, sizeof(buf));
}

// ─── AT command helpers ───────────────────────────────────────────────────────

bool lora_at(const char* cmd, const char* expect, uint32_t timeout_ms) {
    while (_lora.available()) _lora.read(); // flush

    _lora.println(cmd);
    Serial.printf("[at] >> %s\n", cmd);

    uint32_t t = millis();
    String   line;

    while (millis() - t < timeout_ms) {
        if (_lora.available()) {
            char c = _lora.read();
            if (c == '\n') {
                line.trim();
                if (line.length()) {
                    Serial.printf("[at] << %s\n", line.c_str());
                    if (expect && line.indexOf(expect) >= 0) return true;
                }
                line = "";
            } else {
                line += c;
            }
        }
        delay(1);
    }
    return expect == nullptr; // if no expect string, timeout is fine
}

// ─── init ─────────────────────────────────────────────────────────────────────

bool lora_init() {
    _lora.begin(LORA_BAUD, SERIAL_8N1, LORA_RX_PIN, LORA_TX_PIN);
    delay(500);

    if (!lora_at("AT", "+AT: OK", 2000)) {
        Serial.println("[lora] no response to AT");
        return false;
    }

    lora_at("AT+RESET", "+RESET: OK", 3000);
    delay(1500);
    lora_at("AT", "+AT: OK", 2000);
    lora_at("AT+MODE=TEST", "+MODE: TEST", 2000);

    char cfg[96];
    snprintf(cfg, sizeof(cfg),
             "AT+TEST=RFCFG,%s,%s,%s,%s,%s,%s,ON,OFF,OFF",
             RF_FREQ, RF_SF, RF_BW, RF_CR, RF_PREAMBLE, RF_POWER);
    lora_at(cfg, "+TEST: RFCFG", 2000);

    // start listening
    lora_at("AT+TEST=RXLRPKT", nullptr, 1000);

    Serial.println("[lora] ready");
    return true;
}

// ─── send ─────────────────────────────────────────────────────────────────────

Result lora_send(const Packet* pkt) {
    uint8_t wire[300];
    size_t  wire_len = _pack(pkt, wire, sizeof(wire));
    if (wire_len == 0) return RES_ERR_BUF;

    // hex-encode
    size_t hex_len = wire_len * 2;
    char   hex[601];
    _bytes_to_hex(wire, wire_len, hex);

    char cmd[620];
    snprintf(cmd, sizeof(cmd), "AT+TEST=TXLRPKT,\"%s\"", hex);

    while (_lora.available()) _lora.read();
    _lora.println(cmd);

    // wait for TX DONE — up to 5 s
    uint32_t t = millis();
    String   line;
    while (millis() - t < LORA_AT_TIMEOUT_MS) {
        if (_lora.available()) {
            char c = _lora.read();
            if (c == '\n') {
                line.trim();
                if (line.indexOf("+TEST: TX DONE") >= 0) {
                    lora_at("AT+TEST=RXLRPKT", nullptr, 500);
                    return RES_OK;
                }
                if (line.indexOf("ERROR") >= 0) {
                    Serial.printf("[lora] TX error: %s\n", line.c_str());
                    lora_at("AT+TEST=RXLRPKT", nullptr, 500);
                    return RES_ERR_TX;
                }
                line = "";
            } else {
                line += c;
            }
        }
        delay(5);
    }

    Serial.println("[lora] TX timeout — no TX DONE");
    lora_at("AT+TEST=RXLRPKT", nullptr, 500);
    return RES_ERR_TX;
}

// ─── rx poll — call every loop() ─────────────────────────────────────────────

static String _rx_buf;

bool lora_poll(Packet* pkt) {
    while (_lora.available()) {
        char c = _lora.read();
        if (c == '\n') {
            _rx_buf.trim();
            String line = _rx_buf;
            _rx_buf = "";

            // only care about RX data lines
            if (line.indexOf("+TEST: RX ") < 0) {
                // re-arm if we got a timeout
                if (line.indexOf("TIMEOUT") >= 0) {
                    _lora.println("AT+TEST=RXLRPKT");
                }
                continue;
            }

            int q1 = line.indexOf('"');
            int q2 = line.indexOf('"', q1 + 1);
            if (q1 < 0 || q2 < 0 || q2 - q1 < 2) continue;

            String hex = line.substring(q1 + 1, q2);
            size_t hex_len = hex.length();
            if (hex_len % 2 != 0 || hex_len == 0) continue;

            size_t  bin_len = hex_len / 2;
            uint8_t bin[300];
            if (!_hex_to_bytes(hex.c_str(), hex_len, bin)) continue;

            if (!_unpack(bin, bin_len, pkt)) {
                Serial.println("[lora] unpack failed");
                continue;
            }

            return true;
        } else {
            _rx_buf += c;
        }
    }
    return false;
}

void lora_rx_restart() {
    while (_lora.available()) _lora.read();
    _rx_buf = "";
    _lora.println("AT+TEST=RXLRPKT");
}
