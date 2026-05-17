#include <string.h>
#include "mesh.h"
#include "lora.h"
#include "crypto.h"
#include "peers.h"
#include "config.h"

// stats
static uint32_t _tx      = 0;
static uint32_t _rx      = 0;
static uint32_t _relayed = 0;
static uint32_t _dropped = 0;

// my node identity — set at boot by main sketch
extern char g_my_addr[ADDR_LEN + 1];
extern uint32_t rtc_now(); // provided by main

// ─── internal ─────────────────────────────────────────────────────────────────

static uint8_t _header_crc_compute(const PacketHeader* h) {
    uint8_t buf[15];
    uint8_t* p = buf;
    memcpy(p, h->to,   ADDR_LEN); p += ADDR_LEN;
    memcpy(p, h->from, ADDR_LEN); p += ADDR_LEN;
    *p++ = h->ttl;
    *p++ = h->type;
    *p++ = (h->timestamp >> 24) & 0xFF;
    *p++ = (h->timestamp >> 16) & 0xFF;
    *p++ = (h->timestamp >>  8) & 0xFF;
    *p++ = (h->timestamp      ) & 0xFF;
    *p++ = h->payload_len;
    return crc8_xor(buf, sizeof(buf));
}

static bool _validate(const Packet* pkt) {
    // header CRC
    uint8_t expected = _header_crc_compute(&pkt->hdr);
    if (expected != pkt->hdr.hdr_crc) {
        Serial.printf("[mesh] hdr CRC fail from %s\n", pkt->hdr.from);
        return false;
    }

    // payload CRC
    uint16_t pcrc = crc16(pkt->payload, pkt->hdr.payload_len);
    if (pcrc != pkt->payload_crc) {
        Serial.printf("[mesh] payload CRC fail from %s\n", pkt->hdr.from);
        return false;
    }

    return true;
}

static void _deliver(const Packet* pkt) {
    // look up sender's key
    Peer* peer = peer_get(pkt->hdr.from);
    if (!peer) {
        Serial.printf("[mesh] msg from unknown sender %s — ignored\n", pkt->hdr.from);
        return;
    }
    if (peer->key_state != KEY_TRUSTED) {
        Serial.printf("[mesh] msg from %s but no trusted key\n", pkt->hdr.from);
        return;
    }

    uint8_t plain[PAYLOAD_MAX + AES_BLOCK];
    int plain_len = crypto_decrypt(peer->aes_key,
                                   pkt->iv,
                                   pkt->payload, pkt->hdr.payload_len,
                                   plain);
    if (plain_len < 0) {
        Serial.printf("[mesh] decrypt failed for msg from %s\n", pkt->hdr.from);
        return;
    }

    plain[plain_len] = '\0';

    // pretty-print to serial CLI
    Serial.printf("\n[%s] %s: %s\n> ", pkt->hdr.from, peer->name, (char*)plain);
}

static void _relay(Packet* pkt) {
    pkt->hdr.ttl--;
    // recompute hdr CRC after TTL change
    pkt->hdr.hdr_crc = _header_crc_compute(&pkt->hdr);

    // small random backoff so multiple relays don't collide
    delay(random(50, 250));

    Result r = lora_send(pkt);
    if (r == RES_OK) {
        _relayed++;
        Serial.printf("[mesh] relayed pkt from %s to %s (ttl=%d)\n",
                      pkt->hdr.from, pkt->hdr.to, pkt->hdr.ttl);
    } else {
        Serial.printf("[mesh] relay TX failed: %s\n", result_str(r));
    }
}

// ─── public ───────────────────────────────────────────────────────────────────

void mesh_rx(Packet* pkt) {
    _rx++;

    // basic sanity
    if (!_validate(pkt)) { _dropped++; return; }

    // stale check
    uint32_t now = rtc_now();
    if (now > pkt->hdr.timestamp && (now - pkt->hdr.timestamp) > MESH_STALE_SEC) {
        Serial.printf("[mesh] stale pkt from %s (%lu sec old)\n",
                      pkt->hdr.from, now - pkt->hdr.timestamp);
        _dropped++;
        return;
    }

    // duplicate check
    if (peer_already_seen(pkt->hdr.from, pkt->hdr.timestamp)) {
        // silent drop — duplicates are normal in mesh
        _dropped++;
        return;
    }

    bool for_me = (strncmp(pkt->hdr.to, g_my_addr, ADDR_LEN) == 0);

    if (for_me) {
        if (pkt->hdr.type == PKT_MSG) {
            _deliver(pkt);
        } else if (pkt->hdr.type == PKT_PING) {
            Serial.printf("[mesh] ping from %s\n", pkt->hdr.from);
            // send pong back
            mesh_ping(pkt->hdr.from); // reuse ping for pong — type is symmetric for now
        } else if (pkt->hdr.type == PKT_PONG) {
            Serial.printf("[mesh] pong from %s\n", pkt->hdr.from);
        }
    } else {
        // not for us — relay if TTL allows
        if (pkt->hdr.ttl <= 1) {
            Serial.printf("[mesh] TTL expired, dropping pkt for %s\n", pkt->hdr.to);
            _dropped++;
            return;
        }
        _relay(pkt);
    }
}

Result mesh_send(const char* to_addr, const char* text) {
    Peer* peer = peer_get(to_addr);
    if (!peer)                          return RES_ERR_NO_PEER;
    if (peer->key_state != KEY_TRUSTED) return RES_ERR_NO_KEY;

    size_t text_len = strlen(text);
    if (text_len == 0 || text_len > PAYLOAD_MAX) return RES_ERR_BUF;

    Packet pkt;
    memset(&pkt, 0, sizeof(pkt));

    strncpy(pkt.hdr.to,   to_addr,    ADDR_LEN);
    strncpy(pkt.hdr.from, g_my_addr,  ADDR_LEN);
    pkt.hdr.ttl       = MESH_TTL_DEFAULT;
    pkt.hdr.type      = PKT_MSG;
    pkt.hdr.timestamp = rtc_now();

    int enc_len = crypto_encrypt(peer->aes_key,
                                 (const uint8_t*)text, text_len,
                                 pkt.payload, pkt.iv);
    if (enc_len < 0) return RES_ERR_ENCRYPT;

    pkt.hdr.payload_len = (uint8_t)enc_len;
    pkt.payload_crc     = crc16(pkt.payload, enc_len);
    pkt.hdr.hdr_crc     = _header_crc_compute(&pkt.hdr);

    Result r = lora_send(&pkt);
    if (r == RES_OK) {
        _tx++;
        Serial.printf("[mesh] sent to %s (%zu bytes plaintext)\n", to_addr, text_len);
    }
    return r;
}

Result mesh_ping(const char* to_addr) {
    Packet pkt;
    memset(&pkt, 0, sizeof(pkt));

    strncpy(pkt.hdr.to,   to_addr,   ADDR_LEN);
    strncpy(pkt.hdr.from, g_my_addr, ADDR_LEN);
    pkt.hdr.ttl       = MESH_TTL_DEFAULT;
    pkt.hdr.type      = PKT_PING;
    pkt.hdr.timestamp = rtc_now();
    pkt.hdr.payload_len = 0;
    pkt.payload_crc     = 0;
    pkt.hdr.hdr_crc     = _header_crc_compute(&pkt.hdr);

    Result r = lora_send(&pkt);
    if (r == RES_OK) _tx++;
    return r;
}

uint32_t mesh_stat_tx()      { return _tx;      }
uint32_t mesh_stat_rx()      { return _rx;      }
uint32_t mesh_stat_relayed() { return _relayed; }
uint32_t mesh_stat_dropped() { return _dropped; }
