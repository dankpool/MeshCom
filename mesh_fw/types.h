#pragma once
#include <Arduino.h>
#include "config.h"

// ─── peer record ─────────────────────────────────────────────────────────────
struct Peer {
    char    addr[ADDR_LEN + 1];
    char    name[NAME_LEN + 1];
    uint8_t aes_key[AES_KEY_BYTES];
    uint8_t key_state;                  // KEY_NONE / KEY_TRUSTED
    uint32_t seen_ids[MESH_SEEN_SLOTS]; // ring buf of seen FROM+TS hashes
    uint8_t  seen_head;                 // next write pos
    uint32_t last_seen;                 // RTC epoch of last packet from them
};

// ─── wire packet ─────────────────────────────────────────────────────────────
// header is always plaintext so relays can route
// total header = 16 bytes flat
struct PacketHeader {
    char     to[ADDR_LEN + 1];
    char     from[ADDR_LEN + 1];
    uint8_t  ttl;
    uint8_t  type;
    uint32_t timestamp;                 // RTC epoch — also used for dedup
    uint8_t  payload_len;               // length of the encrypted blob
    uint8_t  hdr_crc;                   // XOR CRC over all header bytes
};

// what we actually send over serial to the E5 Mini
struct Packet {
    PacketHeader hdr;
    uint8_t  iv[AES_IV_BYTES];          // random IV prepended to payload
    uint8_t  payload[PAYLOAD_MAX + AES_BLOCK]; // encrypted, padded
    uint16_t payload_crc;               // CRC-16 over encrypted bytes
};

// ─── result type — no exceptions on embedded ─────────────────────────────────
enum Result {
    RES_OK = 0,
    RES_ERR_NO_PEER,
    RES_ERR_NO_KEY,
    RES_ERR_ENCRYPT,
    RES_ERR_DECRYPT,
    RES_ERR_CRC,
    RES_ERR_STALE,
    RES_ERR_SEEN,
    RES_ERR_TX,
    RES_ERR_PARSE,
    RES_ERR_NVS,
    RES_ERR_BUF,
};

const char* result_str(Result r);
