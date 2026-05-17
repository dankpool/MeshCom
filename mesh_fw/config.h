#pragma once

// ─── hardware ────────────────────────────────────────────────────────────────
#define LORA_RX_PIN         16
#define LORA_TX_PIN         17
#define LORA_BAUD           9600
#define LED_PIN             2

// ─── lora rf ─────────────────────────────────────────────────────────────────
#define RF_FREQ             "865.0"
#define RF_SF               "SF9"
#define RF_BW               "125"
#define RF_CR               "8"
#define RF_PREAMBLE         "8"
#define RF_POWER            "14"        // dBm — stay within India ISM limits

// ─── mesh ────────────────────────────────────────────────────────────────────
#define MESH_TTL_DEFAULT    5
#define MESH_MAX_PEERS      10
#define MESH_SEEN_SLOTS     32          // ring buf size per peer
#define MESH_STALE_SEC      120         // drop packets older than this
#define MESH_ACK_TIMEOUT_MS 8000
#define MESH_TX_RETRY       3

// ─── crypto ──────────────────────────────────────────────────────────────────
#define AES_KEY_BYTES       32          // AES-256
#define AES_IV_BYTES        16
#define AES_BLOCK           16

// ─── storage ─────────────────────────────────────────────────────────────────
#define NVS_NS_CONFIG       "cfg"
#define NVS_NS_PEERS        "peers"
#define NVS_KEY_ADDR        "my_addr"
#define NVS_KEY_NAME        "my_name"
#define NVS_KEY_PCOUNT      "peer_cnt"

// ─── packet types ────────────────────────────────────────────────────────────
#define PKT_MSG             0x01
#define PKT_ACK             0x02
#define PKT_PING            0x03
#define PKT_PONG            0x04

// ─── key states ──────────────────────────────────────────────────────────────
#define KEY_NONE            0
#define KEY_TRUSTED         1

// ─── limits ──────────────────────────────────────────────────────────────────
#define ADDR_LEN            4           // chars, no null
#define NAME_LEN            16
#define PAYLOAD_MAX         160         // bytes before encryption
#define LORA_AT_TIMEOUT_MS  5000
