#pragma once
#include "types.h"

// load/save all peers from NVS, call once at boot
bool     peers_init();
void     peers_save();

// returns peer count
uint8_t  peers_count();

// NULL if not found
Peer*    peer_get(const char* addr);

// adds a new blank peer (KEY_NONE). returns false if full or already exists
bool     peer_add(const char* addr, const char* name);

// removes a peer by addr
bool     peer_remove(const char* addr);

// set a trusted key for an existing peer
Result   peer_set_key(const char* addr, const uint8_t* key32);

// dedup check — returns true if this (from_addr, timestamp) was already seen
// if not seen, records it so the next call with same args returns true
bool     peer_already_seen(const char* from_addr, uint32_t ts);

// list all peers to Serial
void     peers_dump();
