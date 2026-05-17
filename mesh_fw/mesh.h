#pragma once
#include "types.h"

// call when a packet arrives from lora_poll()
// handles: deliver to CLI if for us, relay if not, drop if stale/seen/TTL=0
void mesh_rx(Packet* pkt);

// build + encrypt + send a MSG to addr
Result mesh_send(const char* to_addr, const char* text);

// send a ping to addr
Result mesh_ping(const char* to_addr);

// stats
uint32_t mesh_stat_tx();
uint32_t mesh_stat_rx();
uint32_t mesh_stat_relayed();
uint32_t mesh_stat_dropped();
