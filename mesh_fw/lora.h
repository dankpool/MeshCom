#pragma once
#include "types.h"

bool   lora_init();

// send a raw packet struct over the air
// handles hex encoding, AT+TEST=TXLRPKT, waits for TX DONE
Result lora_send(const Packet* pkt);

// non-blocking poll — if a full packet arrived, fills pkt and returns true
// call this every loop()
bool   lora_poll(Packet* pkt);

// flush RX buffer and re-arm RXLRPKT mode
void   lora_rx_restart();

// raw AT — mostly for init and debug
bool   lora_at(const char* cmd, const char* expect, uint32_t timeout_ms);
