#pragma once
#include "types.h"

// encrypt plaintext into dst using peer's key + fresh random IV
// dst must be at least (len + AES_BLOCK) bytes for PKCS7 padding
// iv_out receives the 16-byte IV used — caller embeds it in the packet
// returns length of encrypted output or -1 on failure
int  crypto_encrypt(const uint8_t* key32,
                    const uint8_t* plaintext, size_t len,
                    uint8_t* dst, uint8_t* iv_out);

// decrypt in-place. iv is the 16 bytes from the packet
// returns plaintext length or -1 on failure
int  crypto_decrypt(const uint8_t* key32,
                    const uint8_t* iv,
                    const uint8_t* ciphertext, size_t len,
                    uint8_t* dst);

// CRC-16/CCITT over buf — used for payload integrity
uint16_t crc16(const uint8_t* buf, size_t len);

// XOR CRC over header bytes — fast, good enough for header check
uint8_t  crc8_xor(const uint8_t* buf, size_t len);

// fill buf with hardware RNG bytes
void     crypto_rand(uint8_t* buf, size_t len);
