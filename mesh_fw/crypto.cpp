#include <mbedtls/aes.h>
#include <esp_random.h>
#include <string.h>
#include "crypto.h"
#include "config.h"

// ─── RNG ─────────────────────────────────────────────────────────────────────

void crypto_rand(uint8_t* buf, size_t len) {
    // ESP32 hardware RNG — not a prng, actual entropy
    for (size_t i = 0; i < len; i += 4) {
        uint32_t r = esp_random();
        size_t chunk = (len - i) < 4 ? (len - i) : 4;
        memcpy(buf + i, &r, chunk);
    }
}

// ─── CRC-16/CCITT (poly 0x1021, init 0xFFFF) ─────────────────────────────────

uint16_t crc16(const uint8_t* buf, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)buf[i] << 8;
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000) crc = (crc << 1) ^ 0x1021;
            else              crc <<= 1;
        }
    }
    return crc;
}

// ─── header CRC — XOR fold, fast ─────────────────────────────────────────────

uint8_t crc8_xor(const uint8_t* buf, size_t len) {
    uint8_t crc = 0xFF;
    for (size_t i = 0; i < len; i++) crc ^= buf[i];
    return crc;
}

// ─── AES-256 CBC encrypt ──────────────────────────────────────────────────────

int crypto_encrypt(const uint8_t* key32,
                   const uint8_t* plaintext, size_t len,
                   uint8_t* dst, uint8_t* iv_out)
{
    if (len == 0 || len > PAYLOAD_MAX) return -1;

    // PKCS7 pad to block boundary
    size_t padded = ((len / AES_BLOCK) + 1) * AES_BLOCK;
    uint8_t padded_buf[PAYLOAD_MAX + AES_BLOCK];
    memcpy(padded_buf, plaintext, len);
    uint8_t pad_val = (uint8_t)(padded - len);
    memset(padded_buf + len, pad_val, pad_val);

    // fresh IV every call
    uint8_t iv[AES_IV_BYTES];
    crypto_rand(iv, AES_IV_BYTES);
    memcpy(iv_out, iv, AES_IV_BYTES);

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);

    int ret = mbedtls_aes_setkey_enc(&ctx, key32, 256);
    if (ret != 0) {
        mbedtls_aes_free(&ctx);
        return -1;
    }

    ret = mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT,
                                  padded, iv, padded_buf, dst);
    mbedtls_aes_free(&ctx);

    return ret == 0 ? (int)padded : -1;
}

// ─── AES-256 CBC decrypt ──────────────────────────────────────────────────────

int crypto_decrypt(const uint8_t* key32,
                   const uint8_t* iv,
                   const uint8_t* ciphertext, size_t len,
                   uint8_t* dst)
{
    if (len == 0 || len % AES_BLOCK != 0) return -1;

    // mbedtls crypt_cbc modifies IV in place so give it a copy
    uint8_t iv_copy[AES_IV_BYTES];
    memcpy(iv_copy, iv, AES_IV_BYTES);

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);

    int ret = mbedtls_aes_setkey_dec(&ctx, key32, 256);
    if (ret != 0) {
        mbedtls_aes_free(&ctx);
        return -1;
    }

    ret = mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT,
                                  len, iv_copy, ciphertext, dst);
    mbedtls_aes_free(&ctx);

    if (ret != 0) return -1;

    // strip PKCS7 padding
    uint8_t pad = dst[len - 1];
    if (pad == 0 || pad > AES_BLOCK) return -1;
    // verify all pad bytes match
    for (uint8_t i = 0; i < pad; i++) {
        if (dst[len - 1 - i] != pad) return -1;
    }

    return (int)(len - pad);
}
