#include "types.h"

const char* result_str(Result r) {
    switch (r) {
        case RES_OK:           return "ok";
        case RES_ERR_NO_PEER:  return "no such peer";
        case RES_ERR_NO_KEY:   return "no trusted key for peer";
        case RES_ERR_ENCRYPT:  return "encryption failed";
        case RES_ERR_DECRYPT:  return "decryption failed";
        case RES_ERR_CRC:      return "CRC mismatch";
        case RES_ERR_STALE:    return "packet too old";
        case RES_ERR_SEEN:     return "duplicate packet";
        case RES_ERR_TX:       return "LoRa TX failed";
        case RES_ERR_PARSE:    return "parse error";
        case RES_ERR_NVS:      return "NVS storage error";
        case RES_ERR_BUF:      return "buffer too small";
        default:           return "unknown error";
    }
}
