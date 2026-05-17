#include <Preferences.h>
#include <string.h>
#include "peers.h"
#include "config.h"

static Peer   _peers[MESH_MAX_PEERS];
static uint8_t _count = 0;
static Preferences _nvs;

// ─── internal ─────────────────────────────────────────────────────────────────

static void _load_peer(uint8_t idx) {
    char ns[12];
    snprintf(ns, sizeof(ns), "p_%d", idx);

    _nvs.begin(ns, true);
    _nvs.getBytes("addr",     _peers[idx].addr,    ADDR_LEN + 1);
    _nvs.getBytes("name",     _peers[idx].name,    NAME_LEN + 1);
    _nvs.getBytes("key",      _peers[idx].aes_key, AES_KEY_BYTES);
    _peers[idx].key_state = _nvs.getUChar("kstate", KEY_NONE);
    _nvs.getBytes("seen",     _peers[idx].seen_ids, sizeof(_peers[idx].seen_ids));
    _peers[idx].seen_head = _nvs.getUChar("shead", 0);
    _peers[idx].last_seen = _nvs.getULong("lseen", 0);
    _nvs.end();
}

static void _save_peer(uint8_t idx) {
    char ns[12];
    snprintf(ns, sizeof(ns), "p_%d", idx);

    _nvs.begin(ns, false);
    _nvs.putBytes("addr",    _peers[idx].addr,    ADDR_LEN + 1);
    _nvs.putBytes("name",    _peers[idx].name,    NAME_LEN + 1);
    _nvs.putBytes("key",     _peers[idx].aes_key, AES_KEY_BYTES);
    _nvs.putUChar("kstate",  _peers[idx].key_state);
    _nvs.putBytes("seen",    _peers[idx].seen_ids, sizeof(_peers[idx].seen_ids));
    _nvs.putUChar("shead",   _peers[idx].seen_head);
    _nvs.putULong("lseen",   _peers[idx].last_seen);
    _nvs.end();
}

static int8_t _find(const char* addr) {
    for (uint8_t i = 0; i < _count; i++) {
        if (strncmp(_peers[i].addr, addr, ADDR_LEN) == 0) return i;
    }
    return -1;
}

// ─── public ───────────────────────────────────────────────────────────────────

bool peers_init() {
    _nvs.begin(NVS_NS_PEERS, true);
    _count = _nvs.getUChar(NVS_KEY_PCOUNT, 0);
    _nvs.end();

    if (_count > MESH_MAX_PEERS) {
        Serial.println("[peers] NVS count corrupt, resetting");
        _count = 0;
        return false;
    }

    for (uint8_t i = 0; i < _count; i++) {
        _load_peer(i);
    }

    Serial.printf("[peers] loaded %d peer(s)\n", _count);
    return true;
}

void peers_save() {
    _nvs.begin(NVS_NS_PEERS, false);
    _nvs.putUChar(NVS_KEY_PCOUNT, _count);
    _nvs.end();

    for (uint8_t i = 0; i < _count; i++) {
        _save_peer(i);
    }
}

uint8_t peers_count() { return _count; }

Peer* peer_get(const char* addr) {
    int8_t idx = _find(addr);
    return idx >= 0 ? &_peers[idx] : nullptr;
}

bool peer_add(const char* addr, const char* name) {
    if (_count >= MESH_MAX_PEERS) {
        Serial.println("[peers] peer table full");
        return false;
    }
    if (_find(addr) >= 0) {
        Serial.printf("[peers] %s already exists\n", addr);
        return false;
    }

    Peer* p = &_peers[_count];
    memset(p, 0, sizeof(Peer));
    strncpy(p->addr, addr, ADDR_LEN);
    strncpy(p->name, name, NAME_LEN);
    p->key_state = KEY_NONE;

    _save_peer(_count);

    _count++;
    _nvs.begin(NVS_NS_PEERS, false);
    _nvs.putUChar(NVS_KEY_PCOUNT, _count);
    _nvs.end();

    Serial.printf("[peers] added %s (%s)\n", addr, name);
    return true;
}

bool peer_remove(const char* addr) {
    int8_t idx = _find(addr);
    if (idx < 0) return false;

    // shift array down in memory
    for (uint8_t i = idx; i < _count - 1; i++) {
        _peers[i] = _peers[i + 1];
        _save_peer(i);  // rewrite only the slots that moved
    }

    // clear the last slot in NVS since it's now a ghost
    char ns[12];
    snprintf(ns, sizeof(ns), "p_%d", _count - 1);
    _nvs.begin(ns, false);
    _nvs.clear();
    _nvs.end();

    memset(&_peers[_count - 1], 0, sizeof(Peer));
    _count--;

    _nvs.begin(NVS_NS_PEERS, false);
    _nvs.putUChar(NVS_KEY_PCOUNT, _count);
    _nvs.end();

    Serial.printf("[peers] removed %s\n", addr);
    return true;
}

Result peer_set_key(const char* addr, const uint8_t* key32) {
    int8_t idx = _find(addr);
    if (idx < 0) return RES_ERR_NO_PEER;

    memcpy(_peers[idx].aes_key, key32, AES_KEY_BYTES);
    _peers[idx].key_state = KEY_TRUSTED;
    _save_peer(idx);

    Serial.printf("[peers] key set for %s\n", addr);
    return RES_OK;
}

bool peer_already_seen(const char* from_addr, uint32_t ts) {
    int8_t idx = _find(from_addr);
    if (idx < 0) return false; // unknown sender — let mesh_rx decide

    Peer* p = &_peers[idx];

    // build a cheap 32-bit fingerprint: addr hash XOR timestamp
    uint32_t fp = ts;
    for (int i = 0; i < ADDR_LEN; i++) fp ^= ((uint32_t)from_addr[i] << (i * 8));

    // scan ring buffer
    for (uint8_t i = 0; i < MESH_SEEN_SLOTS; i++) {
        if (p->seen_ids[i] == fp) return true;
    }

    // not seen — record it
    p->seen_ids[p->seen_head] = fp;
    p->seen_head = (p->seen_head + 1) % MESH_SEEN_SLOTS;
    p->last_seen = ts;

    // don't bother saving seen cache to NVS on every packet — it's ephemeral
    return false;
}

void peers_dump() {
    if (_count == 0) {
        Serial.println("  (no peers)");
        return;
    }
    for (uint8_t i = 0; i < _count; i++) {
        Peer* p = &_peers[i];
        const char* kstr = p->key_state == KEY_TRUSTED ? "TRUSTED" : "NONE";
        Serial.printf("  [%d] %s  %-16s  key=%s  last_seen=%lu\n",
                      i, p->addr, p->name, kstr, p->last_seen);
    }
}
