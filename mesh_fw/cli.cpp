#include <string.h>
#include <stdlib.h>
#include "cli.h"
#include "mesh.h"
#include "peers.h"
#include "crypto.h"
#include "config.h"

extern char g_my_addr[ADDR_LEN + 1];
extern char g_my_name[NAME_LEN + 1];
extern uint32_t rtc_now();
extern bool rtc_set(uint16_t year, uint8_t month, uint8_t day,
                    uint8_t hour, uint8_t min, uint8_t sec);

static String _buf;

// ─── command handlers ─────────────────────────────────────────────────────────

static void _cmd_help() {
    Serial.println(
        "\n  /msg  <addr> <text>    send encrypted message\n"
        "  /ping <addr>           ping a node\n"
        "  /peer add <addr> <name>\n"
        "  /peer rm  <addr>\n"
        "  /peer list\n"
        "  /key  set <addr>       set a raw hex AES-256 key (64 hex chars)\n"
        "  /key  gen              generate and print a random 32-byte key\n"
        "  /rtc                   print current epoch\n"
        "  /rtc set YYYY MM DD HH MM SS\n"
        "  /info                  show node identity\n"
        "  /stats                 mesh counters\n"
        "  /help\n"
    );
}

static void _cmd_msg(const char* args) {
    // args: "<addr> <text...>"
    char addr[ADDR_LEN + 1] = {0};
    const char* text_start = nullptr;

    // parse addr (first token)
    const char* sp = strchr(args, ' ');
    if (!sp || (sp - args) != ADDR_LEN) {
        Serial.println("usage: /msg <4-char addr> <message>");
        return;
    }
    strncpy(addr, args, ADDR_LEN);
    text_start = sp + 1;

    if (!text_start || strlen(text_start) == 0) {
        Serial.println("message is empty");
        return;
    }

    Result r = mesh_send(addr, text_start);
    if (r != RES_OK) Serial.printf("send failed: %s\n", result_str(r));
}

static void _cmd_ping(const char* args) {
    if (strlen(args) != ADDR_LEN) {
        Serial.println("usage: /ping <4-char addr>");
        return;
    }
    Result r = mesh_ping(args);
    if (r != RES_OK) Serial.printf("ping failed: %s\n", result_str(r));
    else         Serial.printf("ping sent to %s\n", args);
}

static void _cmd_peer(const char* args) {
    char verb[8] = {0};
    sscanf(args, "%7s", verb);
    const char* rest = args + strlen(verb);
    while (*rest == ' ') rest++;

    if (strcmp(verb, "list") == 0) {
        Serial.printf("peers (%d):\n", peers_count());
        peers_dump();

    } else if (strcmp(verb, "add") == 0) {
        char addr[ADDR_LEN + 1] = {0};
        char name[NAME_LEN + 1] = {0};
        if (sscanf(rest, "%4s %16s", addr, name) != 2) {
            Serial.println("usage: /peer add <addr> <name>");
            return;
        }
        peer_add(addr, name);

    } else if (strcmp(verb, "rm") == 0) {
        char addr[ADDR_LEN + 1] = {0};
        strncpy(addr, rest, ADDR_LEN);
        if (!peer_remove(addr)) {
            Serial.printf("no peer with addr %s\n", addr);
        }
    } else {
        Serial.println("unknown peer subcommand — try /peer list|add|rm");
    }
}

static void _cmd_key(const char* args) {
    char verb[8] = {0};
    sscanf(args, "%7s", verb);
    const char* rest = args + strlen(verb);
    while (*rest == ' ') rest++;

    if (strcmp(verb, "gen") == 0) {
        uint8_t key[AES_KEY_BYTES];
        crypto_rand(key, AES_KEY_BYTES);
        Serial.print("generated key: ");
        for (int i = 0; i < AES_KEY_BYTES; i++) Serial.printf("%02X", key[i]);
        Serial.println();
        Serial.println("copy this and use /key set <addr> <hex> on both nodes");

    } else if (strcmp(verb, "set") == 0) {
        char addr[ADDR_LEN + 1] = {0};
        char hexkey[AES_KEY_BYTES * 2 + 1] = {0};

        if (sscanf(rest, "%4s %64s", addr, hexkey) != 2 || strlen(hexkey) != 64) {
            Serial.println("usage: /key set <addr> <64 hex chars>");
            return;
        }

        uint8_t key[AES_KEY_BYTES];
        for (int i = 0; i < AES_KEY_BYTES; i++) {
            char byte_str[3] = { hexkey[i*2], hexkey[i*2+1], '\0' };
            key[i] = (uint8_t)strtol(byte_str, nullptr, 16);
        }

        Result r = peer_set_key(addr, key);
        if (r != RES_OK) Serial.printf("key set failed: %s\n", result_str(r));
        else         Serial.printf("key set for %s\n", addr);

    } else {
        Serial.println("usage: /key gen  or  /key set <addr> <hex>");
    }
}

static void _cmd_rtc(const char* args) {
    // /rtc            — print current epoch
    // /rtc set YYYY MM DD HH MM SS
    char verb[8] = {0};
    sscanf(args, "%7s", verb);

    if (strlen(verb) == 0) {
        Serial.printf("epoch: %lu\n", rtc_now());
        return;
    }

    if (strcmp(verb, "set") == 0) {
        uint16_t year; uint8_t mon, day, hr, min, sec;
        const char* r = args + 4; // skip "set "
        if (sscanf(r, "%hu %hhu %hhu %hhu %hhu %hhu",
                   &year, &mon, &day, &hr, &min, &sec) != 6) {
            Serial.println("usage: /rtc set YYYY MM DD HH MM SS");
            return;
        }
        if (rtc_set(year, mon, day, hr, min, sec))
            Serial.printf("rtc set to %04d-%02d-%02d %02d:%02d:%02d\n",
                          year, mon, day, hr, min, sec);
        else
            Serial.println("rtc write failed — check wiring");
    } else {
        Serial.println("usage: /rtc  or  /rtc set YYYY MM DD HH MM SS");
    }
}

static void _cmd_info() {
    Serial.printf("\n  addr : %s\n  name : %s\n  time : %lu\n\n",
                  g_my_addr, g_my_name, rtc_now());
}

static void _cmd_stats() {
    Serial.printf("\n  tx      : %lu\n  rx      : %lu\n"
                  "  relayed : %lu\n  dropped : %lu\n\n",
                  mesh_stat_tx(), mesh_stat_rx(),
                  mesh_stat_relayed(), mesh_stat_dropped());
}

// ─── dispatch ─────────────────────────────────────────────────────────────────

static void _dispatch(const String& line) {
    if (line.length() == 0) return;

    if (!line.startsWith("/")) {
        // bare text — treat as msg to last peer? just tell them to use /msg
        Serial.println("commands start with /  — try /help");
        return;
    }

    // split into command and args
    int sp = line.indexOf(' ');
    String cmd  = (sp >= 0) ? line.substring(0, sp)  : line;
    String args = (sp >= 0) ? line.substring(sp + 1) : "";
    args.trim();

    if (cmd == "/help")       { _cmd_help(); }
    else if (cmd == "/msg")   { _cmd_msg(args.c_str()); }
    else if (cmd == "/ping")  { _cmd_ping(args.c_str()); }
    else if (cmd == "/peer")  { _cmd_peer(args.c_str()); }
    else if (cmd == "/key")   { _cmd_key(args.c_str()); }
    else if (cmd == "/rtc")   { _cmd_rtc(args.c_str()); }
    else if (cmd == "/info")  { _cmd_info(); }
    else if (cmd == "/stats") { _cmd_stats(); }
    else {
        Serial.printf("unknown command: %s\n", cmd.c_str());
    }

    Serial.print("> ");
}

// ─── public ───────────────────────────────────────────────────────────────────

void cli_poll() {
    while (Serial.available()) {
        char c = Serial.read();
        Serial.print(c); // echo

        if (c == '\r') continue; // ignore CR

        if (c == '\n') {
            _buf.trim();
            _dispatch(_buf);
            _buf = "";
        } else if (c == 0x08 || c == 0x7F) {
            // backspace
            if (_buf.length()) {
                _buf.remove(_buf.length() - 1);
                Serial.print("\b \b");
            }
        } else {
            _buf += c;
        }
    }
}

void cli_help() { _cmd_help(); }