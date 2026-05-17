#include <Arduino.h>
#include <Preferences.h>
#include <Wire.h>
#include "config.h"
#include "types.h"
#include "peers.h"
#include "crypto.h"
#include "lora.h"
#include "mesh.h"
#include "cli.h"

#define DEFAULT_ADDR  "AAAA"
#define DEFAULT_NAME  "Node1"

char g_my_addr[ADDR_LEN + 1] = {0};
char g_my_name[NAME_LEN + 1] = {0};

// DS3231 — I2C address 0x68
// registers: 0x00=sec, 0x01=min, 0x02=hr, 0x04=day, 0x05=month, 0x06=year (2-digit)
// all BCD encoded

#define DS3231_ADDR 0x68

static uint8_t _bcd2dec(uint8_t b) {
    return (b >> 4) * 10 + (b & 0x0F);
}

static uint8_t _dec2bcd(uint8_t d) {
    return ((d / 10) << 4) | (d % 10);
}

// days in each month, non-leap
static const uint8_t _days_in_month[] = {31,28,31,30,31,30,31,31,30,31,30,31};

static bool _is_leap(uint16_t y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

// good enough unix epoch conversion, handles years 2000-2099
static uint32_t _to_epoch(uint16_t year, uint8_t month, uint8_t day,
                           uint8_t hour, uint8_t min, uint8_t sec) {
    uint32_t days = 0;
    for (uint16_t y = 1970; y < year; y++)
        days += _is_leap(y) ? 366 : 365;
    for (uint8_t m = 1; m < month; m++) {
        days += _days_in_month[m - 1];
        if (m == 2 && _is_leap(year)) days++;
    }
    days += day - 1;
    return days * 86400UL + hour * 3600UL + min * 60UL + sec;
}

static bool _ds3231_read(uint32_t* epoch_out) {
    Wire.beginTransmission(DS3231_ADDR);
    Wire.write(0x00);
    if (Wire.endTransmission() != 0) return false;

    Wire.requestFrom((uint8_t)DS3231_ADDR, (uint8_t)7);
    if (Wire.available() < 7) return false;

    uint8_t sec   = _bcd2dec(Wire.read() & 0x7F);
    uint8_t min   = _bcd2dec(Wire.read() & 0x7F);
    uint8_t hour  = _bcd2dec(Wire.read() & 0x3F);
    Wire.read(); // day-of-week, skip
    uint8_t day   = _bcd2dec(Wire.read() & 0x3F);
    uint8_t month = _bcd2dec(Wire.read() & 0x1F);
    uint8_t year  = _bcd2dec(Wire.read());

    *epoch_out = _to_epoch(2000 + year, month, day, hour, min, sec);
    return true;
}

// set DS3231 time — call via /rtc set command if you need to sync
bool rtc_set(uint16_t year, uint8_t month, uint8_t day,
             uint8_t hour, uint8_t min, uint8_t sec) {
    Wire.beginTransmission(DS3231_ADDR);
    Wire.write(0x00);
    Wire.write(_dec2bcd(sec));
    Wire.write(_dec2bcd(min));
    Wire.write(_dec2bcd(hour));
    Wire.write(0x01); // day-of-week placeholder
    Wire.write(_dec2bcd(day));
    Wire.write(_dec2bcd(month));
    Wire.write(_dec2bcd(year - 2000));
    return Wire.endTransmission() == 0;
}

static uint32_t _boot_epoch  = 0;
static uint32_t _boot_millis = 0;

void rtc_init() {
    Wire.begin();
    delay(100);

    uint32_t epoch = 0;
    if (_ds3231_read(&epoch) && epoch > 1000000000UL) {
        _boot_epoch  = epoch;
        _boot_millis = millis();
        Serial.printf("[rtc] %lu (DS3231 ok)\n", epoch);
    } else {
        // DS3231 not responding or unset — fall back to a recent base
        // so timestamps at least increase monotonically this session
        _boot_epoch  = 1700000000UL;
        _boot_millis = millis();
        Serial.println("[rtc] DS3231 not found, using fallback epoch — set time with /rtc set");
    }
}

uint32_t rtc_now() {
    return _boot_epoch + ((millis() - _boot_millis) / 1000);
}

void setup() {
    Serial.begin(115200);
    delay(500);

    pinMode(LED_PIN, OUTPUT);
    digitalWrite(LED_PIN, LOW);

    Serial.println("\nmesh node booting");

    Preferences prefs;
    prefs.begin(NVS_NS_CONFIG, false);
    String addr = prefs.getString(NVS_KEY_ADDR, DEFAULT_ADDR);
    String name = prefs.getString(NVS_KEY_NAME, DEFAULT_NAME);
    prefs.putString(NVS_KEY_ADDR, addr);
    prefs.putString(NVS_KEY_NAME, name);
    prefs.end();

    strncpy(g_my_addr, addr.c_str(), ADDR_LEN);
    strncpy(g_my_name, name.c_str(), NAME_LEN);
    Serial.printf("addr=%s name=%s\n", g_my_addr, g_my_name);

    rtc_init();

    if (!peers_init())
        Serial.println("[boot] peer store empty or corrupt");

    if (!lora_init()) {
        Serial.println("[boot] LoRa init failed — halting");
        while (true) {
            for (int i = 0; i < 3; i++) { digitalWrite(LED_PIN, HIGH); delay(150); digitalWrite(LED_PIN, LOW); delay(150); }
            for (int i = 0; i < 3; i++) { digitalWrite(LED_PIN, HIGH); delay(400); digitalWrite(LED_PIN, LOW); delay(150); }
            for (int i = 0; i < 3; i++) { digitalWrite(LED_PIN, HIGH); delay(150); digitalWrite(LED_PIN, LOW); delay(150); }
            delay(1000);
        }
    }

    digitalWrite(LED_PIN, HIGH);
    cli_help();
    Serial.print("> ");
}

static Packet    _rx_pkt;
static uint32_t  _last_stats = 0;

void loop() {
    cli_poll();

    if (lora_poll(&_rx_pkt))
        mesh_rx(&_rx_pkt);

    if (millis() - _last_stats > 300000UL) {
        Serial.printf("\n[stats] tx=%lu rx=%lu relayed=%lu dropped=%lu\n> ",
                      mesh_stat_tx(), mesh_stat_rx(),
                      mesh_stat_relayed(), mesh_stat_dropped());
        _last_stats = millis();
    }
}
