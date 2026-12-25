/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
/* Copyright (C) 2026 Henri David; in fm1-base: tests/wifi/run.sh */
/* WiFi's start on the radio Bluetooth shares (device/wifi_own.c own_radio_up), on the host: the Bluetooth side is a
 * stand-in with device/bt_own.c's rules, line for line (plat_ble_state reads BLE_OFF while the player has Bluetooth
 * switched off; plat_ble_enable(0) leaves a started radio up and quiet; plat_ble_start does nothing once started;
 * plat_ble_radio is the radio's own state). The bug (2026-10-31, the user's FM-1, the release): Bluetooth switched
 * off after the boot (BT MIDI OFF, or BT AUDIO on with BT MIDI OFF: ui/opt_bt.h opt_bta_go), then WiFi turned on from
 * OFF: own_radio_up read plat_ble_state, BLE_OFF for ever, and WiFi stayed in WC_RADIO (the page: STARTING).
 * Covers: WiFi at boot with Bluetooth on; started from OFF after Bluetooth was switched off (MAN, AUTO, MODE AP), the
 * switch left as the player set it (no advertising again); Bluetooth never started (WiFi starts it); and the radio
 * failing (FAIL, "radio did not start"). Exit status: the number of failed checks. */
#include <stdio.h>
#include <string.h>
#include "plat.h"

/* ---- the platform, as wifi_own.c uses it */
static uint32_t ms;
uint32_t plat_ms(void) { return ms; }
uint32_t plat_ticks24(void) { return ms * 24000u; }
const uint8_t *plat_chip_uid(void) { return 0; }
enum { OBJ_WIFI = 2 };
int plat_store_load(uint32_t obj, void *dst, uint32_t max) { (void)obj, (void)dst, (void)max; return -1; }
int plat_store_save(uint32_t obj, const void *src, uint32_t len) { (void)obj, (void)src, (void)len; return 0; }

/* ---- Bluetooth, with device/bt_own.c's rules (its ble_state, ble_off, ble_start, plat_ble_enable) */
static int bt_state = BLE_OFF, bt_off, bt_starts, bt_adv, bt_fail;
static void bt_start(void)
{
    if (bt_state != BLE_OFF)
        return;
    bt_starts++;
    bt_state = bt_fail ? BLE_FAILED : BLE_READY;  /* (bt_own.c's start is synchronous) */
    bt_adv = bt_state == BLE_READY && !bt_off;    /* (ble_enable(!ble_off)) */
}
int plat_ble_state(void) { return bt_off ? BLE_OFF : bt_state; }
int plat_ble_radio(void) { return bt_state; }
void plat_ble_start(void) { bt_start(); }
static void bt_enable(int on)                     /* (plat_ble_enable: the app's, not wifi_own.c's) */
{
    bt_off = !on;
    if (on && bt_state == BLE_OFF)
        bt_start();
    else if (bt_state == BLE_READY)
        bt_adv = on;
}
#include "../../device/wifi_own.c"

static int fails, checks;
static void check(int ok, const char *what)
{
    checks++;
    if (!ok) {
        fails++;
        printf("FAIL: %s\n", what);
    }
}
static uint32_t sent;
static uint32_t diag_mac_read(uint32_t r)
{
    return r == FM1_WIFI_WCID_ATTR(1) ? 0x307u : 0u;
}
static int count_tx(const uint8_t *frame, uint32_t len, uint32_t wcid, uint32_t ack)
{
    (void)frame, (void)len, (void)wcid, (void)ack;
    sent++;
    return 0;
}
/* a frame of the AP's, for the radio to hear once */
static uint8_t air[256], said[256];
static uint32_t air_n, said_n;
static int32_t hear(uint32_t *buf, uint32_t max)
{
    uint8_t *b = (uint8_t *)buf + 4u;
    uint32_t n = air_n;
    if (!n || n + FM1_WIFI_RXWI + 4u > max)
        return 0;
    air_n = 0;
    memset(b, 0, FM1_WIFI_RXWI);
    b[2] = (uint8_t)n, b[3] = (uint8_t)(n >> 8);  /* (the RXWI's MPDU length) */
    memcpy(b + FM1_WIFI_RXWI, air, n);
    return (int32_t)(n + FM1_WIFI_RXWI);
}
static int tx_result;
static int keep_tx(const uint8_t *frame, uint32_t len, uint32_t wcid, uint32_t ack)
{
    (void)wcid, (void)ack;
    said_n = len;
    memcpy(said, frame, len < sizeof said ? len : sizeof said);
    return tx_result;
}
static void m3_again(uint8_t count)               /* the handshake's Message 3 from wl.sta's AP, its replay counter count */
{
    uint8_t *e = air + 32, plain[40], wrapped[40];
    memset(air, 0, sizeof air);
    memset(plain, 0, sizeof plain);
    air[0] = 0x08, air[1] = 0x02;
    memcpy(air + 4, wl.sta.mac, 6);
    memcpy(air + 10, wl.sta.bssid, 6);
    memcpy(air + 16, wl.sta.bssid, 6);
    air[24] = air[25] = 0xAA, air[26] = 3, air[30] = 0x88, air[31] = 0x8E;
    e[0] = 2, e[1] = 3, e[3] = 95 + 40, e[4] = 2, e[5] = 0x13, e[6] = 0xC9, e[8] = 16, e[16] = count;
    memcpy(e + 17, wl.sta.anonce, 32);
    memcpy(plain, "\xDD\x26\x00\x0F\xAC\x01\x02\x00", 8u);
    memcpy(plain + 8u, wl.sta.gtk, 32u);
    e[49] = 0x31;
    if (!wc_rsn_key_data(e + 49u, wl.sta.ptk.kek, plain, sizeof plain, wrapped))
        return;
    e[98] = sizeof wrapped;
    memcpy(e + 99u, wrapped, sizeof wrapped);
    wifi_sta_tkip_mic(&wl.sta, e, 99u + sizeof wrapped, e + 81);
    wl.sta.replay_cnt = count;
    air_n = 32 + 99 + sizeof wrapped;
}
static void run(uint32_t n_ms)                    /* the main loop: a pass every millisecond */
{
    uint32_t i;
    for (i = 0; i < n_ms; i++) {
        ms++;
        wifi_poll();
    }
}
static void reboot(void)                          /* a power-on: WiFi's state and the radio as at boot (the record kept) */
{
    plat_wifi_mode(WIFI_MODE_OFF);
    wifi_poll();
    memset(&wc, 0, sizeof wc);
    fm1_fake_up = 0;
    bt_state = BLE_OFF, bt_off = bt_starts = bt_adv = bt_fail = 0;
    ms = 0;
}

static void tkip_lifecycle(void)
{
    struct wn_ap ap;
    uint8_t pmk[32] = {0};
    reboot();
    check(!plat_wifi_get_tkip() && plat_wifi_tkip_on(0) == 0 && !plat_wifi_get_tkip(), "TKIP defaults off and accepts explicit off");
    check(plat_wifi_tkip_on(1) == 0 && plat_wifi_get_tkip(), "TKIP requests exactly one radio-on join");
    plat_wifi_mode(WIFI_MODE_MAN);
    check(plat_wifi_tkip_on(0) < 0 && plat_wifi_tkip_on(1) < 0 && plat_wifi_get_tkip(), "TKIP refused live on or off");
    plat_wifi_mode(WIFI_MODE_OFF);
    run(20u);
    check(!plat_wifi_get_tkip() && !plat_wifi_tkip_on(1), "TKIP radio-off reset and re-arm");
    plat_wifi_mode(WIFI_MODE_MAN);
    run(WC_RADIO_MS + 100u);
    memset(&ap, 0, sizeof ap);
    ap.sec = WN_SEC_PSK;
    memcpy(ap.ssid, "test", 4u);
    ap.ssid_len = 4u;
    memcpy(ap.rsn, "\x30\x14\x01\x00\x00\x0f\xac\x02\x01\x00\x00\x0f\xac\x02\x01\x00\x00\x0f\xac\x02\x00\x00", 22u);
    ap.rsn_len = ap.rsn_size = 22u;
    wc_join(&ap, pmk, 0);
    check(!plat_wifi_get_tkip() && wc.tkip_attempt == 1u, "join consumes request but keeps retry selection");
    run(600u);
    check(wc.sta.group == WN_CIPHER_TKIP && wc.sta.pairwise == WN_CIPHER_TKIP && wc.sta.mic_version == 1u,
          "join derives the selected TKIP station policy");
    wc.tkip_attempt = 0;
    wc_start_auth();
    check(wc.st == WC_FAIL && wc.fail == WCF_KEY, "default disallows later TKIP join after request consumed");
    memset(wl.sta.ptk.kck, 0x5Au, sizeof wl.sta.ptk.kck);
    memset(wl.sta.ptk.kek, 0x5Au, sizeof wl.sta.ptk.kek);
    memset(wl.sta.gtk, 0x5Au, sizeof wl.sta.gtk);
    wl.sta.gtk_present = 1;
    wl.sta.tkip_diag = WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK | WIFI_STA_GTK_EVER_ACCEPTED;
    wl.joined = 1;
    wc.sta.group = 0;
    wc_fail(WCF_HS);
    check(!wl.sta.ptk.kck[0] && !wl.sta.ptk.kek[0] && !wl.sta.gtk[0] && !wl.sta.gtk_present,
          "manager failure clears attached session keys");
    check((wl.sta.tkip_diag & (WIFI_STA_GTK_EVER_ACCEPTED | WIFI_STA_GTK_EVER_FAILED)) == WIFI_STA_GTK_EVER_ACCEPTED,
          "manager clearing preserves categorical GTK history");
    wl.joined = 0;
}

static void air_diag_counters(void)
{
    struct plat_wifi_tkip_diag d;
    memset(&d, 0xA5, sizeof d);
    check(!plat_wifi_tkip_diag(0), "the diagnostic rejects a null destination");
    wc.st = WC_HS;
    oq.on = 0;
    fm1_fake_ok = 7u, fm1_fake_rty = 2u, fm1_fake_fail = 3u, fm1_fake_rx_over = 4u;
    check(plat_wifi_tkip_diag(&d) && d.mac_delta, "clear-on-read air counters accepted before DHCP");
    check(d.tx_ack_now == 7u && d.tx_rety_now == 2u && d.tx_lost_now == 3u && d.rx_over_now == 4u,
          "ACK, retried ACK, exhausted retries and RX overflow retain their fields");
    check(!fm1_fake_ok && !fm1_fake_rty && !fm1_fake_fail && !fm1_fake_rx_over, "the explicit read clears the hardware counters");
    check(!d.ptk_bytes && !d.gtk_bytes, "initialized TKIP primitives are not reported as live PTK/GTK");
    wifi_sta_set_test_mac_rd(diag_mac_read);
    check(plat_wifi_tkip_diag(&d) && d.pair_attr == 0x307u,
          "the complete WCID attribute retains BSS and cipher-select evidence");
    wifi_sta_set_test_mac_rd(0);
    wc.sta.tkip_diag = WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK;
    wc.sta.gtk_present = 1;
    check(plat_wifi_tkip_diag(&d) && d.ptk_bytes == 64u && d.gtk_bytes == 32u,
          "only present PTK/GTK report their primitive byte sizes");
    wc.sta.state = WIFI_STA_STATE_FAILED;
    wc.sta.gtk_present = 0;
    check(plat_wifi_tkip_diag(&d) && !d.ptk_bytes && !d.gtk_bytes,
          "a failed negotiation reports no active PTK or GTK");
    wc.sta.tkip_diag = 0;
    memset(&d, 0, sizeof d);
    check(plat_wifi_tkip_diag(&d) && d.mac_delta && !d.tx_ack_now && !d.tx_rety_now && !d.tx_lost_now &&
          !d.rx_over_now, "a later window is zero, not a fabricated cumulative total");
    oq.on = 1;
    fm1_fake_ok = 11u;
    check(plat_wifi_tkip_diag(&d) && !d.mac_delta && fm1_fake_ok == 11u,
          "diagnostics never steal the joined-link quality window");
    wc.st = WC_FAIL;
    wc.sta.tkip_m1 = 1;
    oq.on = 0;
    fm1_fake_fail = 5;
    check(plat_wifi_tkip_diag(&d) && d.mac_delta && d.tx_lost_now == 5u && !fm1_fake_fail,
          "an immediate failed-handshake read preserves the attempt's failed transmissions");
    fm1_fake_ok = 0;
    wc.st = WC_LINK;
    wl.on = 1;
    wl.t_heard = ms - 350u;
    wl.n_rx = 9u;
    wl.n_tx = 2u;
    wl.arp.data = 6u;
    wl.arp.protected = 4u;
    wl.arp.kept = 3u;
    fm1_fake_ok = 1u;
    fm1_fake_fail = 6u;
    wl.n_tx_protected = 1u;
    check(plat_wifi_tkip_diag(&d) && d.mac_delta && d.tx_ack_now == 1u && d.tx_lost_now == 6u &&
          d.link_on && d.link_age_ms == 350u && d.link_rx == 9u && d.link_tx == 2u && d.link_protected_tx == 1u &&
          d.data_rx == 6u && d.protected_rx == 4u && d.kept_rx == 3u,
          "handoff reports early-link ACKs and categorical traffic without packet contents");
    wc.st = WC_UP;
    fm1_fake_ok = 4u;
    check(plat_wifi_tkip_diag(&d) && d.mac_delta && d.tx_ack_now == 4u && !fm1_fake_ok,
          "the wider pre-DHCP window reports subsequent ordinary data ACKs");
    wl.ip.ip = 0x01020304u;
    fm1_fake_ok = 8u;
    check(plat_wifi_tkip_diag(&d) && !d.mac_delta && fm1_fake_ok == 8u,
          "post-address diagnostics leave the ordinary joined-link counters alone");
    wl.ip.ip = 0;
    oq.on = 1;
    check(plat_wifi_tkip_diag(&d) && !d.mac_delta && fm1_fake_ok == 8u,
          "pre-DHCP diagnostics never steal an active quality window");
    oq.on = 0;
    wl.on = 0;
    wl.lost = 1;
    wl.lost_kind = 0xC0u;
    wl.lost_reason = 2u;
    wc.st = WC_FAIL;
    check(plat_wifi_tkip_diag(&d) && d.link_lost && d.link_kind == 0xC0u && d.link_reason == 2u &&
          d.link_tx == 2u && d.link_rx == 9u && d.protected_rx == 4u,
          "an explicit AP departure and its reason remain distinct after key cleanup");
    wl.lost = 0;
    wl.lost_kind = 0;
    wl.lost_reason = 0;
    wl.t_heard = 0;
    wl.n_rx = wl.n_tx = 0;
    memset(&wl.arp, 0, sizeof wl.arp);
    fm1_fake_ok = 0;
    memset(&wl.sta, 0, sizeof wl.sta);
    wc.st = WC_OFF;
}

int main(void)
{
    fm1_fake_tx = count_tx;

    /* 1. at boot: Bluetooth on (started at power-on), the record's MODE MAN: up after WC_RADIO_MS */
    reboot();
    bt_start();
    air_diag_counters();
    plat_wifi_mode(WIFI_MODE_MAN);
    run(WC_RADIO_MS - 10u);
    check(plat_wifi_step() == WIFI_STEP_RADIO, "at boot: waits for WC_RADIO_MS");
    run(50u);
    check(plat_wifi_step() == WIFI_STEP_IDLE && fm1_fake_up, "at boot, Bluetooth on: up (IDLE)");

    /* 2. the bug: Bluetooth on at boot, switched off at 20 s (BT AUDIO with BT MIDI OFF), WiFi OFF since boot, MAN at 60 s */
    reboot();
    bt_start();
    run(20000u);
    bt_enable(0);
    check(plat_ble_state() == BLE_OFF && plat_ble_radio() == BLE_READY && !bt_adv, "Bluetooth switched off: the radio up, quiet");
    run(40000u);
    check(plat_wifi_step() == WIFI_STEP_OFF && !fm1_fake_up, "MODE OFF since boot: nothing started");
    plat_wifi_mode(WIFI_MODE_MAN);
    run(100u);
    check(plat_wifi_step() == WIFI_STEP_IDLE, "started from OFF with Bluetooth switched off: up (IDLE), not STARTING");
    check(plat_wifi_state() == WIFI_ON && fm1_fake_up, "the WiFi side up (WIFI_ON)");
    check(plat_ble_state() == BLE_OFF && !bt_adv && bt_starts == 1, "Bluetooth left switched off, not advertising, not restarted");
    run(10000u);
    check(plat_wifi_step() == WIFI_STEP_IDLE, "still up 10 s later");

    /* 3. the same with MODE AUTO (no network kept: it rests in IDLE) */
    reboot();
    bt_start();
    run(5000u);
    bt_enable(0);
    run(30000u);
    plat_wifi_mode(WIFI_MODE_AUTO);
    run(100u);
    check(plat_wifi_step() == WIFI_STEP_IDLE, "AUTO from OFF with Bluetooth switched off: up");

    /* 4. Bluetooth never started (BT MIDI OFF at boot, no audio): WiFi starts the radio */
    reboot();
    run(30000u);
    check(bt_starts == 0, "nothing started the radio");
    plat_wifi_mode(WIFI_MODE_MAN);
    run(100u);
    check(bt_starts == 1 && plat_ble_radio() == BLE_READY, "WiFi started the radio once");
    check(plat_wifi_step() == WIFI_STEP_IDLE, "and is up (IDLE)");

    /* 5. switched off before it was ever started (the last Bluetooth run crashed: no start at boot) */
    reboot();
    bt_enable(0);
    run(30000u);
    plat_wifi_mode(WIFI_MODE_MAN);
    run(100u);
    check(bt_starts == 1 && plat_wifi_step() == WIFI_STEP_IDLE, "switched off, never started: WiFi starts the radio, up");
    check(plat_ble_state() == BLE_OFF && !bt_adv, ".. Bluetooth still switched off, not advertising");

    /* 6. the radio's start fails: FAIL, "radio did not start", not STARTING for ever */
    reboot();
    bt_fail = 1;
    plat_wifi_mode(WIFI_MODE_MAN);
    run(WC_RADIO_MS + 100u);
    check(plat_wifi_step() == WIFI_STEP_FAIL && plat_wifi_fail() == WIFI_FAIL_RADIO, "the radio failed: FAIL (radio did not start)");

    /* joined, and our last handshake message lost: the AP asks again, right after it (before DHCP) and later, and is answered */
    reboot();
    bt_start();
    plat_wifi_mode(WIFI_MODE_MAN);
    run(WC_RADIO_MS + 100u);
    {
        struct wifi_sta st;
        uint8_t m[6] = {2, 1, 2, 3, 4, 5}, ap[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
        wifi_sta_init(&st, m, 0);
        wifi_sta_set_ap(&st, ap);
        memset(st.anonce, 0x5A, sizeof st.anonce);
        memset(&st.ptk, 0x33, sizeof st.ptk);
        st.replay_cnt = 2;
        st.group = st.pairwise = WN_CIPHER_TKIP;
        st.mic_version = 1;
        st.gtk_present = 1;
        st.gtk_id = 2;
        st.gtk_ver = 1;
        memset(st.gtk, 0x44, sizeof st.gtk);
        st.state = WIFI_STA_STATE_CONNECTED;
        wifi_sta_tkip_install_hw_keys(&st);
        st.tkip_diag |= WIFI_STA_DIAG_INSTALLED | WIFI_STA_DIAG_PAIR_HW | WIFI_STA_DIAG_GROUP_HW;
        wl_attach(&st);
        wc_to(WC_LINK);
        fm1_fake_rx = hear, fm1_fake_tx = keep_tx;
        said_n = 0;
        m3_again(3);
        run(5u);
        check(wc.st == WC_LINK && said_n == 32u + 99u && said[32 + 5] == 3 && said[32 + 6] == 0x09 && said[32 + 16] == 3 &&
              !said[32 + 7] && !said[32 + 8],
              "Message 3 again before DHCP: Message 4 again");
        check(wl.m4_generated == 1u && wl.m4_tx_calls == 1u && wl.m4_tx_dma_ok == 1u && !wl.m4_key_len &&
              wl.m4_info == 0x309u,
              "M4 generation and successful DMA submission are counted independently of MAC ACKs");
        fm1_fake_ok = 1;
        fm1_fake_rty = fm1_fake_fail = fm1_fake_rx_over = 0;
        run(WC_LINK_MS);
        check(wc.st == WC_UP && wl.on && wl.n_tx == 1u && wl.n_tx_protected == 1u,
              "then DHCP, with its first protected data transmission counted");
        check(wl.m4_generated == 1u && wl.m4_tx_calls == 1u && wl.m4_tx_dma_ok == 1u,
              "M4 DMA result survives the LINK to DHCP transition without claiming an acknowledgement");
        said_n = 0;
        tx_result = 1;
        m3_again(4);
        run(5u);
        check(said_n == 32u + 99u && said[32 + 16] == 4 && wl.m4_generated == 2u && wl.m4_tx_calls == 2u &&
              wl.m4_tx_dma_ok == 1u && !wl.m4_key_len && wl.m4_info == 0x309u, "Message 3 again during DHCP: failed M4 DMA submission is not a MAC ACK");
        tx_result = 0;
        {
            uint8_t dea[26] = {0xC0u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 0, 0, 0, 2, 0};
            memcpy(dea + 4, m, 6);
            memcpy(dea + 10, ap, 6);
            wl_rx(dea, sizeof dea, -50, 0);
            check(wl.lost && wl.lost_kind == 0xC0u && wl.lost_reason == 2u,
                  "an AP deauthentication retains its management type and standard reason code");
        }
        fm1_fake_rx = 0, fm1_fake_tx = count_tx;
    }

#if FM1B_WIFI_AP
    /* 7. MODE AP from OFF, Bluetooth switched off: the access point comes up (the same own_radio_up) */
    reboot();
    bt_start();
    run(5000u);
    bt_enable(0);
    run(30000u);
    plat_wifi_mode(WIFI_MODE_AP);
    run(2000u);
    check(plat_wifi_ap_state() == WIFI_AP_UP, "MODE AP from OFF with Bluetooth switched off: up");
    check(plat_ble_state() == BLE_OFF && !bt_adv, "Bluetooth left switched off");
    plat_wifi_mode(WIFI_MODE_OFF);
    run(100u);
#endif

    printf("wifi_start: %d of %d checks failed\n", fails, checks);
    return fails;
}
