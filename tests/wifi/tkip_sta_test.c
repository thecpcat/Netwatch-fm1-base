/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
/* Independently constructed WPA2 TKIP and mixed CCMP/TKIP handshake, rekey and key-table fixtures. */
#define WIFI_STA_TKIP
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../../wifi/wifi_crypto.c"
#include "../../wifi/wifi_tkip.c"
#include "../../wifi/wifi_nets.c"
#include "../../wifi/wifi_sta.c"
#include "../../wifi/wifi_sta_tkip.c"

static const uint8_t T_RSN[] = {48,20,1,0,0,15,172,2,1,0,0,15,172,2,1,0,0,15,172,2,0,0};
static const uint8_t M_RSN[] = {48,20,1,0,0,15,172,2,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
static const uint8_t C_RSN[] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
static const uint8_t PORTAL_RSN[] = {48,24,1,0,0,15,172,2,2,0,0,15,172,4,0,15,172,2,1,0,0,15,172,2,0,0};
static const char PTK[] = "96d85f1140d2feeb40474eacea3d278e66c7885a1100ba6cfe7dd4025229b23f56664da6c9d8d0621ce3b826e8a23d71c9e379152933d9bfe5192fd53a9ba43f";
static const char M2[] = "0103007502010900000000000000000001a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0000000000000000000000000000000000000000000000000000000000000000d3c5313ca7ba7142e4a99ce086c0e4f7001630140100000fac020100000fac020100000fac020000";
static const char M3[] = "0103009d0213c900000000000000000002101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f0000000000000000000000000000000000000000000000000000000000000000f2f6853f8df0b270923465a5a69315ca003e2ef4cab71442d9e84b0f38538e954e0235e98c52caafa2afd737d31a9972f1b8c391c896e4289346ebcdb60766a75668327b2e5f9b7b45afae4b8551570e";
static const char M4_MIC[] = "a9d021b7cd642d93ce90235e0d9ea406";
#define SPEC_PAIRWISE 0x08u
#define SPEC_MIC 0x100u
#define SPEC_SECURE 0x200u
#define SPEC_ACK 0x80u
static uint32_t records[0x7100 / 2], word[0x7100 / 4u], used[0x7100 / 4u];
static uint32_t writes_n;
static int failures;
static int bad_shared_mode;

static void check(int yes, const char *name)
{
    if (!yes) {
        printf("FAIL %s\n", name);
        failures++;
    }
}
static uint32_t decode(const char *s, uint8_t *p)
{
    unsigned int v;
    uint32_t n = 0;
    assert(strlen(s) % 2u == 0u);
    while (*s) {
        assert(sscanf(s, "%2x", &v) == 1);
        p[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}
static void snonce(uint8_t *p, uint8_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++)
        p[i] = (uint8_t)(0xA0u + i);
}
static uint32_t le32(const uint8_t p[4])
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void record(uint32_t r, uint32_t v)
{
    if (r / 4u < sizeof word / sizeof word[0]) {
        word[r / 4u] = v;
        used[r / 4u] = 1u;
    }
    check(writes_n < sizeof records / sizeof records[0], "bounded write log");
    if (writes_n < sizeof records / sizeof records[0])
        records[writes_n++] = r;
}
static uint32_t record_read(uint32_t r)
{
    if (bad_shared_mode && r == FM1_WIFI_SKEY_MODE)
        return 0;
    return r / 4u < sizeof word / sizeof word[0] && used[r / 4u] ? word[r / 4u] : 0u;
}
static uint32_t number(uint32_t r, uint32_t a, uint32_t b)
{
    uint32_t n = 0, i;
    for (i = a; i < b; i++)
        n += records[i] == r;
    return n;
}
static int before(uint32_t r, uint32_t later)
{
    uint32_t i, j;
    for (i = 0; i < writes_n; i++) {
        if (records[i] != r)
            continue;
        for (j = i + 1; j < writes_n; j++)
            if (records[j] == later)
                return 1;
    }
    return 0;
}
static void reset_log(void)
{
    fm1_fake_skey_mode = 0;
    memset(word, 0, sizeof word);
    memset(used, 0, sizeof used);
    memset(records, 0, sizeof records);
    writes_n = 0;
}
static void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void put64(uint8_t *p, uint32_t v)
{
    memset(p, 0, 8u);
    p[7] = (uint8_t)v;
    p[6] = (uint8_t)(v >> 8);
    p[5] = (uint8_t)(v >> 16);
    p[4] = (uint8_t)(v >> 24);
}
static uint32_t frame(const struct wifi_sta *sta, uint8_t *out, uint32_t info, uint32_t replay,
                      const uint8_t *nonce, const uint8_t *data, uint32_t n)
{
    memset(out, 0, 256u);
    out[0] = 1u;
    out[1] = 3u;
    put16(out + 2u, 95u + n);
    out[4] = 2u;
    put16(out + 5u, info);
    put64(out + 9u, replay);
    if (nonce)
        memcpy(out + 17u, nonce, 32u);
    if (n) {
        put16(out + 97u, n);
        memcpy(out + 99u, data, n);
    }
    if ((info & 0x100u) && sta && sta->ptk.kck[0])
        assert(!wifi_sta_tkip_mic(sta, out, 99u + n, out + 81u));
    return 99u + n;
}
static uint32_t gtk_kde(uint8_t *p, uint32_t id, const uint8_t gtk[32])
{
    memcpy(p, "\xDD\x26\x00\x0F\xAC\x01", 6u);
    p[6] = (uint8_t)id;
    memcpy(p + 8u, gtk, 32u);
    return 40u;
}
static uint32_t initial_m3_len(const struct wifi_sta *sta)
{
    return 107u + ((sta->ap_rsn_len + (sta->group == WN_CIPHER_CCMP ? 24u : 40u) + 7u) & ~7u);
}
static int begin(struct wifi_sta *sta, const uint8_t *rsn, uint32_t rsn_len,
                 uint8_t m2[256], uint8_t m3[256])
{
    uint8_t anonce[32], m1[256], expected[256], m2_again[256];
    uint32_t i, n, out = 0u, out_again = 0u;
    uint8_t pmk[32];
    int result;
    wifi_sta_init(sta, (const uint8_t *)"\x02\x11\x22\x33\x44\x55", snonce);
    for (i = 0; i < 32u; i++) {
        anonce[i] = (uint8_t)(0x10u + i);
        pmk[i] = (uint8_t)i;
    }
    wifi_sta_set_pmk(sta, pmk, (const uint8_t *)"test", 4u);
    wifi_sta_set_ap(sta, (const uint8_t *)"\x00\x14\x6c\xe6\xb0\x20");
    if (wifi_sta_set_security(sta, rsn, rsn_len, 1u) || sta->rsn_len != 22u)
        return -1;
    if (frame(sta, m1, 0x88u | sta->mic_version, 1u, anonce, 0, 0u) != 99u)
        return -2;
    result = wifi_sta_rx_eapol(sta, m1, 99u, m2, &out);
    if (result != 1 || out != 121u) {
            return -2;
    }
    if (wifi_sta_rx_eapol(sta, m1, 99u, m2_again, &out_again) != 1 || out_again != out ||
        memcmp(m2_again, m2, out))
        return -7;
    decode(PTK, expected);
    if (memcmp(sta->ptk.kck, expected, 64u))
        return -3;
    if (sta->mic_version == 1u) {
        decode(M2, expected);
        if (memcmp(m2, expected, 121u))
            return -4;
        n = (uint32_t)decode(M3, m3);
        check(n == 161u, "known M3 length");
    } else {
        uint8_t plain[72] = {0}, wrapped[80];
        uint32_t m = (rsn_len + (sta->group == WN_CIPHER_CCMP ? 24u : 40u) + 7u) & ~7u;
        if (m > sizeof plain)
            return -8;
        if (sta->group == WN_CIPHER_CCMP) {
            memcpy(plain + rsn_len, "\xDD\x16\x00\x0F\xAC\x01", 6u);
            plain[rsn_len + 6u] = 2u;
        } else {
            gtk_kde(plain + rsn_len, 2u, (const uint8_t[32]){0});
        }
        memcpy(plain, rsn, rsn_len);
        for (i = 0; i < (sta->group == WN_CIPHER_CCMP ? 16u : 32u); i++)
            plain[rsn_len + 8u + i] = (uint8_t)i;
        wc_aes_wrap(sta->ptk.kek, plain, m, wrapped);
        frame(sta, m3, 0x13CAu, 2u, anonce, wrapped, m + 8u);
        n = 107u + m;
    }
    return n == 155u || n == 161u || n == 171u || n == 179u ? 1 : -8;
}
static int start(struct wifi_sta *sta, const uint8_t *rsn, uint32_t rsn_len,
                 uint8_t m2[256], uint8_t m3[256], uint8_t m4[256])
{
    uint8_t expected[256];
    uint32_t n, out = 0u;
    int result = begin(sta, rsn, rsn_len, m2, m3);
    if (result != 1)
        return result;
    n = sta->mic_version == 1u ? 161u : initial_m3_len(sta);
    check(((uint32_t)m2[5] << 8 | m2[6]) == (sta->mic_version | SPEC_PAIRWISE | SPEC_MIC) &&
          !(((uint32_t)m2[5] << 8 | m2[6]) & (SPEC_ACK | SPEC_SECURE)), "M2 exact Pairwise and MIC spec flags");
    out = 0u;
    if (wifi_sta_tkip_rx(sta, m3, n, m4, &out) != 1 || out != 99u)
        return -5;
    check(((uint32_t)m4[5] << 8 | m4[6]) == (sta->mic_version | SPEC_MIC | SPEC_SECURE | SPEC_PAIRWISE) &&
          !(((uint32_t)m4[5] << 8 | m4[6]) & SPEC_ACK) && !m4[7] && !m4[8],
          "M4 exact Pairwise, Secure, MIC and zero RSN Key Length");
    if (sta->mic_version == 1u) {
        uint8_t known[121] = {0};
        decode(M2, known);
        check(!memcmp(m2, known, 121u), "M2 remains tied to independent known-answer vector");
        memset(expected, 0, 99u);
        expected[0] = 1u;
        expected[1] = 3u;
        expected[3] = 95u;
        expected[4] = 2u;
        expected[5] = 3u;
        expected[6] = 0x09u;
        expected[16] = 2u;
        decode(M4_MIC, expected + 81u);
        check(!memcmp(m4, expected, 99u), "independent M4 bytes");
        if (memcmp(m4, expected, 99u)) {
            uint32_t i;
            for (i = 0; i < 99u; i++)
                if (m4[i] != expected[i])
                    printf("M4 mismatch at %u: expected %u actual %u\n", i, expected[i], m4[i]);
            return -6;
        }
    } else {
        uint8_t mic[16];
        assert(!wifi_sta_tkip_mic(sta, m4, 99u, mic));
        check(m4[5] == 3u && m4[6] == 0x0au && !m4[97] && !m4[98], "mixed M4 header semantics");
        check(!memcmp(m4 + 81u, mic, 16u), "mixed M4 independently recomputed MIC");
    }
    return 1;
}
static uint32_t group(struct wifi_sta *sta, uint8_t *out, uint32_t replay, uint32_t id,
                      const uint8_t gtk[32], uint32_t version)
{
    uint8_t plain[40], wrapped[48];
    uint32_t n;
    memset(out, 0, 256u);
    if (sta->group == WN_CIPHER_CCMP) {
        memcpy(plain, "\xDD\x16\x00\x0F\xAC\x01", 6u);
        plain[6] = (uint8_t)id;
        memcpy(plain + 8u, gtk, 16u);
        n = 24u;
    } else {
        n = gtk_kde(plain, id, gtk);
    }
    if (version == 1u) {
        out[49] = 0x31u;
        assert(wc_rsn_key_data(out + 49u, sta->ptk.kek, plain, n, wrapped));
    } else {
        memset(wrapped, 0, sizeof wrapped);
        wc_aes_wrap(sta->ptk.kek, plain, n, wrapped);
        n += 8u;
    }
    n = frame(sta, out, 0x1380u | version | (id << 4u), replay, 0, wrapped, n);
    out[49] = 0x31u;
    assert(!wifi_sta_tkip_mic(sta, out, n, out + 81u));
    return n;
}
static uint32_t shared_mode(const struct wifi_sta *sta)
{
    return (sta->group == WN_CIPHER_CCMP ? FM1_WIFI_CIPHER_CCMP : FM1_WIFI_HW_CIPHER_TKIP) << (4u * sta->gtk_id);
}
static uint32_t shared_iv(const struct wifi_sta *sta)
{
    return 0x20000001u | (uint32_t)sta->gtk_id << 30u;
}
static void row(uint32_t r, const uint8_t expected[32], const char *name)
{
    uint32_t i;
    check(used[r / 4u], name);
    for (i = 0; i < 8; i++) {
        check(used[(r + 4 * i) / 4u] && word[(r + 4 * i) / 4u] == le32(expected + 4 * i), name);
    }
}
static void broadcast(const uint8_t second[32], uint32_t id, uint32_t replay, int mixed)
{
    struct wifi_sta sta;
    uint8_t m2[256], m3[256], m4[256], g[256], r[256], initial[99];
    uint8_t first[32], different[32];
    uint32_t n, m3_n, out = 0u, a, i, rekey_mode;
    int result;
    reset_log();
    wifi_sta_set_test_mac_wr(record);
    wifi_sta_set_test_mac_rd(record_read);
    result = start(&sta, mixed == 2 ? PORTAL_RSN : mixed ? M_RSN : T_RSN, mixed == 2 ? sizeof PORTAL_RSN : 22u, m2, m3, m4);
    check(result == 1, mixed == 2 ? "public Portal RSN and 80-byte wrapped payload" : mixed ? "mixed initial handshake" : "TKIP initial handshake");
    check((sta.tkip_diag & (WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK | WIFI_STA_DIAG_INSTALLED |
                            WIFI_STA_DIAG_FAILED | WIFI_STA_DIAG_PAIR_HW | WIFI_STA_DIAG_GROUP_HW | WIFI_STA_GTK_EVER_ACCEPTED |
                            WIFI_STA_GTK_EVER_FAILED)) ==
              (WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK | WIFI_STA_DIAG_INSTALLED |
               WIFI_STA_DIAG_PAIR_HW | WIFI_STA_DIAG_GROUP_HW | WIFI_STA_GTK_EVER_ACCEPTED) &&
          sta.tkip_m1 == 2u && sta.tkip_m2 == 2u && sta.tkip_m3 == 1u && sta.tkip_m4 == 1u && sta.tkip_m3_seen == 1u, "handshake diagnostic counts");
    if (result != 1) {
        printf("handshake setup stage %d\n", result);
        return;
    }
    check(sta.gtk_id == 2u && sta.gtk_present && sta.state == WIFI_STA_STATE_CONNECTED, "initial GTK index");
    check((sta.tkip_diag & (WIFI_STA_DIAG_PAIR_BYTES | WIFI_STA_DIAG_GROUP_BYTES)) ==
              (WIFI_STA_DIAG_PAIR_BYTES | WIFI_STA_DIAG_GROUP_BYTES),
          "pairwise and group hardware key bytes equal expected values");
    if (mixed == 2)
        check(sta.tkip_gtk_wrapped == 80u && sta.tkip_gtk_unwrapped == 72u && !sta.tkip_gtk_stage,
              "26-byte AP IE, 40-byte TKIP KDE and six zero pad bytes preserve exact lengths without disclosure");
    if (!mixed) {
        uint8_t directional[32];
        memcpy(directional, sta.ptk.tk, 16u);
        memcpy(directional + 16u, sta.ptk.tk + 24u, 8u);
        memcpy(directional + 24u, sta.ptk.tk + 16u, 8u);
        check(memcmp(sta.ptk.tk + 16u, sta.ptk.tk + 24u, 8u), "TKIP fixture has distinct TX/RX MIC halves");
        row(FM1_WIFI_PKEY(1), directional, "TKIP pairwise STA TX/RX to table TX/RX conversion");
    } else {
        uint8_t expected[32];
        memset(expected, 0, sizeof expected);
        memcpy(expected, sta.ptk.tk, 16u);
        row(FM1_WIFI_PKEY(1), expected, "CCMP key row preserved");
        check(number(FM1_WIFI_SKEY_MODE, 0u, writes_n) == 1u,
              "CCMP pairwise install has no shared-table side effect before the separate GTK install");
    }
    if (sta.group == WN_CIPHER_TKIP) {
        uint8_t directional[32];
        memcpy(directional, sta.gtk, 16u);
        memcpy(directional + 16u, sta.gtk + 24u, 8u);
        memcpy(directional + 24u, sta.gtk + 16u, 8u);
        row(FM1_WIFI_SKEY(2), directional, "TKIP SDK group RX/TX to table TX/RX conversion");
    } else {
        uint8_t expected[32] = {0};
        memcpy(expected, sta.gtk, 16u);
        row(FM1_WIFI_SKEY(2), expected, "CCMP GTK key and zero upper row");
    }
    check(word[FM1_WIFI_SKEY_MODE / 4u] == shared_mode(&sta), "negotiated shared mode only");
    check(word[FM1_WIFI_SIV(2) / 4u] == shared_iv(&sta) && !word[FM1_WIFI_SEIV(2) / 4u], "initial shared IV and key id");
    check(word[FM1_WIFI_IVEIV(1) / 4u] == 0x20000001u && !word[(FM1_WIFI_IVEIV(1) + 4u) / 4u], "initial pairwise TSC");
    if (!mixed)
        check(before(FM1_WIFI_WCID_ATTR(1), FM1_WIFI_IVEIV(1)) &&
              before(FM1_WIFI_IVEIV(1), FM1_WIFI_IVEIV(1) + 4u), "pairwise WCID mode then IV/EIV per SDK");
    check(number(FM1_WIFI_SKEY_MODE, 0, writes_n) == 1u &&
              before(FM1_WIFI_SKEY(2), FM1_WIFI_SKEY_MODE) &&
              before(FM1_WIFI_SKEY_MODE, FM1_WIFI_SIV(2)),
          "shared table, mode and initial IV per SDK WPAInstallSharedKey");
    m3_n = sta.mic_version == 1u ? 161u : initial_m3_len(&sta);
    memcpy(initial, m4, 99u);
    a = writes_n;
    out = 0u;
    check(wifi_sta_tkip_rx(&sta, m3, m3_n, r, &out) == 1 && out == 99u && !memcmp(r, initial, 99u) && writes_n == a, "initial M3 replay has no writes");
    for (i = 0; i < 32u; i++) {
        first[i] = second[i];
        different[i] = (uint8_t)(second[i] ^ 0x80u);
    }
    n = group(&sta, g, replay, id, first, sta.mic_version);
    a = writes_n;
    rekey_mode = word[FM1_WIFI_SKEY_MODE / 4u];
    check(wifi_sta_tkip_rx(&sta, g, n, r, &out) == 1 && out == 99u, "valid group rekey");
    check(number(FM1_WIFI_IVEIV(1), a, writes_n) == 0u && !number(FM1_WIFI_WCID_ATTR(1), a, writes_n), "group rekey never resets pair TSC");
    check(((uint32_t)r[5] << 8 | r[6]) == (sta.mic_version | SPEC_SECURE | SPEC_MIC) &&
          !(((uint32_t)r[5] << 8 | r[6]) & SPEC_PAIRWISE) && !r[97] && !r[98] && !r[7] && !r[8],
          "group response exact Secure, MIC and zero RSN Key Length");
    check(sta.tkip_last_info == ((0x1380u | sta.mic_version) + (id << 4u)) && !sta.tkip_reject &&
          sta.tkip_last_body == n && sta.tkip_last_data == n - 99u, "nonsecret group input diagnostics");
    check(sta.gtk_id == id && !memcmp(sta.gtk, first, 32u), "group replacement accepted");
    check((word[FM1_WIFI_SKEY_MODE / 4u] & (0xFu << (4u * id))) == shared_mode(&sta) &&
              (word[FM1_WIFI_SKEY_MODE / 4u] & ~(0xFu << (4u * id))) ==
                  (rekey_mode & ~(0xFu << (4u * id))),
          "replacement shared mode preserves the unrelated shared key mode");
    check(!memcmp(r + 9u, g + 9u, 8u) && sta.replay_cnt == replay,
          "group reply carries the authenticated replay counter");
    check(sta.tkip_group_rx == 1u && sta.tkip_group_tx == 1u, "accepted group diagnostic counts");
    out = 0u;
    a = writes_n;
    check(wifi_sta_tkip_rx(&sta, g, n, m2, &out) == 1 && out == 99u && !memcmp(r, m2, 99u) && writes_n == a, "same group retransmit sends exactly same M2");
    n = group(&sta, g, replay, id, different, sta.mic_version);
    out = 0u;
    check(wifi_sta_tkip_rx(&sta, g, n, r, &out) < 0 && out == 0u && writes_n == a, "replayed counter with different group key rejected");
    n = group(&sta, g, replay + 1u, id, first, sta.mic_version);
    g[81] ^= 1u;
    out = 0u;
    check(wifi_sta_tkip_rx(&sta, g, n, r, &out) < 0 && out == 0u && writes_n == a && sta.state == WIFI_STA_STATE_CONNECTED, "bad group MIC does not install or fail link");
    n = group(&sta, g, replay + 1u, id, first, sta.mic_version);
    g[5] |= 4u;
    out = 0u;
    check(wifi_sta_tkip_rx(&sta, g, n, r, &out) < 0 && out == 0u && writes_n == a &&
          sta.tkip_reject & (1u << WT_BAD_INFO), "group Error flag refused with safe reason");
    wifi_sta_set_test_mac_wr(0);
}
static uint32_t initial3(struct wifi_sta *sta, uint8_t m3[256], uint8_t m4[256])
{
    uint8_t m2[256];
    if (start(sta, T_RSN, sizeof T_RSN, m2, m3, m4) != 1)
        return 0;
    sta->state = WIFI_STA_STATE_WAIT_M3;
    sta->replay_cnt = 1u;
    sta->gtk_present = 0;
    sta->gtk_id = 0;
    memset(sta->gtk, 0, sizeof sta->gtk);
    if (decode(M3, m3) != 161u)
        return 0;
    put64(m3 + 9u, 3u);
    assert(!wifi_sta_tkip_mic(sta, m3, 161u, m3 + 81u));
    memcpy(m4, m3, 161u);
    return 161u;
}
static void reject_after_initial(const uint8_t m3[256], uint32_t n, const char *name)
{
    struct wifi_sta sta;
    uint8_t p[256], r[256], m4[256];
    memcpy(p, m3, n);
    (void)m4;
    if (begin(&sta, T_RSN, sizeof T_RSN, r, p) != 1) {
        check(0, "independent negative-test M1/M2 fixture");
        return;
    }
    sta.state = WIFI_STA_STATE_WAIT_M3;
    sta.replay_cnt = 1u;
    sta.gtk_present = 0;
    sta.gtk_id = 0;
    memset(sta.gtk, 0, sizeof sta.gtk);
    memcpy(p, m3, n);
    reset_log();
    if (!((const uint8_t *)sta.ptk.kck)[0]) {
        check(0, "negative-test KCK present");
        return;
    }
    assert(!wifi_sta_tkip_mic(&sta, p, n, p + 81u));
    {
        uint32_t out = 123u, a = writes_n;
        int result = wifi_sta_tkip_rx(&sta, p, n, r, &out);
        check(result < 0 && !out && !sta.gtk_present && !sta.gtk_id && sta.state == WIFI_STA_STATE_FAILED &&
              sta.tkip_reject &&
              !word[FM1_WIFI_WCID_ATTR(1) / 4u] && !word[FM1_WIFI_SKEY_MODE / 4u] && writes_n == a, name);
    }
}
static void reject_group(const struct wifi_sta *base, uint8_t g[256], uint32_t n, const char *name)
{
    struct wifi_sta sta = *base, want;
    uint8_t r[256];
    uint32_t out = 123u, a = writes_n;
    int result = wifi_sta_tkip_rx(&sta, g, n, r, &out);
    want = sta;
    want.tkip_last_info = base->tkip_last_info;
    want.tkip_last_body = base->tkip_last_body;
    want.tkip_last_data = base->tkip_last_data;
    want.tkip_reject = base->tkip_reject;
    want.tkip_gtk_stage = base->tkip_gtk_stage;
    want.tkip_gtk_wrapped = base->tkip_gtk_wrapped;
    want.tkip_gtk_unwrapped = base->tkip_gtk_unwrapped;
    check(result < 0 && !out && sta.tkip_reject && !memcmp(&want, base, sizeof want) && writes_n == a, name);
}
static void negatives(void)
{
    struct wifi_sta sta;
    uint8_t m3[256], p[256], m4[256], r[256], g[256], gtk[32] = {0};
    uint32_t n, out, i = 0;
    wifi_sta_set_test_mac_wr(record);
    reset_log();
    for (out = 0; out < 32; out++)
        gtk[out] = (uint8_t)(0x30 + out);
    out = 0u;
    n = initial3(&sta, m3, m4);
    check(n == 161u, "negative fixture valid before rejection");
    if (n != 1u)
        return;
    memcpy(p, m3, n);
    p[4] = 0xFEu;
    reject_after_initial(p, n, "wrong key descriptor rejected");
    memcpy(p, m3, n);
    p[97] = 0;
    p[98] = 1;
    p[2] = 0;
    p[3] = 96;
    reject_after_initial(p, 100u, "short truncated KeyData rejected");
    memcpy(p, m3, n);
    p[98] = 63u;
    reject_after_initial(p, n, "KeyData beyond body rejected");
    memcpy(p, m3, n);
    p[17] ^= 1;
    reject_after_initial(p, n, "ANonce mismatch rejected");
    memcpy(p, m3, n);
    p[5] = 0x13;
    p[6] = 0xCB;
    reject_after_initial(p, n, "wrong descriptor version rejected");
    memcpy(p, m3, n);
    p[81] ^= 1;
    {
        uint32_t a = writes_n, seen = sta.tkip_m3_seen, accepted = sta.tkip_m3;
        out = 123u;
        check(wifi_sta_tkip_rx(&sta, p, n, r, &out) < 0 && !out && !sta.gtk_present && sta.state == WIFI_STA_STATE_FAILED && writes_n == a, "bad initial MIC installs no key");
        check(sta.tkip_m3_seen == seen + 1u && sta.tkip_m3 == accepted,
              "bad MIC adds an M3 candidate, never an accepted M3");
    }
    memcpy(p, m3, n);
    p[101] = 4;
    reject_after_initial(p, n, "AP IE mismatch installs no key");
    memcpy(p, m3, n);
    put64(p + 9, 0);
    reject_after_initial(p, n, "older replay installs no key");
    memcpy(p, m3, n);
    p[122] = 0;
    reject_after_initial(p, n, "short GTK KDE installs no key");
    memcpy(p, m3, n);
    p[121] = 0x30;
    reject_after_initial(p, n, "wrong KDE descriptor installs no key");
    memcpy(p, m3, n);
    p[6] &= (uint8_t)~8u;
    put64(p + 9, sta.replay_cnt);
    reject_after_initial(p, n, "M3 without encrypted KeyData rejected");
    memcpy(p, m3, n);
    p[6] ^= 0x40u;
    reject_after_initial(p, n, "M3 with Install cleared rejected");
    n = initial3(&sta, m3, m4);
    sta.state = WIFI_STA_STATE_CONNECTED;
    reset_log();
    n = group(&sta, g, sta.replay_cnt + 1u, 2u, gtk, sta.mic_version);
    memcpy(p, g, n);
    p[6] = (p[6] & 0xF8u) | ((sta.mic_version ^ 1u) & 7u);
    reject_group(&sta, p, n, "wrong group version rejected");
    memcpy(p, g, n);
    p[2] = 0;
    p[3] = 133u;
    reject_group(&sta, p, n - 1u, "truncated group body rejected");
    memcpy(p, g, n);
    p[99] ^= 1;
    reject_group(&sta, p, n, "bad group unwrap does not alter state");
    memcpy(p, g, n);
    p[81] ^= 1;
    reject_group(&sta, p, n, "bad connected MIC preserves group and pairwise state");
    memcpy(p, g, n);
    p[5] &= (uint8_t)~0x10u;
    reject_group(&sta, p, n, "unencrypted group KeyData rejected");
        gtk[i] ^= 0xA5u;
    n = group(&sta, p, sta.replay_cnt + 1u, 3u, gtk, sta.mic_version);
    put64(p + 9, sta.replay_cnt);
    assert(!wifi_sta_tkip_mic(&sta, p, n, p + 81u));
    reject_group(&sta, p, n, "replayed group with changed KeyData rejected");
}
static void gtk_stage_case(const struct wifi_sta *base, const uint8_t m3[256], uint32_t n,
                           uint32_t stage, const char *name)
{
    struct wifi_sta sta = *base;
    uint8_t r[256];
    uint32_t out = 123u;
    int result;
    reset_log();
    result = wifi_sta_tkip_rx(&sta, m3, n, r, &out);
    check(result < 0 && !out && sta.state == WIFI_STA_STATE_FAILED &&
          sta.tkip_gtk_stage == stage && sta.tkip_gtk_wrapped == n - 99u && sta.tkip_reject == (1u << WT_BAD_GTK) &&
          (sta.tkip_diag & (WIFI_STA_DIAG_FAILED | WIFI_STA_GTK_EVER_FAILED | WIFI_STA_GTK_EVER_ACCEPTED)) ==
              (WIFI_STA_DIAG_FAILED | WIFI_STA_GTK_EVER_FAILED) &&
          sta.tkip_m3_seen == base->tkip_m3_seen + 1u && !sta.tkip_m3 && !sta.tkip_m4 && !sta.gtk_present &&
          !(sta.tkip_diag & (WIFI_STA_DIAG_GTK | WIFI_STA_DIAG_INSTALLED)) && !writes_n, name);
}

static void gtk_rewrap_case(const struct wifi_sta *base, const uint8_t *plain, uint32_t n,
                            uint32_t stage, const char *name)
{
    uint8_t p[256], wrapped[80];
    wc_aes_wrap(base->ptk.kek, plain, n, wrapped);
    frame(base, p, 0x13CAu, 2u, base->anonce, wrapped, n + 8u);
    gtk_stage_case(base, p, 107u + n, stage, name);
}

static void gtk_alignment_case(const struct wifi_sta *base, const uint8_t *plain, uint32_t end, uint32_t padding,
                               int accept, const char *name)
{
    struct wifi_sta sta = *base;
    uint8_t wrapped[56], key[32] = {0}, id = 0;
    uint32_t stage = accept == -1 ? WIFI_STA_GTK_KDE_INCOMPLETE : WIFI_STA_GTK_PADDING;
    int result;
    wc_aes_wrap(base->ptk.kek, plain, end + padding, wrapped);
    result = wt_gtk(&sta, wrapped, end + padding + 8u, 0, key, &id);
    if (accept > 0)
        check(!result && id == 2u && !memcmp(key, plain + 8u, 32u) && !sta.tkip_gtk_stage &&
              sta.tkip_gtk_wrapped == end + padding + 8u && sta.tkip_gtk_unwrapped == end + padding, name);
    else
        check(result < 0 && sta.tkip_gtk_stage == stage && sta.tkip_gtk_wrapped == end + padding + 8u &&
              sta.tkip_gtk_unwrapped == end + padding, name);
    wc_wipe(key, sizeof key);
}

static void gtk_alignment_rc4_case(const struct wifi_sta *base, const uint8_t *plain, uint32_t padding,
                                   int accept, const char *name)
{
    struct wifi_sta sta = *base;
    uint8_t packet[50u + 47u], key[32] = {0}, id = 0;
    uint32_t stage = accept == -1 ? WIFI_STA_GTK_KDE_INCOMPLETE : WIFI_STA_GTK_PADDING;
    int result;
    memset(packet, 0, sizeof packet);
    assert(wc_rsn_key_data(packet, base->ptk.kek, plain, 40u + padding, packet + 50u));
    sta.mic_version = 1u;
    result = wt_gtk(&sta, packet + 50u, 40u + padding, 0, key, &id);
    if (accept > 0)
        check(!result && id == 2u && !memcmp(key, plain + 8u, 32u) && !sta.tkip_gtk_stage &&
              sta.tkip_gtk_wrapped == 40u + padding && sta.tkip_gtk_unwrapped == 40u + padding, name);
    else
        check(result < 0 && sta.tkip_gtk_stage == stage && sta.tkip_gtk_wrapped == 40u + padding &&
              sta.tkip_gtk_unwrapped == 40u + padding, name);
    wc_wipe(key, sizeof key);
    wc_wipe(packet, sizeof packet);
}

static void gtk_portal_positive(const struct wifi_sta *base, const uint8_t *plain, uint32_t n, const char *name)
{
    struct wifi_sta sta = *base;
    uint8_t p[256], reply[256], wrapped[88];
    uint32_t out = 123u;
    int result;
    reset_log();
    wc_aes_wrap(base->ptk.kek, plain, n, wrapped);
    frame(base, p, 0x13CAu, 2u, base->anonce, wrapped, n + 8u);
    result = wifi_sta_tkip_rx(&sta, p, 107u + n, reply, &out);
    check(result == 1 && out == 99u &&
          sta.state == WIFI_STA_STATE_CONNECTED && sta.gtk_present && sta.tkip_gtk_wrapped == n + 8u &&
          sta.tkip_gtk_unwrapped == n && !sta.tkip_gtk_stage &&
          (sta.tkip_diag & (WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK | WIFI_STA_DIAG_INSTALLED |
                            WIFI_STA_GTK_EVER_ACCEPTED | WIFI_STA_GTK_EVER_FAILED)) ==
              (WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK | WIFI_STA_DIAG_INSTALLED | WIFI_STA_GTK_EVER_ACCEPTED), name);
}

static void gtk_stage_negatives(void)
{
    struct wifi_sta sta;
    uint32_t n, i, j;
    uint8_t m2[256], m3[256], p[256], plain[WIFI_STA_EAPOL_MAX], short_wrap[24], zero[16] = {0};
    reset_log();
    if (begin(&sta, PORTAL_RSN, sizeof PORTAL_RSN, m2, m3) != 1) {
        check(0, "public exact-shape fixture prepares GTK negatives");
        return;
    }
    memcpy(p, m3, 179u);
    p[99] ^= 1u;
    assert(!wifi_sta_tkip_mic(&sta, p, 179u, p + 81u));
    gtk_stage_case(&sta, p, 179u, WIFI_STA_GTK_UNWRAP_RETURN,
                   "AES unwrap integrity return is distinct from wrapped length failure");
    n = frame(&sta, p, 0x13CAu, 2u, sta.anonce, m3 + 99u, 8u);
    gtk_stage_case(&sta, p, n, WIFI_STA_GTK_UNWRAP_LENGTH,
                   "AES block alignment and minimum length are checked before unwrap");
    wc_aes_wrap(sta.ptk.kek, zero, sizeof zero, short_wrap);
    n = frame(&sta, p, 0x13CAu, 2u, sta.anonce, short_wrap, sizeof short_wrap);
    check(n == 123u, "24-byte AES unwrap input exact frame length");
    gtk_stage_case(&sta, p, n, WIFI_STA_GTK_AP_IE_LENGTH,
                   "short unwrapped AP RSN IE is distinct from a full-length mismatch");
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[22] ^= 1u;
    gtk_rewrap_case(&sta, plain, 72u, WIFI_STA_GTK_AP_IE_MISMATCH,
                    "complete AP RSN IE bytes are compared after successful unwrap");
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[31] = 2u;
    gtk_rewrap_case(&sta, plain, 72u, WIFI_STA_GTK_KDE_MISSING,
                    "a wrong GTK KDE selector is not accepted as another TKIP key source");
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[27] = 0xFFu;
    gtk_rewrap_case(&sta, plain, 72u, WIFI_STA_GTK_KDE_INCOMPLETE,
                    "truncated or overdeclared KDE is rejected without reading past the payload");
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[32] |= 0x80u;
    gtk_rewrap_case(&sta, plain, 72u, WIFI_STA_GTK_KDE_FLAGS,
                    "reserved GTK key ID and transmit flags remain invalid");
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[71] = 1u;
    gtk_rewrap_case(&sta, plain, 72u, WIFI_STA_GTK_PADDING,
                    "nonzero trailing bytes are not accepted as zero RFC3394 alignment padding");
    for (i = 1; i < 8u; i++) {
        char name[64];
        assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
        gtk_kde(plain, 2u, (const uint8_t[32]){0});
        if (i == 7u) {
            plain[40] = 0xDDu;
            for (j = 1; j < i; j++)
                plain[40u + j] = 0;
            gtk_alignment_rc4_case(&sta, plain, i, 1, "RFC3394 alignment padding 7 accepted");
            plain[40] = 0;
            plain[46] = 1u;
            gtk_alignment_rc4_case(&sta, plain, i, 0, "missing alignment marker 7 with nonzero tail rejected");
            plain[40] = 0xDDu;
            gtk_alignment_rc4_case(&sta, plain, i, 0, "nonzero alignment tail 7 with DD-zero marker rejected");
            plain[40] = 0xDDu;
            for (j = 1; j < i; j++)
                plain[40u + j] = 0;
            plain[46] = 1u;
            gtk_alignment_rc4_case(&sta, plain, i, 0, "nonzero DD-zero alignment tail 7 rejected");
            continue;
        }
        plain[40] = 1u;
        plain[41] = i == 7u ? 0u : (uint8_t)(6u - i);
        for (j = 0; j + i < 6u; j++)
            plain[42u + j] = 0;
        plain[48u - i] = 0xDDu;
        for (j = 1; j < i; j++)
            plain[48u - i + j] = 0;
        snprintf(name, sizeof name, "RFC3394 alignment padding %u accepted", (unsigned)i);
        gtk_alignment_case(&sta, plain, 48u - i, i, 1, name);
        if (i == 1u) {
            plain[47] = 0;
            gtk_alignment_case(&sta, plain, 47u, i, 1, "existing one zero trailing byte remains accepted");
            continue;
        }
        plain[48u - i] = 0;
        plain[47] = 1u;
        snprintf(name, sizeof name, "missing alignment marker %u with nonzero tail rejected", (unsigned)i);
        gtk_alignment_case(&sta, plain, 48u - i, i, 0, name);
        plain[48u - i] = 0xDDu;
        plain[47] = 1u;
        snprintf(name, sizeof name, "nonzero alignment tail %u rejected", (unsigned)i);
        gtk_alignment_case(&sta, plain, 48u - i, i, i < 3u ? -1 : 0, name);
    }
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[66] = 0xDDu;
    gtk_portal_positive(&sta, plain, 72u, "exact Portal DD-zero alignment padding accepted");
    assert(wc_aes_unwrap(sta.ptk.kek, m3 + 99u, 80u, plain));
    plain[66] = 1u;
    plain[67] = 2u;
    plain[68] = 0;
    plain[69] = 0;
    plain[70] = 0xDDu;
    plain[71] = 0;
    gtk_portal_positive(&sta, plain, 72u, "a genuine trailing TLV before alignment padding remains accepted");
}

static void prelink_call(void)
{
    struct wifi_sta s, *sta = &s;
    uint8_t p[256], r[256];
    uint32_t out = 123u, a = writes_n;
    wifi_sta_init(sta, (const uint8_t *)"\x02\x11\x22\x33\x44\x55", snonce);
    assert(!wifi_sta_set_security(sta, T_RSN, sizeof T_RSN, 1u));
    sta->state = WIFI_STA_STATE_WAIT_M1;

    memset(p, 0, sizeof p);
    p[0] = 2u;
    p[1] = 3u;
    p[3] = 95u;
    p[4] = 2u;
    p[5] = 0x13u;
    p[6] = 0x82u;
    p[9 + 7] = 2u;
    check(wifi_sta_tkip_rx(sta, p, 99u, r, &out) < 0 && !out && writes_n == a && sta->state == WIFI_STA_STATE_WAIT_M1,
          "pre-link group message does not derive a key");
}
static void clear_reset(void)
{
    struct wifi_sta sta;
    uint8_t m2[256], m3[256], m4[256], key[32];
    uint32_t i, a, intact = 1u;
    memset(key, 0x5Au, sizeof key);
    reset_log();
    fm1_wifi_key_wr32(FM1_WIFI_PKEY(0), key);
    fm1_wifi_key_wr32(FM1_WIFI_PKEY(2), key);
    fm1_wifi_key_wr32(FM1_WIFI_SKEY(3), key);
    {
        int result = start(&sta, T_RSN, sizeof T_RSN, m2, m3, m4);
        check(result == 1, "clear-test initial handshake");
        if (result != 1) {
            printf("clear-test setup stage %d\n", result);
            return;
        }
    }
    a = writes_n;
    wifi_sta_clear_session_keys(&sta);
    check(writes_n == a + 24u, "extended clear has bounded register count");
    for (i = 0; i < 8u; i++) {
        intact &= writes_n > a + i && records[a + i] == FM1_WIFI_PKEY(1) + 4u * i;
        intact &= writes_n > a + 8u + i && records[a + 8u + i] == FM1_WIFI_SKEY(sta.gtk_id) + 4u * i;
        intact &= !word[FM1_WIFI_PKEY(1) / 4u + i] && !word[FM1_WIFI_SKEY(sta.gtk_id) / 4u + i];
        intact &= word[FM1_WIFI_PKEY(0) / 4u + i] == le32(key + 4u * i) && word[FM1_WIFI_PKEY(2) / 4u + i] == le32(key + 4u * i);
        intact &= word[FM1_WIFI_SKEY(3) / 4u + i] == le32(key + 4u * i);
    }
    check(intact && !word[FM1_WIFI_WCID_ATTR(1) / 4u] && !word[FM1_WIFI_SKEY_MODE / 4u], "extended clear preserves adjacent rows and resets negotiated entry");
}
static void selected_ccmp(void)
{
    struct wifi_sta sta;
    struct wn_ap ap = {0};
    uint8_t beacon[42 + sizeof C_RSN] = {0}, m2[256], m3[256], m4[256], again[256], pair[32] = {0}, adjacent[32];
    uint32_t n, out = 0, a, i, other;
    int result;
    memcpy(beacon + 16, "\x00\x14\x6c\xe6\xb0\x20", 6u);
    beacon[0] = 0x80u;
    beacon[34] = 0x10u;
    beacon[36] = 0u;
    beacon[37] = 4u;
    memcpy(beacon + 38, "test", 4u);
    memcpy(beacon + 42, C_RSN, sizeof C_RSN);
    check(wn_parse_beacon(beacon, sizeof beacon, 1u, -40, &ap) && ap.rsn_len == sizeof C_RSN &&
          wn_rsn_select(ap.rsn, ap.rsn_len, 1u, 0, 0) == WN_PS_CCMP,
          "pure CCMP beacon fixture");
    if (ap.rsn_len != sizeof C_RSN)
        return;
    reset_log();
    result = begin(&sta, ap.rsn, ap.rsn_len, m2, m3);
    check(result == 1 && sta.pairwise == WN_CIPHER_CCMP && sta.group == WN_CIPHER_CCMP,
          "pure CCMP production fixture");
    if (result != 1 || sta.group != WN_CIPHER_CCMP || sta.pairwise != WN_CIPHER_CCMP)
        return;
    n = initial_m3_len(&sta);
    result = wifi_sta_rx_eapol(&sta, m3, n, m4, &out);
    check(result == 1 && out == 99u && sta.state == WIFI_STA_STATE_CONNECTED,
          "selected CCMP M3 production dispatch");
    if (result != 1 || out != 99u || sta.state != WIFI_STA_STATE_CONNECTED)
        return;
    check(sta.gtk_present && sta.gtk_id == 2u, "selected CCMP authenticated GTK");
    if (!sta.gtk_present)
        return;
    memcpy(pair, sta.ptk.tk, 16u);
    row(FM1_WIFI_PKEY(1), pair, "selected CCMP pairwise PTK");
    row(FM1_WIFI_SKEY(sta.gtk_id), sta.gtk, "selected CCMP M3 shared GTK");
    check((word[FM1_WIFI_SKEY_MODE / 4u] & (0xFu << (4u * sta.gtk_id))) ==
              (uint32_t)FM1_WIFI_CIPHER_CCMP << (4u * sta.gtk_id),
          "selected CCMP M3 hardware group mode");
    check(word[FM1_WIFI_WCID_ATTR(1) / 4u] == (FM1_WIFI_CIPHER_CCMP << 1u | 1u) &&
          (sta.tkip_diag & (WIFI_STA_DIAG_PAIR_BYTES | WIFI_STA_DIAG_GROUP_BYTES |
                            WIFI_STA_DIAG_PAIR_HW | WIFI_STA_DIAG_GROUP_HW)) ==
              (WIFI_STA_DIAG_PAIR_BYTES | WIFI_STA_DIAG_GROUP_BYTES |
               WIFI_STA_DIAG_PAIR_HW | WIFI_STA_DIAG_GROUP_HW),
          "selected CCMP hardware read-back");
    a = writes_n;
    out = 0;
    result = wifi_sta_rx_eapol(&sta, m3, n, again, &out);
    check(result == 1 && out == 99u && !memcmp(m4, again, 99u) && writes_n == a,
          "selected CCMP M3 replay responds without reinstalling keys");
    memset(adjacent, 0x5Au, sizeof adjacent);
    other = sta.gtk_id == 3u ? 2u : 3u;
    fm1_wifi_key_wr32(FM1_WIFI_SKEY(other), adjacent);
    a = writes_n;
    wifi_sta_clear_session_keys(&sta);
    check(writes_n == a + 24u, "CCMP session clear has bounded register count");
    for (i = 0; i < 8u; i++)
        check(!word[(FM1_WIFI_PKEY(1) + 4u * i) / 4u] &&
              !word[(FM1_WIFI_SKEY(sta.gtk_id) + 4u * i) / 4u] &&
              word[(FM1_WIFI_SKEY(other) + 4u * i) / 4u] == le32(adjacent + 4u * i),
              "CCMP clear resets only the negotiated key rows");
    check(!word[FM1_WIFI_WCID_ATTR(1) / 4u] &&
          (word[FM1_WIFI_SKEY_MODE / 4u] & (0xFu << (4u * sta.gtk_id))) == 0,
          "CCMP clear resets negotiated modes");
}
static void selected_ccmp_readback_failure(void)
{
    struct wifi_sta sta;
    uint8_t m2[256], m3[256], m4[256];
    uint32_t out = 123u;
    int result;
    reset_log();
    if (begin(&sta, C_RSN, sizeof C_RSN, m2, m3) != 1) {
        check(0, "CCMP read-back negative fixture");
        return;
    }
    bad_shared_mode = 1;
    result = wifi_sta_rx_eapol(&sta, m3, initial_m3_len(&sta), m4, &out);
    bad_shared_mode = 0;
    check(result < 0 && !out && sta.state == WIFI_STA_STATE_FAILED &&
          !(sta.tkip_diag & WIFI_STA_DIAG_INSTALLED),
          "CCMP shared mode read-back failure rejects connection");
}
static void selected(void)
{
    struct wifi_sta sta;
    uint8_t b[128];
    uint32_t n;
    wifi_sta_init(&sta, (const uint8_t *)"\x02\x11\x22\x33\x44\x55", snonce);
    check(!wifi_sta_set_security(&sta, PORTAL_RSN, sizeof PORTAL_RSN, 1u) && sta.pairwise == WN_CIPHER_CCMP &&
          sta.group == WN_CIPHER_TKIP && sta.rsn_len == 22u && sta.ap_rsn_len == sizeof PORTAL_RSN &&
          memcmp(sta.rsn, M_RSN, 22u) == 0 && memcmp(sta.ap_rsn, PORTAL_RSN, sizeof PORTAL_RSN) == 0, "CCMP preference and separate selected/AP IE");
    memcpy(sta.ssid, "test", 4u);
    sta.ssid_len = 4u;
    n = wifi_sta_build_assoc_req(&sta, b);
    check(n >= 22u && !memcmp(b + n - 22u, M_RSN, 22u), "association advertises only selected suites");
    check(wifi_sta_set_security(&sta, T_RSN, sizeof T_RSN, 0u) < 0, "default refuses TKIP");
    check(wifi_sta_set_security(&sta, PORTAL_RSN, sizeof PORTAL_RSN - 1u, 1u) < 0, "station refuses truncated RSN");
}
int main(void)
{
    uint8_t gtk[32], i;
    wifi_sta_set_test_mac_wr(record);
    wifi_sta_set_test_mac_rd(record_read);
    selected();
    selected_ccmp();
    selected_ccmp_readback_failure();
    for (i = 0; i < 32u; i++)
        gtk[i] = (uint8_t)(0x30u + i);
    broadcast(gtk, 1u, 3u, 0);
    broadcast(gtk, 1u, 3u, 2);
    broadcast(gtk, 3u, 3u, 1);
    broadcast(gtk, 2u, 3u, 0);
    negatives();
    gtk_stage_negatives();
    prelink_call();
    clear_reset();
    printf("TKIP station tests: %d failed\n", failures);
    return failures ? 1 : 0;
}
