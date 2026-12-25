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
static const uint8_t A_RSN[] = {48,24,1,0,0,15,172,2,2,0,0,15,172,2,0,15,172,4,1,0,0,15,172,2,0,0};
static const char PTK[] = "96d85f1140d2feeb40474eacea3d278e66c7885a1100ba6cfe7dd4025229b23f56664da6c9d8d0621ce3b826e8a23d71c9e379152933d9bfe5192fd53a9ba43f";
static const char M2[] = "0103007502010900000000000000000001a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0000000000000000000000000000000000000000000000000000000000000000d3c5313ca7ba7142e4a99ce086c0e4f7001630140100000fac020100000fac020100000fac020000";
static const char M3[] = "0103009d0213c900000000000000000002101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f0000000000000000000000000000000000000000000000000000000000000000f2f6853f8df0b270923465a5a69315ca003e2ef4cab71442d9e84b0f38538e954e0235e98c52caafa2afd737d31a9972f1b8c391c896e4289346ebcdb60766a75668327b2e5f9b7b45afae4b8551570e";
static const char M4_MIC[] = "a37c949046c6f7d6ad696b6ee327dce1";
#define SPEC_PAIRWISE 0x08u
#define SPEC_MIC 0x100u
#define SPEC_SECURE 0x200u
#define SPEC_ACK 0x80u
static uint32_t records[2048], word[0x7100 / 4u], used[0x7100 / 4u];
static uint32_t writes_n;
static int failures;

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
    check(writes_n < 2048u, "bounded write log");
    if (writes_n < 2048u)
        records[writes_n++] = r;
}
static uint32_t number(uint32_t r, uint32_t a, uint32_t b)
{
    uint32_t n = 0, i;
    for (i = a; i < b; i++)
        n += records[i] == r;
    return n;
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
static uint32_t frame(struct wifi_sta *sta, uint8_t *out, uint32_t info, uint32_t replay,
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
static int begin(struct wifi_sta *sta, const uint8_t *rsn, uint32_t rsn_len,
                 uint8_t m2[256], uint8_t m3[256])
{
    uint8_t anonce[32], m1[256], expected[256], m2_again[256];
    uint32_t i, n, out = 0u, out_again = 0u;
    uint8_t pmk[32];
    wifi_sta_init(sta, (const uint8_t *)"\x02\x11\x22\x33\x44\x55", snonce);
    for (i = 0; i < 32u; i++) {
        anonce[i] = (uint8_t)(0x10u + i);
        pmk[i] = (uint8_t)i;
    }
    wifi_sta_set_pmk(sta, pmk, (const uint8_t *)"test", 4u);
    wifi_sta_set_ap(sta, (const uint8_t *)"\x00\x14\x6c\xe6\xb0\x20");
    if (wifi_sta_set_security(sta, rsn, rsn_len, 1u) || sta->rsn_len != 22u)
        return -1;
    if (frame(sta, m1, 0x88u | sta->mic_version, 1u, anonce, 0, 0u) != 99u ||
        wifi_sta_tkip_rx(sta, m1, 99u, m2, &out) != 1 || out != 121u)
        return -2;
    if (wifi_sta_tkip_rx(sta, m1, 99u, m2_again, &out_again) != 1 || out_again != out ||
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
        uint8_t plain[64] = {0}, wrapped[72];
        gtk_kde(plain + 22u, 2u, (const uint8_t[32]){0});
        memcpy(plain, rsn, rsn_len);
        for (i = 0; i < 32u; i++)
            plain[30u + i] = (uint8_t)i;
        wc_aes_wrap(sta->ptk.kek, plain, 64u, wrapped);
        frame(sta, m3, 0x13CAu, 2u, anonce, wrapped, 72u);
        n = 171u;
    }
    return n == 161u || n == 171u ? 1 : -8;
}
static int start(struct wifi_sta *sta, const uint8_t *rsn, uint32_t rsn_len,
                 uint8_t m2[256], uint8_t m3[256], uint8_t m4[256])
{
    uint8_t expected[256];
    uint32_t n, out = 0u;
    int result = begin(sta, rsn, rsn_len, m2, m3);
    if (result != 1)
        return result;
    n = sta->mic_version == 1u ? 161u : 171u;
    check(((uint32_t)m2[5] << 8 | m2[6]) == (sta->mic_version | SPEC_PAIRWISE | SPEC_MIC) &&
          !(((uint32_t)m2[5] << 8 | m2[6]) & (SPEC_ACK | SPEC_SECURE)), "M2 exact Pairwise and MIC spec flags");
    out = 0u;
    if (wifi_sta_tkip_rx(sta, m3, n, m4, &out) != 1 || out != 99u)
        return -5;
    check(((uint32_t)m4[5] << 8 | m4[6]) == (sta->mic_version | SPEC_MIC | SPEC_SECURE) &&
          !(((uint32_t)m4[5] << 8 | m4[6]) & (SPEC_PAIRWISE | SPEC_ACK)), "M4 exact Secure and MIC spec flags");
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
        expected[6] = 1u;
        expected[16] = 2u;
        decode(M4_MIC, expected + 81u);
        check(!memcmp(m4, expected, 99u), "independent M4 bytes");
        if (memcmp(m4, expected, 99u))
            return -6;
    } else {
        uint8_t mic[16];
        assert(!wifi_sta_tkip_mic(sta, m4, 99u, mic));
        check(m4[5] == 3u && m4[6] == 2u && !m4[97] && !m4[98], "mixed M4 header semantics");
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
    gtk_kde(plain, id, gtk);
    if (version == 1u) {
        out[49] = 0x31u;
        assert(wc_rsn_key_data(out + 49u, sta->ptk.kek, plain, 40u, wrapped));
        n = 40u;
    } else {
        memset(wrapped, 0, sizeof wrapped);
        wc_aes_wrap(sta->ptk.kek, plain, 40u, wrapped);
        n = 48u;
    }
    n = frame(sta, out, 0x1380u | version | (id << 4u), replay, 0, wrapped, n);
    out[49] = 0x31u;
    assert(!wifi_sta_tkip_mic(sta, out, n, out + 81u));
    return n;
}
static void row(uint32_t r, const uint8_t raw[32], const char *name)
{
    uint8_t packed[32];
    uint32_t i;
    memcpy(packed, raw, 16u);
    memcpy(packed + 16u, raw + 24u, 8u);
    memcpy(packed + 24u, raw + 16u, 8u);
    for (i = 0; i < 8u; i++)
        check(used[(r + 4u * i) / 4u] && word[(r + 4u * i) / 4u] == le32(packed + 4u * i), name);
}
static void broadcast(const uint8_t second[32], uint32_t id, uint32_t replay, int mixed)
{
    struct wifi_sta sta;
    uint8_t m2[256], m3[256], m4[256], g[256], r[256], initial[99];
    uint8_t first[32], different[32];
    uint32_t n, out = 0u, a, i;
    int result;
    reset_log();
    wifi_sta_set_test_mac_wr(record);
    result = start(&sta, mixed ? M_RSN : T_RSN, 22u, m2, m3, m4);
    check(result == 1, mixed ? "mixed initial handshake" : "TKIP initial handshake");
    check(sta.tkip_diag == (WIFI_STA_DIAG_PTK | WIFI_STA_DIAG_GTK | WIFI_STA_DIAG_INSTALLED) &&
          sta.tkip_m1 == 2u && sta.tkip_m2 == 2u && sta.tkip_m3 == 1u && sta.tkip_m4 == 1u && sta.tkip_m3_seen == 1u, "handshake diagnostic counts");
    if (result != 1) {
        printf("handshake setup stage %d\n", result);
        return;
    }
    check(sta.gtk_id == 2u && sta.gtk_present && sta.state == WIFI_STA_STATE_CONNECTED, "initial GTK index");
    if (!mixed)
        row(FM1_WIFI_PKEY(1), (const uint8_t *)sta.ptk.tk, "TKIP directional pairwise row");
    else {
        uint8_t expected[32] = {0};
        memcpy(expected, sta.ptk.tk, 16u);
        row(FM1_WIFI_PKEY(1), expected, "CCMP key row preserved");
    }
    row(FM1_WIFI_SKEY(2), sta.gtk, "TKIP directional shared row");
    check(word[FM1_WIFI_SKEY_MODE / 4u] == FM1_WIFI_CIPHER_TKIP << (4u * sta.gtk_id), "installed shared mode only");
    check(word[FM1_WIFI_SIV(2) / 4u] == 0xA0000001u && !word[FM1_WIFI_SEIV(2) / 4u], "initial shared IV and key id");
    check(word[FM1_WIFI_IVEIV(1) / 4u] == 0x20000001u && !word[(FM1_WIFI_IVEIV(1) + 4u) / 4u], "initial pairwise TSC");
    memcpy(initial, m4, 99u);
    a = writes_n;
    out = 0u;
    check(wifi_sta_tkip_rx(&sta, m3, mixed ? 171u : 161u, r, &out) == 1 && out == 99u && !memcmp(r, initial, 99u) && writes_n == a, "initial M3 replay has no writes");
    for (i = 0; i < 32u; i++) {
        first[i] = second[i];
        different[i] = (uint8_t)(second[i] ^ 0x80u);
    }
    n = group(&sta, g, replay, id, first, sta.mic_version);
    a = writes_n;
    check(wifi_sta_tkip_rx(&sta, g, n, r, &out) == 1 && out == 99u, "valid group rekey");
    check(number(FM1_WIFI_IVEIV(1), a, writes_n) == 0u && !number(FM1_WIFI_WCID_ATTR(1), a, writes_n), "group rekey never resets pair TSC");
    check(((uint32_t)r[5] << 8 | r[6]) == (sta.mic_version | SPEC_SECURE | SPEC_MIC) &&
          !r[97] && !r[98] && !r[7] && !r[8], "group response exact Secure and MIC spec flags");
    check(sta.tkip_last_info == ((0x1380u | sta.mic_version) + (id << 4u)) && !sta.tkip_reject &&
          sta.tkip_last_body == n && sta.tkip_last_data == n - 99u, "nonsecret group input diagnostics");
    check(sta.gtk_id == id && !memcmp(sta.gtk, first, 32u), "group replacement accepted");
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
    if (n != 161u)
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
static void selected(void)
{
    struct wifi_sta sta;
    uint8_t b[128];
    uint32_t n;
    wifi_sta_init(&sta, (const uint8_t *)"\x02\x11\x22\x33\x44\x55", snonce);
    check(!wifi_sta_set_security(&sta, A_RSN, sizeof A_RSN, 1u) && sta.pairwise == WN_CIPHER_CCMP &&
          sta.group == WN_CIPHER_TKIP && sta.rsn_len == 22u && sta.ap_rsn_len == sizeof A_RSN &&
          memcmp(sta.rsn, M_RSN, 22u) == 0 && memcmp(sta.ap_rsn, A_RSN, sizeof A_RSN) == 0, "CCMP preference and separate selected/AP IE");
    memcpy(sta.ssid, "test", 4u);
    sta.ssid_len = 4u;
    n = wifi_sta_build_assoc_req(&sta, b);
    check(n >= 22u && !memcmp(b + n - 22u, M_RSN, 22u), "association advertises only selected suites");
    check(wifi_sta_set_security(&sta, T_RSN, sizeof T_RSN, 0u) < 0, "default refuses TKIP");
    check(wifi_sta_set_security(&sta, A_RSN, sizeof A_RSN - 1u, 1u) < 0, "station refuses truncated RSN");
}
int main(void)
{
    uint8_t gtk[32], i;
    wifi_sta_set_test_mac_wr(record);
    selected();
    for (i = 0; i < 32u; i++)
        gtk[i] = (uint8_t)(0x30u + i);
    broadcast(gtk, 1u, 3u, 0);
    broadcast(gtk, 3u, 3u, 1);
    broadcast(gtk, 2u, 3u, 0);
    negatives();
    prelink_call();
    clear_reset();
    printf("TKIP station tests: %d failed\n", failures);
    return failures ? 1 : 0;
}
