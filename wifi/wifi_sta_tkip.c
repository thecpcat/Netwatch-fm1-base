/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
/* Explicitly opted-in RSN TKIP. Included after wifi_sta.c and wifi_nets.c in the firmware and host tests. */
#define WIFI_STA_TKIP
#include "wifi_sta.h"
#include "wifi_nets.h"
#include "fm1_wifi.h"
#ifndef __PI32V2__
#include <string.h>
#endif


#define WT_PAIR_MASK ~(uint32_t)7u
#define WT_GROUP_MASK ~(7u | 0x30u)

enum { WT_BAD_FRAME, WT_BAD_BODY, WT_BAD_INFO, WT_BAD_M1,
       WT_BAD_M3, WT_BAD_MIC, WT_BAD_GTK, WT_BAD_GROUP };

static uint32_t wt_u16(const uint8_t *p) { return (uint32_t)p[0] << 8 | p[1]; }
static void wt_w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint64_t wt_u64(const uint8_t *p)
{
    uint64_t v = 0;
    uint32_t i;
    for (i = 0; i < 8u; i++)
        v = v << 8 | p[i];
    return v;
}
static int wt_is_tkip(const struct wifi_sta *sta)
{
    return sta && (sta->group == WN_CIPHER_TKIP || sta->group == WN_CIPHER_CCMP) &&
           (sta->pairwise == WN_CIPHER_TKIP || sta->pairwise == WN_CIPHER_CCMP);
}

int wifi_sta_set_security(struct wifi_sta *sta, const uint8_t *rsn_ie, uint32_t len, int tkip)
{
    uint8_t pairwise = 0, group = 0;
    uint32_t count, i, suite = 0, skip;
    if (!sta || !rsn_ie || len > sizeof sta->rsn || !wn_rsn_select(rsn_ie, len, tkip, &pairwise, &group) ||
            (pairwise == WN_CIPHER_TKIP && group != WN_CIPHER_TKIP) || (group == WN_CIPHER_TKIP && !tkip))
        return -1;
    memcpy(sta->ap_rsn, rsn_ie, len);
    sta->ap_rsn_len = len;
    count = (uint32_t)rsn_ie[8] | (uint32_t)rsn_ie[9] << 8;
    for (i = 0; i < count; i++)
        if (!memcmp(rsn_ie + 10u + 4u * i, pairwise == WN_CIPHER_CCMP ? "\0\17\254\4" : "\0\17\254\2", 4u))
            suite = 10u + 4u * i;
    if (!suite)
        return -1;
    memcpy(sta->rsn, rsn_ie, 10u);
    memcpy(sta->rsn + 10u, rsn_ie + suite, 4u);
    memcpy(sta->rsn + 14u, rsn_ie + 10u + 4u * count, len - 10u - 4u * count);
    skip = 4u * (count - 1u);
    sta->rsn[1] = (uint8_t)(rsn_ie[1] - skip);
    sta->rsn[8] = 1u;
    sta->rsn[9] = 0u;
    sta->rsn_len = len - skip;
    sta->pairwise = pairwise;
    sta->group = group;
    sta->mic_version = pairwise == WN_CIPHER_TKIP ? 1u : 2u;
    sta->tkip_gtk_stage = 0;
    sta->tkip_gtk_wrapped = sta->tkip_gtk_unwrapped = 0;
    sta->gtk_ver = 0;
    sta->gtk_present = 0;
    sta->gtk_id = 0;
    memset(sta->gtk, 0, sizeof sta->gtk);
    return 0;
}

uint32_t wifi_sta_copy_selected_rsn_ie(const struct wifi_sta *sta, uint8_t *out, uint32_t cap)
{
    if (!sta || !sta->rsn_len)
        return wifi_sta_copy_rsn_ie(out, cap);
    if (out && cap >= sta->rsn_len)
        memcpy(out, sta->rsn, sta->rsn_len);
    return sta->rsn_len;
}

int wifi_sta_tkip_mic(const struct wifi_sta *sta, const uint8_t *pkt, uint32_t len, uint8_t mic[16])
{
    uint8_t copy[WIFI_STA_EAPOL_MAX], digest[20];
    if (!sta || !pkt || !mic || len < 99u || len > sizeof copy)
        return -1;
    memcpy(copy, pkt, len);
    memset(copy + 81u, 0, 16u);
    if (sta->mic_version == 1u)
        wc_hmac_md5(sta->ptk.kck, 16u, copy, len, mic);
    else {
        wc_hmac_sha1(sta->ptk.kck, 16u, copy, len, digest);
        memcpy(mic, digest, 16u);
    }
    wc_wipe(copy, sizeof copy);
    wc_wipe(digest, sizeof digest);
    return 0;
}

static int wt_verify(const struct wifi_sta *sta, const uint8_t *pkt, uint32_t len)
{
    uint8_t mic[16];
    uint32_t i;
    uint8_t diff = 0;
    if (wifi_sta_tkip_mic(sta, pkt, len, mic))
        return -1;
    for (i = 0; i < 16u; i++)
        diff |= mic[i] ^ pkt[81u + i];
    wc_wipe(mic, sizeof mic);
    return diff ? -1 : 0;
}

static void wt_derive64(struct wifi_sta *sta)
{
    uint8_t ptk[64];
    wifi_sta_derive_ptk_ext(sta->pmk, sta->mac, sta->bssid, sta->snonce, sta->anonce, ptk, sizeof ptk);
    memcpy(&sta->ptk, ptk, sizeof sta->ptk);
    wc_wipe(ptk, sizeof ptk);
}

static int wt_gtk_bad(struct wifi_sta *sta, uint32_t stage, uint8_t plain[WIFI_STA_EAPOL_MAX], uint8_t key[32])
{
    sta->tkip_gtk_stage = (uint8_t)stage;
    wc_wipe(key, 32u);
    wc_wipe(plain, WIFI_STA_EAPOL_MAX);
    return -1;
}

static int wt_gtk(struct wifi_sta *sta, const uint8_t *data, uint32_t n, int pairwise,
                  uint8_t gtk[32], uint8_t *key_id)
{
    uint8_t plain[WIFI_STA_EAPOL_MAX], key[32];
    uint32_t i, o = 0, found = 0;
    memset(plain, 0, sizeof plain);
    memset(key, 0, sizeof key);
    memset(gtk, 0, 32u);
    sta->tkip_gtk_stage = 0;
    sta->tkip_gtk_wrapped = n;
    sta->tkip_gtk_unwrapped = 0;
    if (!data || !key_id || !n || n > sizeof plain)
        return wt_gtk_bad(sta, WIFI_STA_GTK_UNWRAP_LENGTH, plain, key);
    if (sta->mic_version == 1u) {
        if (!wc_rsn_key_data(data - 50u, sta->ptk.kek, data, n, plain))
            return wt_gtk_bad(sta, WIFI_STA_GTK_UNWRAP_RETURN, plain, key);
    } else {
        if (n < 24u || n % 8u)
            return wt_gtk_bad(sta, WIFI_STA_GTK_UNWRAP_LENGTH, plain, key);
        if (!wc_aes_unwrap(sta->ptk.kek, data, n, plain))
            return wt_gtk_bad(sta, WIFI_STA_GTK_UNWRAP_RETURN, plain, key);
        n -= 8u;
    }
    sta->tkip_gtk_unwrapped = n;
    if (pairwise) {
        if (n < sta->ap_rsn_len)
            return wt_gtk_bad(sta, WIFI_STA_GTK_AP_IE_LENGTH, plain, key);
        if (memcmp(plain, sta->ap_rsn, sta->ap_rsn_len))
            return wt_gtk_bad(sta, WIFI_STA_GTK_AP_IE_MISMATCH, plain, key);
        o = sta->ap_rsn_len;
    }
    while (o < n) {
        if (n - o <= 7u && plain[o] == 0xDDu && (n - o == 1u || plain[o + 1u] == 0u)) {
            for (i = o; i < n; i++)
                if (plain[i] != (i == o ? 0xDDu : 0u))
                    return wt_gtk_bad(sta, WIFI_STA_GTK_PADDING, plain, key);
            o = n;
            break;
        }
        if (n - o <= 7u && !plain[o]) {
            for (i = o; i < n && !plain[i]; i++)
                ;
            if (i == n) {
                o = n;
                break;
            }
            return wt_gtk_bad(sta, WIFI_STA_GTK_PADDING, plain, key);
        }
        if (n - o < 2u)
            return wt_gtk_bad(sta, WIFI_STA_GTK_KDE_INCOMPLETE, plain, key);
        i = plain[o + 1u];
        if (i > n - o - 2u)
            return wt_gtk_bad(sta, WIFI_STA_GTK_KDE_INCOMPLETE, plain, key);
        if (!found && i == (sta->group == WN_CIPHER_TKIP ? 38u : 22u) && plain[o] == 0xDDu &&
            !memcmp(plain + o + 2u, "\0\17\254\1", 4u)) {
            uint32_t id = plain[o + 6u] & 3u;
            if (id < 1u || id > 3u || (plain[o + 6u] & 0xF8u))
                return wt_gtk_bad(sta, WIFI_STA_GTK_KDE_FLAGS, plain, key);
            memcpy(key, plain + o + 8u, sta->group == WN_CIPHER_TKIP ? 32u : 16u);
            *key_id = (uint8_t)id;
            found = 1u;
        }
        o += 2u + i;
    }
    if (!found)
        return wt_gtk_bad(sta, WIFI_STA_GTK_KDE_MISSING, plain, key);
    memcpy(gtk, key, 32u);
    wc_wipe(key, sizeof key);
    wc_wipe(plain, sizeof plain);
    return 0;
}

static int wt_key_equal(uint32_t reg, const uint8_t key[32])
{
    uint32_t i, w, diff = 0;
    for (i = 0; i < 32u; i += 4u) {
        w = fm1_wifi_mac_rd(reg + i);
        diff |= w ^ ((uint32_t)key[i] | (uint32_t)key[i + 1u] << 8 |
                     (uint32_t)key[i + 2u] << 16 | (uint32_t)key[i + 3u] << 24);
    }
    return !diff;
}

static int wt_install_group(const struct wifi_sta *sta)
{
    uint8_t group[32];
    uint32_t mode;
    int match = 0;
    if (!sta || sta->gtk_id < 1u || sta->gtk_id > 3u ||
        (sta->group != WN_CIPHER_TKIP && sta->group != WN_CIPHER_CCMP))
        return 0;
    memset(group, 0, sizeof group);
    memcpy(group, sta->gtk, 16u);
    if (sta->group == WN_CIPHER_TKIP) {
        memcpy(group + 16u, sta->gtk + 24u, 8u);
        memcpy(group + 24u, sta->gtk + 16u, 8u);
    }
    mode = fm1_wifi_mac_rd(FM1_WIFI_SKEY_MODE) & ~(0xFu << (4u * sta->gtk_id));
    mode |= (sta->group == WN_CIPHER_TKIP ? FM1_WIFI_HW_CIPHER_TKIP : FM1_WIFI_CIPHER_CCMP) << (4u * sta->gtk_id);
    fm1_wifi_key_wr32(FM1_WIFI_SKEY(sta->gtk_id), group);
    fm1_wifi_mac_wr(FM1_WIFI_SKEY_MODE, mode);
    fm1_wifi_mac_wr(FM1_WIFI_SIV(sta->gtk_id), 0x20000001u | (uint32_t)sta->gtk_id << 30u);
    fm1_wifi_mac_wr(FM1_WIFI_SEIV(sta->gtk_id), 0u);
    match = wt_key_equal(FM1_WIFI_SKEY(sta->gtk_id), group);
    wc_wipe(group, sizeof group);
    return match;
}

static int wt_install_pair(const struct wifi_sta *sta)
{
    uint8_t pair[32];
    memset(pair, 0, sizeof pair);
    memcpy(pair, sta->ptk.tk, 16u);
    if (sta->pairwise == WN_CIPHER_TKIP) {
        memcpy(pair + 16u, sta->ptk.tk + 24u, 8u);
        memcpy(pair + 24u, sta->ptk.tk + 16u, 8u);
    }
    fm1_wifi_addr_wr(FM1_WIFI_WCID_ADDR(1), sta->bssid, 0u);
    fm1_wifi_key_wr32(FM1_WIFI_PKEY(1), pair);
    fm1_wifi_mac_wr(FM1_WIFI_WCID_ATTR(1), (sta->pairwise == WN_CIPHER_TKIP ? FM1_WIFI_HW_CIPHER_TKIP : FM1_WIFI_CIPHER_CCMP) << 1 | 1u);
    fm1_wifi_mac_wr(FM1_WIFI_IVEIV(1), 0x20000001u);
    fm1_wifi_mac_wr(FM1_WIFI_IVEIV(1) + 4u, 0);
    int match = wt_key_equal(FM1_WIFI_PKEY(1), pair);
    wc_wipe(pair, sizeof pair);
    return match;
}

uint32_t wifi_sta_tkip_install_hw_keys(const struct wifi_sta *sta)
{
    uint32_t mode;
    if (!sta || (sta->group != WN_CIPHER_TKIP && sta->group != WN_CIPHER_CCMP) ||
        !sta->gtk_present || sta->gtk_id < 1u || sta->gtk_id > 3u)
        return 0;
    if ((sta->pairwise != WN_CIPHER_TKIP && sta->pairwise != WN_CIPHER_CCMP) || !wt_install_pair(sta))
        return 0;
    mode = (sta->pairwise == WN_CIPHER_TKIP ? FM1_WIFI_HW_CIPHER_TKIP : FM1_WIFI_CIPHER_CCMP) << 1u | 1u;
    if (fm1_wifi_mac_rd(FM1_WIFI_WCID_ATTR(1)) != mode || !wt_install_group(sta))
        return 0;
    mode = sta->group == WN_CIPHER_TKIP ? FM1_WIFI_HW_CIPHER_TKIP : FM1_WIFI_CIPHER_CCMP;
    if (((fm1_wifi_mac_rd(FM1_WIFI_SKEY_MODE) >> (4u * sta->gtk_id)) & 0xFu) != mode)
        return WIFI_STA_DIAG_PAIR_BYTES;
    return WIFI_STA_DIAG_PAIR_BYTES | WIFI_STA_DIAG_GROUP_BYTES;
}

static uint32_t wt_reply(const struct wifi_sta *sta, const uint8_t *in, uint8_t *out, int kind)
{
    uint32_t n = kind == 1 ? 99u + sta->rsn_len : 99u;
    uint32_t info = sta->mic_version | 0x100u | (kind == 0 ? 0x208u : kind == 1 ? 0x8u : 0x200u);
    if (n > WIFI_STA_EAPOL_MAX)
        return 0;
    memset(out, 0, n);
    out[0] = 1u;
    out[1] = 3u;
    wt_w16(out + 2u, n - 4u);
    out[4] = 2u;
    wt_w16(out + 7u, 0u);
    wt_w16(out + 5u, info);
    memcpy(out + 9u, in + 9u, 8u);
    if (kind == 1) {
        memcpy(out + 17u, sta->snonce, 32u);
        wt_w16(out + 97u, sta->rsn_len);
        memcpy(out + 99u, sta->rsn, sta->rsn_len);
    }
    return wifi_sta_tkip_mic(sta, out, n, out + 81u) ? 0u : n;
}

static int wt_fail(struct wifi_sta *sta)
{
    memset(sta->gtk, 0, sizeof sta->gtk);
    memset(&sta->ptk, 0, sizeof sta->ptk);
    sta->gtk_present = 0;
    sta->gtk_id = 0;
    sta->state = WIFI_STA_STATE_FAILED;
    sta->tkip_diag |= WIFI_STA_DIAG_FAILED | WIFI_STA_GTK_EVER_FAILED;
    return -1;
}

static int wt_bad(struct wifi_sta *sta, uint32_t reason)
{
    sta->tkip_reject |= 1u << reason;
    return sta->state == WIFI_STA_STATE_WAIT_M3 ? wt_fail(sta) : -1;
}

void wifi_sta_clear_session_keys(const struct wifi_sta *sta)
{
    uint32_t group;
    if (!sta || (sta->group != WN_CIPHER_TKIP && sta->group != WN_CIPHER_CCMP)) {
        wifi_sta_clear_hw_keys();
        return;
    }
    fm1_wifi_key_wr32(FM1_WIFI_PKEY(1), 0);
    if (sta->gtk_id >= 1u && sta->gtk_id <= 3u) {
        group = sta->gtk_id;
        fm1_wifi_key_wr32(FM1_WIFI_SKEY(group), 0);
        fm1_wifi_mac_wr(FM1_WIFI_SKEY_MODE, fm1_wifi_mac_rd(FM1_WIFI_SKEY_MODE) & ~(0xFu << (4u * group)));
        fm1_wifi_mac_wr(FM1_WIFI_SIV(group), 0u);
        fm1_wifi_mac_wr(FM1_WIFI_SEIV(group), 0u);
    }
    fm1_wifi_mac_wr(FM1_WIFI_WCID_ADDR(1) + 4u, 0);
    fm1_wifi_mac_wr(FM1_WIFI_WCID_ADDR(1), 0);
    fm1_wifi_mac_wr(FM1_WIFI_WCID_ATTR(1), 0);
    fm1_wifi_mac_wr(FM1_WIFI_IVEIV(1), 0);
    fm1_wifi_mac_wr(FM1_WIFI_IVEIV(1) + 4u, 0);
}

static int wt_reject(uint8_t *gtk)
{
    if (gtk)
        wc_wipe(gtk, 32u);
    return -1;
}

int wifi_sta_tkip_rx(struct wifi_sta *sta, const uint8_t *pkt, uint32_t len, uint8_t *out, uint32_t *out_len)
{
    uint8_t gtk[32], id = 0;
    uint32_t body, info, data_len;
    uint64_t replay;
    int retransmitted, changed, pairwise;
    if (!sta || !wt_is_tkip(sta) || !pkt || !out || !out_len)
        return -1;
    *out_len = 0;
    if (len < 99u || pkt[1] != 3u || (pkt[0] != 1u && pkt[0] != 2u) || pkt[4] != 2u)
        return wt_bad(sta, WT_BAD_FRAME);
    body = wt_u16(pkt + 2u) + 4u;
    sta->tkip_last_body = body;
    if (body != len || body > WIFI_STA_EAPOL_MAX)
        return wt_bad(sta, WT_BAD_BODY);
    info = wt_u16(pkt + 5u);
    data_len = wt_u16(pkt + 97u);
    sta->tkip_last_info = info;
    sta->tkip_last_data = data_len;
    replay = wt_u64(pkt + 9u);
    if ((info & 7u) != sta->mic_version || data_len != body - 99u)
        return wt_bad(sta, WT_BAD_INFO);
    if (info & 0x700u & ~0x300u)
        return wt_bad(sta, WT_BAD_INFO);
    pairwise = info & 8u;
    if (pairwise && !(info & 0x100u)) {
        if (len != 99u || (info & WT_PAIR_MASK) != 0x88u || (info & 0x30u) || !sta->rand)
            return wt_bad(sta, WT_BAD_M1);
        if (sta->state == WIFI_STA_STATE_WAIT_M1 ||
            (sta->state == WIFI_STA_STATE_WAIT_M3 && replay == sta->replay_cnt && !memcmp(pkt + 17u, sta->anonce, 32u))) {
            if (sta->state == WIFI_STA_STATE_WAIT_M1) {
                memcpy(sta->anonce, pkt + 17u, 32u);
                sta->rand(sta->snonce, 32u);
            }
            wt_derive64(sta);
            sta->tkip_diag |= WIFI_STA_DIAG_PTK;
            sta->tkip_m1++;
            sta->replay_cnt = replay;
            *out_len = wt_reply(sta, pkt, out, 1);
            if (!*out_len)
                return wt_fail(sta);
            sta->tkip_m2++;
            sta->state = WIFI_STA_STATE_WAIT_M3;
            return 1;
        }
        return -1;
    }
    if (pairwise) {
        if ((info & 0x80u) && sta->state == WIFI_STA_STATE_WAIT_M3)
            sta->tkip_m3_seen++;           /* received: before detailed M3 fields, MIC and GTK parsing */
        retransmitted = replay == sta->replay_cnt;
        if ((info & WT_PAIR_MASK) != 0x13C8u ||
            (sta->state != WIFI_STA_STATE_WAIT_M3 && sta->state != WIFI_STA_STATE_CONNECTED) ||
            !data_len || memcmp(pkt + 17u, sta->anonce, 32u) || replay < sta->replay_cnt ||
            (!retransmitted && sta->state == WIFI_STA_STATE_CONNECTED) ||
            (retransmitted && sta->state != WIFI_STA_STATE_CONNECTED))
            return wt_bad(sta, WT_BAD_M3);
        if (wt_verify(sta, pkt, len))
            return wt_bad(sta, WT_BAD_MIC);
        if (wt_gtk(sta, pkt + 99u, data_len, 1, gtk, &id))
            return wt_bad(sta, WT_BAD_GTK);
        sta->tkip_diag |= WIFI_STA_GTK_EVER_ACCEPTED;
        changed = id != sta->gtk_id || memcmp(gtk, sta->gtk, sizeof gtk);
        if (retransmitted && changed)
            return wt_bad(sta, WT_BAD_M3);
        if (!retransmitted) {
            memcpy(sta->gtk, gtk, sizeof gtk);
            sta->tkip_diag |= WIFI_STA_DIAG_GTK;
            sta->tkip_m3++;
            sta->gtk_id = id;
            sta->gtk_present = 1;
            sta->gtk_ver = 1;
            sta->replay_cnt = replay;
        }
        *out_len = wt_reply(sta, pkt, out, 0);
        if (!*out_len) {
            return wt_fail(sta);
        }
        sta->tkip_m4++;
        if (!retransmitted) {
            uint32_t installed = wifi_sta_tkip_install_hw_keys(sta);
            sta->tkip_diag |= installed;
            if (installed != (WIFI_STA_DIAG_PAIR_BYTES | WIFI_STA_DIAG_GROUP_BYTES)) {
                *out_len = 0;
                return wt_fail(sta);
            }
            sta->tkip_diag |= WIFI_STA_DIAG_INSTALLED;
            if ((fm1_wifi_mac_rd(FM1_WIFI_WCID_ATTR(1)) &&
                 (sta->pairwise == WN_CIPHER_TKIP
                      ? ((fm1_wifi_mac_rd(FM1_WIFI_WCID_ATTR(1)) >> 1u) & 7u) == FM1_WIFI_HW_CIPHER_TKIP
                      : ((fm1_wifi_mac_rd(FM1_WIFI_WCID_ATTR(1)) >> 1u) & 7u) == FM1_WIFI_CIPHER_CCMP)))
                sta->tkip_diag |= WIFI_STA_DIAG_PAIR_HW;
            if (((fm1_wifi_mac_rd(FM1_WIFI_SKEY_MODE) >> (4u * sta->gtk_id)) & 0xFu) ==
                (sta->group == WN_CIPHER_TKIP ? (uint32_t)FM1_WIFI_HW_CIPHER_TKIP : (uint32_t)FM1_WIFI_CIPHER_CCMP))
                sta->tkip_diag |= WIFI_STA_DIAG_GROUP_HW;
            sta->state = WIFI_STA_STATE_CONNECTED;
        }
        wc_wipe(gtk, sizeof gtk);
        return 1;
    }
    retransmitted = replay == sta->replay_cnt;
    if (sta->state != WIFI_STA_STATE_CONNECTED || (info & WT_GROUP_MASK) != 0x1380u ||
        !data_len || replay < sta->replay_cnt)
        return wt_bad(sta, WT_BAD_GROUP);
    if (wt_verify(sta, pkt, len) || wt_gtk(sta, pkt + 99u, data_len, 0, gtk, &id) || id != ((info >> 4u) & 3u)) {
        sta->tkip_reject |= 1u << WT_BAD_GTK;
        return wt_reject(gtk);
    }
    changed = id != sta->gtk_id || memcmp(gtk, sta->gtk, sizeof gtk);
    if (retransmitted && changed)
        return wt_bad(sta, WT_BAD_GROUP);
    if (!retransmitted) {
        memcpy(sta->gtk, gtk, sizeof gtk);
        sta->gtk_id = id;
        sta->gtk_present = 1;
        sta->gtk_ver = 1;
        sta->tkip_group_rx++;
        sta->replay_cnt = replay;
    }
    *out_len = wt_reply(sta, pkt, out, 2);
    wc_wipe(gtk, sizeof gtk);
    if (!*out_len)
        return -1;
    sta->tkip_group_tx++;
    if (!retransmitted) {
        uint32_t mode = sta->group == WN_CIPHER_TKIP ? FM1_WIFI_HW_CIPHER_TKIP : FM1_WIFI_CIPHER_CCMP;
        if (!wt_install_group(sta) ||
            ((fm1_wifi_mac_rd(FM1_WIFI_SKEY_MODE) >> (4u * sta->gtk_id)) & 0xFu) != mode) {
            *out_len = 0;
            return wt_fail(sta);
        }
    }
    return 1;
}
