/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
/* Strict RSN IE containment, suite selection and session-dependent TKIP opt-in tests. */
#include "../../wifi/wifi_nets.c"
#include <assert.h>
#include <stdio.h>

static const uint8_t ccmp[] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
static const uint8_t tkip[] = {48,20,1,0,0,15,172,2,1,0,0,15,172,2,1,0,0,15,172,2,0,0};
static const uint8_t mixed[] = {48,20,1,0,0,15,172,2,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
static const uint8_t multi[] = {48,24,1,0,0,15,172,2,2,0,0,15,172,2,0,15,172,4,1,0,0,15,172,2,0,0};
static int fails;
static void check(int yes, const char *name)
{
    if (!yes) {
        printf("FAIL %s\n", name);
        fails++;
    }
}
static void chooses(const uint8_t *ie, uint32_t n, int allowed, int result, uint8_t p, uint8_t g, const char *name)
{
    uint8_t a = 99, b = 99;
    int got = wn_rsn_select(ie, n, allowed, &a, &b);
    check(got == result && a == p && b == g, name);
}
int main(void)
{
    uint8_t p[80], f[160];
    struct wn_ap ap;
    uint32_t i, n;
    int pass;
    chooses(ccmp, sizeof ccmp, 0, WN_PS_CCMP, 4, 4, "CCMP default");
    chooses(tkip, sizeof tkip, 0, 0, 99, 99, "TKIP refused by default");
    chooses(tkip, sizeof tkip, 1, WN_PS_TKIP, 2, 2, "TKIP explicit");
    chooses(mixed, sizeof mixed, 0, 0, 99, 99, "TKIP group remains opt-in");
    chooses(mixed, sizeof mixed, 1, WN_PS_TKIP_CCMP, 4, 2, "CCMP pairwise with TKIP group");
    memcpy(p, tkip, sizeof tkip);
    p[13] = 4;
    chooses(p, sizeof tkip, 1, WN_PS_TKIP_CCMP, 4, 2, "CCMP never downgraded");
    chooses(multi, sizeof multi, 1, WN_PS_TKIP_CCMP, 4, 2, "mixed AP chooses CCMP");
    chooses(multi, sizeof multi, 0, 0, 99, 99, "mixed group remains opt-in");
    memcpy(p, ccmp, sizeof ccmp);
    p[13] = 2;
    chooses(p, sizeof ccmp, 1, 0, 99, 99, "TKIP pairwise with CCMP group rejected");
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < sizeof ccmp; i++)
            check(!wn_rsn_select(ccmp, i, pass, 0, 0), "truncated canonical IE");
        memcpy(p, ccmp, sizeof ccmp);
        p[8] = 0;
        check(!wn_rsn_select(p, sizeof ccmp, pass, 0, 0), "zero pair count");
        p[8] = 0xff;
        check(!wn_rsn_select(p, sizeof ccmp, pass, 0, 0), "overrun pair count");
        memcpy(p, ccmp, sizeof ccmp);
        p[14] = 0;
        check(!wn_rsn_select(p, sizeof ccmp, pass, 0, 0), "zero AKM count");
        p[14] = 0xff;
        check(!wn_rsn_select(p, sizeof ccmp, pass, 0, 0), "overrun AKM count");
        memcpy(p, ccmp, sizeof ccmp);
        p[19] = 1;
        check(!wn_rsn_select(p, sizeof ccmp, pass, 0, 0), "enterprise AKM");
        p[19] = 8;
        chooses(p, sizeof ccmp, pass, 0, 99, 99, "SAE-only AKM");
        memcpy(p, ccmp, sizeof ccmp);
        p[20] = 0x40;
        check(!wn_rsn_select(p, sizeof ccmp, pass, 0, 0), "PMF required");
        p[20] = 0x80;
        chooses(p, sizeof ccmp, pass, WN_PS_CCMP, 4, 4, "PMF capable optional");
        memcpy(p, ccmp, sizeof ccmp);
        p[1] = 21;
        check(!wn_rsn_select(p, 23, pass, 0, 0), "short reserved trailing bytes");
        memcpy(p, ccmp, sizeof ccmp);
        p[1] = 23;
        p[22] = 1;
        p[23] = 0;
        check(!wn_rsn_select(p, 24, pass, 0, 0), "truncated PMKID count");
        memcpy(p, ccmp, sizeof ccmp);
        p[1] = 38;
        p[22] = 1;
        p[23] = 0;
        memset(p + 24, 0, 16);
        chooses(p, 40, pass, WN_PS_CCMP, 4, 4, "one complete PMKID");
        p[15] = 15;
        check(!wn_rsn_select(p, 40, pass, 0, 0), "non-RSN OUI rejected");
    }
    check(!wn_rsn_select(0, sizeof ccmp, 1, 0, 0), "null IE refused");
    check(!wn_parse_beacon((const uint8_t *)"P", 0, 1, -30, &ap), "short beacon refused");
    memset(p, 63, sizeof p);
    p[0] = 48;
    p[1] = 54;
    p[2] = 1;
    p[3] = 0;
    memcpy(p + 4, ccmp + 4, 4);
    p[8] = 16;
    p[9] = 0;
    check(!wn_rsn_select(p, 56, 1, 0, 0), "bounded pair suite count");
    n = 0;
    f[n++] = 0x80;
    memset(f + n, 1, 35);
    n += 35;
    f[n++] = 0;
    f[n++] = 1;
    f[n++] = 'x';
    memcpy(f + n, multi, sizeof multi);
    n += sizeof multi;
    i = wn_parse_beacon(f, n, 1, -30, &ap);
    check(i && ap.sec == WN_SEC_PSK && ap.rsn_len == sizeof multi &&
          ap.rsn_size == sizeof multi && !memcmp(ap.rsn, multi, sizeof multi), "beacon retains full AP RSN");
    if (!i || ap.sec != WN_SEC_PSK || ap.rsn_len != sizeof multi || memcmp(ap.rsn, multi, sizeof multi))
        printf("beacon diagnostic: parsed=%u sec=%u len=%u size=%u copied=%u n=%u ie=%u/%u ssid=%u/%u\n", (unsigned)i, ap.sec, ap.rsn_len, ap.rsn_size,
               (unsigned)!memcmp(ap.rsn, multi, sizeof multi), (unsigned)n, f[39], f[40], f[37], f[38]);
    memcpy(p, tkip, sizeof tkip);
    memcpy(p + 4, "\0\x50\xf2\2", 4);
    check(!wn_rsn_select(p, sizeof tkip, 1, 0, 0), "WPA1 group descriptor rejected");
    printf("TKIP RSN tests: %s\n", fails ? "FAIL" : "ok");
    return fails ? 1 : 0;
}
