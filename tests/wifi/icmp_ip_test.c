/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
#include <stdio.h>
#include <string.h>
#include "wifi_ip.h"
#define FM1_WIFI_FRAME_MAX 576u
#define CHK(x) do { if (!(x)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)
#define LOCAL_IP 0x0A00010Au
#define PEER_IP 0x0A00012Au
static const uint8_t local_mac[6] = { 2, 0, 0, 0, 0, 0x10 };
static const uint8_t peer_mac[6] = { 2, 0, 0, 0, 0, 0x2a };
static const uint8_t bssid[6] = { 2, 0, 0, 0, 0, 0x99 };
static unsigned events;
static wifi_ip_echo_event_t last;
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint16_t sum(const void *vp, unsigned n)
{
    const uint8_t *p = vp;
    uint32_t s = 0;
    while (n > 1) { s += (unsigned)p[0] << 8 | p[1]; p += 2; n -= 2; }
    if (n) s += (unsigned)p[0] << 8;
    while (s >> 16) s = (s & 0xffffu) + (s >> 16);
    return (uint16_t)~s;
}
static void on_echo(const wifi_ip_echo_event_t *e, void *ctx)
{
    (void)ctx;
    events++;
    last = *e;
}
static unsigned request(uint8_t f[1024], unsigned payload, unsigned ihl, unsigned total, uint32_t dst)
{
    static uint8_t llc[8] = { 0xaa, 0xaa, 3, 0, 0, 0, 8, 0 };
    unsigned i, icmp_n = total >= ihl + 8u ? total - ihl : 8u;
    memset(f, 0, 1024);
    f[0] = 0x08;
    f[1] = 0x01;
    memcpy(f + 10, peer_mac, 6);
    memcpy(f + 24, llc, 8);
    f[32] = (uint8_t)(0x40u | ihl / 4u);
    put16(f + 34, total);
    f[40] = 64;
    f[41] = 1;
    put32(f + 44, PEER_IP);
    put32(f + 48, dst);
    f[32 + ihl] = 8;
    f[32 + ihl + 1] = 0;
    put16(f + 32 + ihl + 4, 0x1234);
    put16(f + 32 + ihl + 6, 0x0042);
    for (i = 0; i + 8u < icmp_n; i++)
        f[32 + ihl + 8 + i] = (uint8_t)(i * 37u + 3u);
    put16(f + 32 + ihl + 2, sum(f + 32 + ihl, icmp_n));
    put16(f + 42, sum(f + 32, ihl));
    return 32u + total + (icmp_n >= ihl + 8u && payload > icmp_n - 8u ? payload - (icmp_n - 8u) : 0u);
}
static int reply_ok(const uint8_t *tx, unsigned n, unsigned payload)
{
    CHK(n == 60u + payload);
    CHK((tx[0] & 0x0cu) == 0x08u);
    CHK(tx[1] == 0x01);
    CHK(memcmp(tx + 16, peer_mac, 6) == 0);
    CHK(memcmp(tx + 10, local_mac, 6) == 0);
    CHK(tx[32] == 0x45);
    CHK(be32(tx + 44) == LOCAL_IP && be32(tx + 48) == PEER_IP);
    CHK(tx[40] == 64 && tx[41] == 1 && sum(tx + 32, 20) == 0);
    CHK(tx[52] == 0 && tx[53] == 0 && sum(tx + 52, 8 + payload) == 0);
    CHK(tx[56] == 0x12 && tx[57] == 0x34 && tx[58] == 0 && tx[59] == 0x42);
    return 0;
}
int main(void)
{
    struct wifi_ip ip;
    uint8_t f[1024], old[1024], tx[700];
    uint32_t out = 999;
    unsigned n, i;
    memset(&ip, 0, sizeof ip);
    wifi_ip_init(&ip, local_mac, bssid, 0);
    ip.dhcp_state = WIFI_IP_DHCP_BOUND;
    ip.ip = LOCAL_IP;
    CHK(ip.ap == 0);
    wifi_ip_set_echo_event_handler(&ip, on_echo, &events);
    n = request(f, 56, 20, 84, LOCAL_IP);
    CHK(wifi_ip_early_filter(&ip, f, n) == 1);
    CHK(wifi_ip_rx_frame(&ip, f, n, 1234567, tx, sizeof tx, &out) == 1);
    CHK(reply_ok(tx, out, 56) == 0);
    CHK(events == 1 && last.src_ip == PEER_IP && last.payload_len == 56 && last.sequence == 0x42 && last.now_us == 1234567);
    memcpy(old, tx + 32, 84);
    put32(f + 44, PEER_IP + 1);
    put16(f + 42, 0); put16(f + 42, sum(f + 32, 20));
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == 1);
    CHK(events == 2 && last.src_ip == PEER_IP + 1 && last.payload_len == 56);
    CHK(memcmp(old + 12, tx + 44, 4) == 0);
    n = request(f, 17, 24, 49, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == 1 && events == 3 && last.payload_len == 17);
    CHK(sum(tx + 32, 20) == 0 && sum(tx + 52, 25) == 0);
    n = request(f, WIFI_IP_ICMP_MAX_LEN - 8, 20, WIFI_IP_ICMP_MAX_LEN + 20, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == 1 && out == 32 + 20 + WIFI_IP_ICMP_MAX_LEN);
    CHK(last.payload_len == WIFI_IP_ICMP_MAX_LEN - 8);
    CHK(wifi_ip_early_filter(&ip, f, n - 1) == 1);
    CHK(wifi_ip_rx_frame(&ip, f, n - 1, 0, tx, sizeof tx, &out) == -1 && events == 4);
#define REJECT(condition, previous, expected_events) do { \
    memcpy(old, f, sizeof old); n = previous; condition; \
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == 0); \
    CHK(events == expected_events); memcpy(f, old, sizeof old); \
} while (0)
    REJECT((f[32 + 20] = 0, put16(f + 54, sum(f + 52, 8 + WIFI_IP_ICMP_MAX_LEN - 8))), n, 4U);
    REJECT((f[32 + 20] = 8, f[32 + 21] = 1, put16(f + 54, sum(f + 52, 8 + WIFI_IP_ICMP_MAX_LEN - 8))), n, 4U);
    REJECT((f[32 + 20] = 13, put16(f + 54, sum(f + 52, 8 + WIFI_IP_ICMP_MAX_LEN - 8))), n, 4U);
    REJECT((f[32 + 48] ^= 1, put16(f + 42, 0), put16(f + 42, sum(f + 32, 20))), n, 4U);
    REJECT((f[32 + 55] ^= 1), n, 4U);
    REJECT((f[32 + 35] ^= 1), n, 4U);
    REJECT((f[38] = 0, f[39] = 1), n, 4U);
    CHK(f[41] == 1);
    f[41] = 17;
    put16(f + 42, 0);
    put16(f + 42, sum(f + 32, 20));
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == -1);
    CHK(events == 4);
    memcpy(f, old, sizeof old);
#undef REJECT
    n = request(f, 56, 16, 72, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == -1 && events == 4);
    n = request(f, 0, 20, 16, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == -1 && events == 4);
    n = request(f, 0, 20, 24, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == -1 && events == 4);
    n = request(f, 56, 64, 120, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == -1 && events == 4);
    CHK(wifi_ip_rx_frame(&ip, 0, 0, 0, tx, sizeof tx, &out) == -1);
    CHK(wifi_ip_rx_frame(0, f, n, 0, tx, sizeof tx, &out) == -1);
    CHK(wifi_ip_early_filter(&ip, f, 0) == 0);
    for (i = 0; i < 64; i++) {
        n = request(f, 56, 20, 84, LOCAL_IP);
        (void)wifi_ip_rx_frame(&ip, f, i, 0, tx, sizeof tx, &out);
    }
    CHK(events == 4);
    wifi_ip_ap_init(&ip, local_mac, LOCAL_IP, 0);
    wifi_ip_set_echo_event_handler(&ip, on_echo, &events);
    n = request(f, 0, 20, 28, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == 1 && out == 60);
    CHK(events == 5 && last.payload_len == 0 && tx[1] == 0x02);
    n = request(f, 0, 20, 600, LOCAL_IP);
    CHK(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &out) == -1 && out == 0 && events == 5);
    printf("ok icmp: STA/AP replies, IPv4/ICMP validation, payload events\n");
    return 0;
}
