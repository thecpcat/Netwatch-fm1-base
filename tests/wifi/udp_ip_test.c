/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Netwatch contributors */
#include "wifi_ip.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static unsigned accepted;
static uint16_t delivered_port;
static uint32_t delivered_len;
static wifi_ip_dhcp_event_t dhcp_seen[3];
static uint32_t dhcp_count;
static void put16(uint8_t *p, uint32_t n);
static void put32(uint8_t *p, uint32_t n);
static uint16_t sum16(const uint8_t *p, uint32_t n);
static uint32_t get32(const uint8_t *p);
static uint32_t packet(uint8_t *f, uint16_t dport, uint32_t payload);

static void observe_dhcp(const wifi_ip_dhcp_event_t *event, void *ctx)
{
    (void)ctx;
    assert(dhcp_count < 3u);
    dhcp_seen[dhcp_count++] = *event;
}

static const uint8_t *dhcp_option(const uint8_t *f, uint32_t n, uint8_t want, uint8_t *length)
{
    uint32_t o = 300u;
    *length = 0;
    while (o < n && f[o] != 255u) {
        uint8_t len;
        if (!f[o]) {
            o++;
            continue;
        }
        if (o + 2u > n)
            return 0;
        len = f[o + 1u];
        if (o + 2u + len > n)
            return 0;
        if (f[o] == want) {
            *length = len;
            return f + o + 2u;
        }
        o += 2u + (uint32_t)len;
    }
    return 0;
}

static void require_hostname(const uint8_t *f, uint32_t n)
{
    uint8_t length;
    const uint8_t *value = dhcp_option(f, n, 12u, &length);
    assert(value && length == 9u && !memcmp(value, "FM-1 ABCD", 9u));
}

static void test_dhcp_events(const struct wifi_ip *base)
{
    static const uint8_t cookie[4] = {0x63, 0x82, 0x53, 0x63};
    struct wifi_ip ip = *base;
    uint8_t f[400], tx[WIFI_IP_DHCP_TX_LEN];
    uint32_t tx_len = 0, n;
    memset(&ip.ports, 0, sizeof ip.ports);
    ip.dhcp_xid = 0x12345678u;
    wifi_ip_set_dhcp_event_handler(&ip, 0, 0);
    wifi_ip_set_dhcp_event_handler(&ip, observe_dhcp, 0);
    n = packet(f, WIFI_IP_DHCP_PORT_CLIENT, 248u);
    memset(f + 60, 0, 248u);
    f[60] = 2u;
    put32(f + 64, ip.dhcp_xid);
    put32(f + 76, 0x0a000001u);
    memcpy(f + 296, cookie, sizeof cookie);
    f[300] = 53u;
    f[301] = 1u;
    f[302] = 2u;
    f[303] = 54u;
    f[304] = 4u;
    put32(f + 305, 0x0a000002u);
    f[309] = 255u;
    n += 6u;
    put16(f + 34, 282u);
    put16(f + 56, 262u);
    put16(f + 42, 0);
    put16(f + 42, sum16(f + 32, 20));
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    assert(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &tx_len) == 1);
    assert(dhcp_count == 1u && dhcp_seen[0].type == 2u);
    assert(dhcp_seen[0].src_ip == 0x0a000002u && dhcp_seen[0].offered_ip == 0x0a000001u);
    assert(dhcp_seen[0].payload_len == 254u && ip.dhcp_state == WIFI_IP_DHCP_REQUESTING);
    assert(tx_len == 327u);
    require_hostname(tx, tx_len);
    n -= 6u;
    memcpy(f + 303, f + 309, 1u);
    put16(f + 34, 276u);
    put16(f + 56, 256u);
    put16(f + 42, 0);
    put16(f + 42, sum16(f + 32, 20));
    f[302] = 5u;
    assert(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &tx_len) == 0);
    assert(dhcp_count == 2u && dhcp_seen[1].type == 5u && ip.ip == 0x0a000001u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_BOUND);
    ip.dhcp_state = WIFI_IP_DHCP_REQUESTING;
    f[302] = 6u;
    assert(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &tx_len) == 1);
    assert(dhcp_count == 3u && dhcp_seen[2].type == 6u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_DISCOVERING && ip.ip == 0 && ip.gw == 0);
    assert(tx_len == 321u && tx[302] == 1u);
    require_hostname(tx, tx_len);
    put32(f + 64, ip.dhcp_xid + 1u);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &tx_len) == 0);
    assert(dhcp_count == 3u);
    put32(f + 64, ip.dhcp_xid);
    memset(f + 296, 0, sizeof cookie);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, tx, sizeof tx, &tx_len) == 0);
    assert(dhcp_count == 3u);
}

static uint32_t last_address;
static unsigned address_events;

static void observe_address(void *ctx, uint32_t address)
{
    (void)ctx;
    last_address = address;
    address_events++;
}

static uint32_t dhcp_reply(uint8_t *f, const struct wifi_ip *ip, uint8_t type, uint32_t address,
                           uint32_t lease, uint32_t t1, uint32_t t2)
{
    static const uint8_t codes[3] = {51u, 58u, 59u};
    uint32_t values[3];
    uint8_t *body = f + 60;
    uint32_t offset = 240;
    uint32_t i;
    values[0] = lease;
    values[1] = t1;
    values[2] = t2;
    packet(f, WIFI_IP_DHCP_PORT_CLIENT, 240u);
    /* FromDS: the AP relays the DHCP server's frame to the station. */
    f[1] = 2u;
    memcpy(f + 4, ip->mac, 6);
    memcpy(f + 10, ip->bssid, 6);
    memcpy(f + 16, "\x02\x08\x09\x0a\x0b\x0c", 6);
    put16(f + 52, WIFI_IP_DHCP_PORT_SERVER);
    memset(body, 0, 240u);
    body[0] = 2u;
    body[1] = 1u;
    body[2] = 6u;
    put32(body + 4, ip->dhcp_xid);
    put32(body + 16, address);
    memcpy(body + 28, ip->mac, 6u);
    body[236] = 0x63u;
    body[237] = 0x82u;
    body[238] = 0x53u;
    body[239] = 0x63u;
    body[offset++] = 53u;
    body[offset++] = 1u;
    body[offset++] = type;
    if (type != 6u) {
        body[offset++] = 54u;
        body[offset++] = 4u;
        put32(body + offset, 0x0a000002u);
        offset += 4u;
        for (i = 0; i < 3u; i++) {
            if (values[i]) {
                body[offset++] = codes[i];
                body[offset++] = 4u;
                put32(body + offset, values[i]);
                offset += 4u;
            }
        }
    }
    body[offset++] = 255u;
    put16(f + 34, 28u + offset);
    put16(f + 56, 8u + offset);
    put16(f + 42, 0);
    put16(f + 42, sum16(f + 32, 20));
    return 60u + offset;
}

static void bind_lease(struct wifi_ip *ip, int64_t now, uint32_t lease, uint32_t t1, uint32_t t2)
{
    uint8_t f[400], tx[WIFI_IP_DHCP_TX_LEN];
    uint32_t length;
    uint32_t tx_len = 0;
    length = dhcp_reply(f, ip, 2u, 0x0a000001u, 0, 0, 0);
    ip->on_addr = observe_address;
    ip->dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    assert(wifi_ip_rx_frame(ip, f, length, now, tx, sizeof tx, &tx_len) == 1);
    assert(ip->dhcp_state == WIFI_IP_DHCP_REQUESTING && tx_len == 327u);
    require_hostname(tx, tx_len);
    length = dhcp_reply(f, ip, 5u, 0x0a000001u, lease, t1, t2);
    assert(wifi_ip_rx_frame(ip, f, length, now, tx, sizeof tx, &tx_len) == 0);
    assert(ip->dhcp_state == WIFI_IP_DHCP_BOUND && ip->ip == 0x0a000001u);
    assert(last_address == 0x0a000001u);
}

static void require_renewal_request(const struct wifi_ip *ip, const uint8_t *tx, uint32_t tx_len,
                                    uint32_t destination, const uint8_t peer[6], int rebinding)
{
    static const uint8_t broadcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    uint8_t length;
    assert(tx_len == 315u && tx[302] == 3u);
    assert(get32(tx + 44) == ip->ip);
    assert(get32(tx + 48) == destination);
    assert(get32(tx + 72) == ip->ip);
    assert(!dhcp_option(tx, tx_len, 50u, &length));
    assert(!dhcp_option(tx, tx_len, 54u, &length));
    assert(!memcmp(tx + 16, rebinding ? broadcast : peer, 6u));
    require_hostname(tx, tx_len);
}

static void test_bad_options(const struct wifi_ip *base)
{
    struct wifi_ip ip = *base, before;
    uint8_t f[400], tx[WIFI_IP_DHCP_TX_LEN];
    uint32_t length, tx_len = 0;
    ip.ip = 0;
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    length = dhcp_reply(f, &ip, 2u, 0x0a000001u, 100u, 0, 0);
    f[310] = 20; /* Lease exceeds remaining options after a valid message type. */
    before = ip;
    assert(wifi_ip_rx_frame(&ip, f, length, 0, tx, sizeof tx, &tx_len) == 0);
    assert(!memcmp(&ip, &before, sizeof ip));

    bind_lease(&ip, 1000000, 100u, 32u, 70u);
    assert(wifi_ip_poll(&ip, 33000000, tx, sizeof tx) == 315u);
    before = ip;
    length = dhcp_reply(f, &ip, 5u, 0, 100u, 0, 0);
    f[310] = 20;
    assert(wifi_ip_rx_frame(&ip, f, length, 34000000, tx, sizeof tx, &tx_len) == 0);
    assert(!memcmp(&ip, &before, sizeof ip));
    f[310] = 3; /* Wrong width even though the TLV fits. */
    f[314] = 255;
    assert(wifi_ip_rx_frame(&ip, f, length, 34000000, tx, sizeof tx, &tx_len) == 0);
    assert(!memcmp(&ip, &before, sizeof ip));
    f[310] = 4;
    f[315] = 0; /* Missing end marker. */
    assert(wifi_ip_rx_frame(&ip, f, length, 34000000, tx, sizeof tx, &tx_len) == 0);
    assert(!memcmp(&ip, &before, sizeof ip));
}

static void test_dhcp_lifecycle(const struct wifi_ip *base)
{
    struct wifi_ip ip, saved;
    uint8_t f[400], tx[WIFI_IP_DHCP_TX_LEN];
    static const uint8_t peer[6] = {2,8,9,10,11,12};
    uint32_t tx_len = 0;
    uint32_t length;

    ip = *base;
    ip.ip = 0;
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    ip.dhcp_xid = 0x87654321u;
    ip.on_addr = observe_address;
    last_address = 0;
    address_events = 0;
    bind_lease(&ip, 1000000, 100u, 32u, 70u);
    assert(ip.dhcp_t1_at == 33000000 && ip.dhcp_t2_at == 71000000 && ip.dhcp_expire_at == 101000000);
    /* Let the ACK populate the cache, as on a real bridged network. */
    saved = ip;
    last_address = 0;
    address_events = 0;

    length = dhcp_reply(f, &ip, 6u, 0, 0, 0, 0);
    assert(wifi_ip_rx_frame(&ip, f, length, 2000000, tx, sizeof tx, &tx_len) == 0);
    assert(ip.dhcp_state == WIFI_IP_DHCP_BOUND && ip.ip == 0x0a000001u);

    assert(wifi_ip_poll(&ip, 32999999, tx, sizeof tx) == 0);
    assert(wifi_ip_poll(&ip, 33000000, tx, (uint32_t)sizeof tx - 1u) == 0);
    assert(ip.dhcp_state == WIFI_IP_DHCP_BOUND && ip.dhcp_retries == 0);
    assert(wifi_ip_poll(&ip, 33000000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_RENEWING && ip.dhcp_retries == 1u);
    require_renewal_request(&ip, tx, 315u, 0x0a000002u, peer, 0);
    assert(wifi_ip_poll(&ip, 33001000, tx, sizeof tx) == 0);
    assert(wifi_ip_poll(&ip, 36999999, tx, sizeof tx) == 0);
    assert(wifi_ip_poll(&ip, 37000000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_RENEWING && ip.dhcp_retries == 2u);
    require_renewal_request(&ip, tx, 315u, 0x0a000002u, peer, 0);

    length = dhcp_reply(f, &ip, 5u, 0, 100u, 32u, 70u);
    ip.netmask = 0xffff0000u;
    ip.gw = 0x0a000002u;
    ip.dns = 0x0a000002u;
    assert(wifi_ip_rx_frame(&ip, f, length, 38000000, tx, sizeof tx, &tx_len) == 0);
    assert(ip.dhcp_state == WIFI_IP_DHCP_BOUND && ip.ip == 0x0a000001u);
    assert(ip.netmask == 0xffff0000u && ip.gw == 0x0a000002u && ip.dns == 0x0a000002u);
    assert(ip.dhcp_t1_at == 70000000 && ip.dhcp_t2_at == 108000000 && ip.dhcp_expire_at == 138000000);
    assert(address_events == 1u && last_address == 0x0a000001u);

    ip = saved;
    ip.group = 0xe04c4e4bu;
    ip.igmp_t = 63000000;
    assert(wifi_ip_poll(&ip, 33000000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_RENEWING);
    assert(wifi_ip_poll(&ip, 63000000, tx, sizeof tx) == 315u);
    assert(wifi_ip_poll(&ip, 63001000, tx, sizeof tx) == 60u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_RENEWING && ip.ip == saved.ip);

    ip = saved;
    assert(wifi_ip_poll(&ip, 71000000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_REBINDING && ip.dhcp_retries == 1u);
    require_renewal_request(&ip, tx, 315u, 0xffffffffu, peer, 1);
    assert(wifi_ip_poll(&ip, 75000000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_REBINDING && ip.dhcp_retries == 2u);
    require_renewal_request(&ip, tx, 315u, 0xffffffffu, peer, 1);
    length = dhcp_reply(f, &ip, 6u, 0, 0, 0, 0);
    assert(wifi_ip_rx_frame(&ip, f, length, 76000000, tx, sizeof tx, &tx_len) == 1);
    assert(ip.dhcp_state == WIFI_IP_DHCP_DISCOVERING && ip.ip == 0 && ip.netmask == 0);
    assert(ip.gw == 0 && ip.dns == 0 && ip.dhcp_server_ip == 0);
    assert(!ip.dhcp_t1_at && !ip.dhcp_t2_at && !ip.dhcp_expire_at);
    assert(last_address == 0 && address_events == 2u);
    assert(tx_len == 321u && tx[302] == 1u);
    assert(get32(tx + 44) == 0 && get32(tx + 48) == 0xffffffffu);
    require_hostname(tx, tx_len);

    ip = saved;
    assert(wifi_ip_poll(&ip, 101000000, tx, sizeof tx) == 321u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_DISCOVERING && ip.ip == 0);
    assert(tx[302] == 1u);

    ip = saved;
    assert(wifi_ip_poll(&ip, 101000000, tx, (uint32_t)sizeof tx - 1u) == 0);
    assert(ip.dhcp_state == WIFI_IP_DHCP_FAILED && ip.ip == 0);

    ip = saved;
    length = dhcp_reply(f, &ip, 5u, ip.ip, 100u, 32u, 70u);
    assert(wifi_ip_rx_frame(&ip, f, length, 101000000, tx, sizeof tx, &tx_len) == 1);
    assert(ip.dhcp_state == WIFI_IP_DHCP_DISCOVERING && ip.ip == 0);
    assert(tx_len == 321u && tx[302] == 1u);

    ip = *base;
    ip.ip = 0;
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    ip.dhcp_xid = 0x11223344u;
    bind_lease(&ip, 2000000, 80u, 0, 0);
    assert(ip.dhcp_t1_at == 42000000 && ip.dhcp_t2_at == 72000000 && ip.dhcp_expire_at == 82000000);
    assert(wifi_ip_poll(&ip, 41999999, tx, sizeof tx) == 0);
    assert(wifi_ip_poll(&ip, 42000000, tx, sizeof tx) == 315u);

    ip = *base;
    ip.ip = 0;
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    bind_lease(&ip, 3000000, 100u, 90u, 80u);
    assert(ip.dhcp_t1_at == 53000000 && ip.dhcp_t2_at == 90500000 && ip.dhcp_expire_at == 103000000);

    ip = *base;
    ip.ip = 0;
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    bind_lease(&ip, 6000000, 1u, 0, 0);
    assert(ip.dhcp_t1_at == 6500000 && ip.dhcp_t2_at == 6875000 && ip.dhcp_expire_at == 7000000);
    assert(wifi_ip_poll(&ip, 6499999, tx, sizeof tx) == 0);
    assert(wifi_ip_poll(&ip, 6500000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_RENEWING);
    assert(wifi_ip_poll(&ip, 6875000, tx, sizeof tx) == 315u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_REBINDING);
    assert(wifi_ip_poll(&ip, 7000000, tx, sizeof tx) == 321u);
    assert(ip.dhcp_state == WIFI_IP_DHCP_DISCOVERING && !ip.ip);

    ip = *base;
    ip.ip = 0;
    ip.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
    bind_lease(&ip, 4000000, 0, 0, 0);
    assert(!ip.dhcp_t1_at && !ip.dhcp_t2_at && !ip.dhcp_expire_at);
    assert(wifi_ip_poll(&ip, 4000000000LL, tx, sizeof tx) == 0);
    bind_lease(&ip, 5000000, UINT32_MAX, 0, 0);
    assert(!ip.dhcp_t1_at && !ip.dhcp_t2_at && !ip.dhcp_expire_at);
    assert(wifi_ip_poll(&ip, INT64_MAX, tx, sizeof tx) == 0);
}

static void put16(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t)(n >> 8);
    p[1] = (uint8_t)n;
}

static void put32(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t)(n >> 24);
    p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8);
    p[3] = (uint8_t)n;
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint16_t sum16(const uint8_t *p, uint32_t n)
{
    uint32_t sum = 0;
    while (n >= 2u) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        n -= 2;
    }
    if (n)
        sum += (uint32_t)p[0] << 8;
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint32_t packet(uint8_t *f, uint16_t dport, uint32_t payload)
{
    uint32_t i;
    memset(f, 0, 60u);
    f[0] = 8;
    f[1] = 1;
    f[24] = 0xaa;
    f[25] = 0xaa;
    f[26] = 3;
    f[30] = 8;
    f[32] = 0x45;
    put16(f + 34, 28u + payload);
    f[38] = 0x40;
    f[40] = 64;
    f[41] = 17;
    put32(f + 44, 0x0a000002);
    put32(f + 48, 0x0a000001);
    put16(f + 52, 40000);
    put16(f + 54, dport);
    put16(f + 56, 8u + payload);
    put16(f + 42, 0);
    put16(f + 42, sum16(f + 32, 20));
    for (i = 0; i < payload; i++)
        f[60u + i] = (uint8_t)i;
    return 60u + payload;
}

static void receive(void *ctx, int64_t now, uint32_t src, uint16_t sport, uint32_t dst, uint16_t port, const uint8_t *p, uint32_t n)
{
    (void)ctx; (void)now; (void)src; (void)sport; (void)dst; (void)p;
    accepted++;
    delivered_port = port;
    delivered_len = n;
}

static uint32_t transmitted(struct wifi_ip *ip, const uint8_t *mac, const uint8_t *data, uint32_t length, uint8_t *tx, uint32_t cap)
{
    (void)ip; (void)mac; (void)data; (void)length; (void)tx; (void)cap;
    return 0;
}

static void test_tx_capacity_guards(const struct wifi_ip *ip)
{
    static const uint32_t caps[] = {0u, 59u, 60u, 326u, 327u};
    struct {
        uint8_t tx[WIFI_IP_DHCP_TX_LEN];
        uint32_t guard;
    } bounded;
    uint32_t i;
    for (i = 0; i < sizeof caps / sizeof caps[0]; i++) {
        struct wifi_ip w = *ip;
        enum wifi_ip_dhcp_state state = w.dhcp_state;
        uint16_t sequence = w.tx_seq;
        uint32_t cap = caps[i], n;
        memset(&bounded, 0xa5, sizeof bounded);
        bounded.guard = 0xdecafbadu;
        n = wifi_ip_dhcp_start(&w, bounded.tx, cap);
        if (n)
            require_hostname(bounded.tx, n);
        assert(n == (cap >= WIFI_IP_DHCP_TX_LEN ? 321u : 0u));
        assert(bounded.guard == 0xdecafbadu);
        if (cap < WIFI_IP_DHCP_TX_LEN) {
            assert(bounded.tx[0] == 0xa5 && w.dhcp_state == state && w.tx_seq == sequence);
        }
        w = *ip;
        n = wifi_ip_igmp_join(&w, 0xe04c4e4bu, bounded.tx, cap);
        assert(n == (cap >= 60u ? 60u : 0u));
        assert(bounded.guard == 0xdecafbadu);
        if (cap < 60u)
            assert(bounded.tx[0] == 0xa5 && w.tx_seq == sequence);
        w = *ip;
        w.dhcp_state = WIFI_IP_DHCP_DISCOVERING;
        w.dhcp_t0 = 0;
        w.dhcp_retries = 0;
        n = wifi_ip_poll(&w, 2000000, bounded.tx, cap);
        assert(n == (cap >= WIFI_IP_DHCP_TX_LEN ? 321u : 0u));
        assert(bounded.guard == 0xdecafbadu);
        if (cap < WIFI_IP_DHCP_TX_LEN)
            assert(!w.dhcp_t0 && !w.dhcp_retries && w.tx_seq == sequence);
        w = *ip;
        w.group = 0xe04c4e4bu;
        w.igmp_t = 0;
        n = wifi_ip_poll(&w, 1, bounded.tx, cap);
        assert(n == (cap >= 60u ? 60u : 0u));
        assert(bounded.guard == 0xdecafbadu);
        if (cap < 60u)
            assert(!w.igmp_t && w.tx_seq == sequence);
    }
}

static void test_tx(struct wifi_ip *ip, const uint8_t peer[6])
{
    struct {
        uint8_t tx[572];
        uint32_t guard;
    } bounded;
    uint8_t p[512], tx[572], large[600], small[571], oversize[513];
    struct wifi_ip udp_ip = *ip;
    memset(oversize, 0xa5, sizeof oversize);
    bounded.guard = 0xdecafbadu;
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, oversize, sizeof oversize, tx, sizeof tx) == 0);
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, p, sizeof p, 0, sizeof tx) == 0);
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, 0, 1, tx, sizeof tx) == 0);
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, p, sizeof p, bounded.tx, 571) == 0);
    assert(bounded.guard == 0xdecafbadu);
    assert(wifi_ip_reply_udp(&udp_ip, peer, 0x0a000002, 2055, 40000, p, sizeof p, small, sizeof small) == 0);
    wifi_ip_bind(&udp_ip, 2055);
    udp_ip.udp_rx = receive;
    wifi_ip_arp_learn(&udp_ip, 0x0a000002, peer);
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, p, 511, tx, sizeof tx) == 571);
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, p, 512, tx, sizeof tx) == 572);
    assert(wifi_ip_send_udp(&udp_ip, 2055, 0x0a000002, 40000, p, 512, tx, sizeof tx - 1) == 0);
    assert(wifi_ip_reply_udp(&udp_ip, peer, 0x0a000002, 40000, 2055, p, 512, large, sizeof large) == 572);
    assert(large[52] == 0x9c && large[53] == 0x40 && large[54] == 8 && large[55] == 7);
    assert(wifi_ip_reply_udp(&udp_ip, peer, 0x0a000002, 2055, 40000, p, sizeof p, tx, sizeof tx) == 572);
    assert(tx[52] == 8 && tx[53] == 7 && tx[54] == 0x9c && tx[55] == 0x40);
    assert(wifi_ip_reply_udp(&udp_ip, peer, 0x0a000002, 2055, 2055, 0, 0, tx, sizeof tx) == 60);
    memset(large, 0, sizeof large);
    assert(wifi_ip_reply_udp(&udp_ip, peer, 0x0a000002, 2055, 40000, p, sizeof p, large, sizeof large) == 572);
    assert(wifi_ip_reply_udp(&udp_ip, peer, 0x0a000002, 2055, 40000, p, 512, tx, sizeof tx) == 572);
    memcpy(large, tx, sizeof tx);
}

int main(void)
{
    struct wifi_ip ip;
    uint8_t f[600];
    static const uint8_t mac[6] = {1,2,3,4,0xab,0xcd};
    static const uint8_t peer[6] = {7,8,9,10,11,12};
    uint32_t n;
    uint32_t i;
    memset(&ip, 0, sizeof ip);
    wifi_ip_init(&ip, mac, peer, NULL);
    ip.ip = 0x0a000001;
    ip.dhcp_state = WIFI_IP_DHCP_BOUND;
    ip.udp_rx = receive;
    assert(wifi_ip_bind(&ip, 2055) == 0);
    assert(wifi_ip_bind(&ip, 400) == 0);
    ip.udp_srv = transmitted;
    n = packet(f, 2055, 512);
    assert(n == sizeof f - 28);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) == 0);
    n = packet(f, 2054, 512);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) == 0);
    n = packet(f, 2055, 512);
    put16(f + 54, 2999);
    put16(f + 42, 0);
    put16(f + 42, sum16(f + 32, 20));
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) == 0);
    n = packet(f, 2055, 512);
    put16(f + 56, 65535);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) != 0);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) != 0);
    n = packet(f, 2055, 24);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) == 0);
    assert(accepted == 2 && delivered_port == 2055 && delivered_len == 24);
    assert(wifi_ip_rx_frame(&ip, f, n, 0, 0, 0, 0) == 0);
    assert(accepted == 3 && delivered_len == 24);
    test_tx(&ip, peer);
    test_tx_capacity_guards(&ip);
    test_dhcp_events(&ip);
    test_dhcp_lifecycle(&ip);
    test_bad_options(&ip);
    for (i = 0; i < 572; i++) {
        n = packet(f, 2055, 512);
        assert(wifi_ip_rx_frame(&ip, f, i, 0, 0, 0, 0) != 0);
    }
    assert(accepted == 3);
    printf("udp guard: %u accepted\n", accepted);
    return 0;
}
