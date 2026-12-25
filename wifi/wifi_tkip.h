/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
/* WPA2-TKIP public reference vectors: RFC 1321, RFC 3410, IEEE 802.11i Michael, RFC 3394. */
#ifndef WIFI_TKIP_H
#define WIFI_TKIP_H
#include <stdint.h>
struct wc_md5 { uint32_t h[4]; uint64_t n; uint8_t b[64]; uint32_t bn; };
void wc_md5_init(struct wc_md5 *s);
void wc_md5_add(struct wc_md5 *s, const uint8_t *p, uint32_t n);
void wc_md5_done(struct wc_md5 *s, uint8_t out[16]);
void wc_md5(const uint8_t *p, uint32_t n, uint8_t out[16]);
void wc_hmac_md5(const uint8_t *key, uint32_t kn, const uint8_t *p, uint32_t n, uint8_t out[16]);
int wc_arc4(const uint8_t *key, uint32_t kn, const uint8_t *in, uint32_t n, uint8_t *out);
int wc_arc4_skip(const uint8_t *key, uint32_t kn, uint32_t skip, const uint8_t *in, uint32_t n, uint8_t *out);
int wc_rsn_key_data(const uint8_t iv[16], const uint8_t kek[16], const uint8_t *in, uint32_t n, uint8_t *out);
void wc_michael(const uint8_t key[8], const uint8_t *header13, const uint8_t *body, uint32_t n, uint8_t mic[8]);
void wc_wipe(void *p, uint32_t n);
#endif
