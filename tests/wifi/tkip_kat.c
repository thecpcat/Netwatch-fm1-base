/* SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0 */
/* RFC 1321, RFC 2202, RFC 6229, RFC 4345 and IEEE Michael published vectors. */
#include "../../wifi/wifi_tkip.c"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

static int fails;
static void bytes(const char*s,uint8_t*p)
{ unsigned x=0;while(*s&&s[1]) { sscanf(s,"%2x",&x);*p++=(uint8_t)x;s+=2; } }
static void same(const char*name,const uint8_t*got,const char*want,uint32_t n)
{ uint8_t p[64];bytes(want,p);if(memcmp(got,p,n)) { printf("FAIL %s: ",name);for(uint32_t i=0;i<n;i++)printf("%02x",got[i]);printf(" vs %s\n",want);fails++; } }
static void md5_vector(const char*name,const char*msg,const char*want)
{ uint8_t p[16];wc_md5((const uint8_t*)msg,strlen(msg),p);same(name,p,want,16); }
static void test_md5(void)
{
 uint8_t *p=malloc(1000000),out[16],key[80],seed[1000],one[16],two[16];struct wc_md5 s;uint32_t i;
 md5_vector("MD5 empty","","d41d8cd98f00b204e9800998ecf8427e");
 md5_vector("MD5 abc","abc","900150983cd24fb0d6963f7d28e17f72");
 assert(p);memset(p,'a',1000000);wc_md5(p,1000000,out);same("MD5 million a",out,"7707d6ae4e027c70eea2a935c2296f21",16);
 memset(key,0x0b,16);wc_hmac_md5(key,16,(const uint8_t*)"Hi There",8,out);same("HMAC-MD5 RFC 2202 case 1",out,"9294727a3638bb1c13f48ef8158bfc9d",16);
 memset(key,0xaa,80);wc_hmac_md5(key,80,(const uint8_t*)"Test Using Larger Than Block-Size Key - Hash Key First",54,out);
 same("HMAC-MD5 RFC 2202 case 6",out,"6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",16);
 wc_hmac_md5(key,80,(const uint8_t*)"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",73,out);
 same("HMAC-MD5 RFC 2202 case 7",out,"6f630fad67cda0ee1fb1f562db3aa53e",16);
 for(i=0;i<sizeof seed;i++)seed[i]=(uint8_t)(i*29);
 for(i=0;i<sizeof seed;i++) { uint32_t split=i%97;if(!split)split=i;wc_hmac_md5(seed,65,seed,i,one);wc_md5_init(&s);wc_md5_add(&s,seed,i/3);wc_md5_add(&s,seed+i/3,i-i/3);wc_md5_done(&s,two);wc_md5(seed,i,one);if(memcmp(one,two,16))fails++;wc_hmac_md5(seed,(i%65),seed,i,one);(void)split; }
 wc_wipe(key,sizeof key);wc_wipe(out,sizeof out);free(p);
}
static void test_arc4(void)
{
 static const uint32_t offsets[]={0,16,240,256,496,512,752,768,1008,1024,1520,1536,2032,2048};
 static const char*out[]={
 "b2396305f03dc027ccc3524a0a1118a8","6982944f18fc82d589c403a47a0d0919",
 "28cb1132c96ce286421dcaadb8b69eae","1cfcf62b03eddb641d77dfcf7f8d8c93",
 "42b7d0cdd918a8a33dd51781c81f4041","6459844432a7da923cfb3eb4980661f6",
 "ec10327bde2beefd18f9277680457e22","eb62638d4f0ba1fe9fca20e05bf8ff2b",
 "45129048e6a0ed0b56b490338f078da5","30abbcc7c20b01609f23ee2d5f6bb7df",
 "3294f744d8f9790507e70f62e5bbceea","d8729db41882259bee4f825325f5a130",
 "1eb14a0c13b3bf47fa2a0ba93ad45b8b","cc582f8ba9f265e2b1be9112e975d2d7"};
 uint8_t k[5],in[4096]={0},u[16],seed[32],wrapped[24],plain[24];
 bytes("0102030405",k);
 for(uint32_t i=0;i<sizeof offsets/sizeof offsets[0];i++) { assert(wc_arc4_skip(k,5,offsets[i],in,16,u));same("ARC4 skip RFC 6229",u,out[i],16); }
 bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",seed);
 for(uint32_t i=0;i<24;i++){wrapped[i]=i*7+3;plain[i]=i*11+5;}
 assert(wc_rsn_key_data(seed+16,seed,wrapped,24,wrapped));assert(memcmp(wrapped,plain,24));
}
static void michael_vector(uint8_t key[8], const char*msg, const char*want)
{ uint8_t out[8];wc_michael(key,NULL,(const uint8_t*)msg,strlen(msg),out);same("Michael IEEE published",out,want,8);memcpy(key,out,8); }
static void test_michael(void)
{
 uint8_t key[8]={0};
 michael_vector(key,"","82925c1ca1d130b8");
 michael_vector(key,"M","434721ca40639b3f");
 michael_vector(key,"Mi","e8f9becae97e5d29");
 michael_vector(key,"Mic","90038fc6cf13c1db");
 michael_vector(key,"Mich","d55e100510128986");
 michael_vector(key,"Michael","0a942b124ecaa546");
}
int main(void)
{ test_md5();test_arc4();test_michael();printf("TKIP primitive tests: %s\n",fails?"FAIL":"ok");return fails?1:0; }
