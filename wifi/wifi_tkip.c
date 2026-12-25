/* TKIP primitives: MD5 per RFC 1321, ARC4 per RFC 6229 and IEEE Michael. */
#include "wifi_tkip.h"
#ifndef __PI32V2__
#include <string.h>
#include <stddef.h>
#endif

static uint32_t le(const uint8_t*p) { return(uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }
static void put32(uint8_t*p,uint32_t v) { p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24; }
static uint32_t wt_rol(uint32_t v,uint8_t n) { return(v<<n)|(v>>(32-n)); }
static void block(uint32_t*h,const uint8_t*src)
{
 static const uint8_t s[64]={7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
 static const uint32_t k[64]={0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
 uint32_t m[16],a=h[0],b=h[1],c=h[2],d=h[3],f,t;uint8_t i,g;
 for(i=0;i<16;i++)m[i]=le(src+i*4);
 for(i=0;i<64;i++) {
  if(i<16) { f=(b&c)|(~b&d);g=i; }
  else if(i<32) { f=(d&b)|(~d&c);g=(5*i+1)&15; }
  else if(i<48) { f=b^c^d;g=(3*i+5)&15; }
  else { f=c^(b|~d);g=(7*i)&15; }
  t=d;d=c;c=b;b+=wt_rol(a+f+k[i]+m[g],s[i]);a=t;
 }
 h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;
}
void wc_md5_init(struct wc_md5*s)
{ memset(s,0,sizeof*s);s->h[0]=0x67452301;s->h[1]=0xefcdab89;s->h[2]=0x98badcfe;s->h[3]=0x10325476; }
void wc_md5_add(struct wc_md5*s,const uint8_t*p,uint32_t n)
{
 uint32_t k;
 if(!p||!n)return;
 s->n+=n;
 if(s->bn) { k=64-s->bn;if(k>n)k=n;memcpy(s->b+s->bn,p,k);s->bn+=k;p+=k;n-=k;if(s->bn==64) { block(s->h,s->b);s->bn=0; } }
 while(n>=64) { block(s->h,p);p+=64;n-=64; }
 if(n) { memcpy(s->b,p,n);s->bn=n; }
}
void wc_md5_done(struct wc_md5*s,uint8_t out[16])
{
 uint64_t bits=s->n*8;uint8_t pad[72]={0x80},i;uint32_t n=s->bn<56?56-s->bn:120-s->bn;
 wc_md5_add(s,pad,n);
 for(i=0;i<8;i++)pad[i]=bits>>(8*i);
 wc_md5_add(s,pad,8);
 for(i=0;i<4;i++)put32(out+4*i,s->h[i]);
 memset(s,0,sizeof*s);
}
void wc_md5(const uint8_t*p,uint32_t n,uint8_t out[16])
{ struct wc_md5 s;wc_md5_init(&s);wc_md5_add(&s,p,n);wc_md5_done(&s,out); }
void wc_hmac_md5(const uint8_t*key,uint32_t kn,const uint8_t*p,uint32_t n,uint8_t out[16])
{
 struct wc_md5 s;uint8_t kh[64],pad[64],d[16];uint32_t i;
 memset(kh,0,sizeof kh);if(kn>64)wc_md5(key,kn,kh);else memcpy(kh,key,kn);
 for(i=0;i<64;i++)pad[i]=kh[i]^0x36;
 wc_md5_init(&s);wc_md5_add(&s,pad,64);wc_md5_add(&s,p,n);wc_md5_done(&s,d);
 for(i=0;i<64;i++)pad[i]=kh[i]^0x5c;
 wc_md5_init(&s);wc_md5_add(&s,pad,64);wc_md5_add(&s,d,16);wc_md5_done(&s,out);
 memset(kh,0,sizeof kh);memset(pad,0,sizeof pad);memset(d,0,sizeof d);
}
int wc_arc4_skip(const uint8_t*key,uint32_t kn,uint32_t skip,const uint8_t*in,uint32_t n,uint8_t*out)
{
 uint8_t s[256],j=0,t;uint16_t i;uint32_t k;
 if(!kn||skip>0xFFFFFFFFu-n)return 0;
 for(i=0;i<256;i++)s[i]=i;
 for(i=0;i<256;i++) { j+=s[i]+key[i%kn];t=s[i];s[i]=s[j];s[j]=t; }
 i=j=0;
 for(k=0;k<skip+n;k++) { i=(i+1)&0xFFu;j+=s[i];t=s[i];s[i]=s[j];s[j]=t;t=s[i]+s[j];if(k>=skip)out[k-skip]=in[k-skip]^s[t]; }
 memset(s,0,sizeof s);return 1;
}
int wc_arc4(const uint8_t*k,uint32_t kn,const uint8_t*in,uint32_t n,uint8_t*out) { return wc_arc4_skip(k,kn,0,in,n,out); }
int wc_rsn_key_data(const uint8_t iv[16],const uint8_t kek[16],const uint8_t*in,uint32_t n,uint8_t*out)
{ uint8_t seed[32];int ok;if(!iv||!kek||n>240)return 0;memcpy(seed,iv,16);memcpy(seed+16,kek,16);ok=wc_arc4_skip(seed,32,256,in,n,out);memset(seed,0,sizeof seed);return ok; }
static void mround(uint32_t*l,uint32_t*r,uint32_t v)
{ *l^=v;*r^=wt_rol(*l,17);*l+=*r;*r^=(*l&0xff00ff00UL)>>8|(*l&0x00ff00ff)<<8;*l+=*r;*r^=wt_rol(*l,3);*l+=*r;*r^=wt_rol(*l,30);*l+=*r; }
void wc_michael(const uint8_t key[8],const uint8_t*src,const uint8_t*body,uint32_t n,uint8_t out[8])
{
 uint32_t l=le(key),r=le(key+4),left=n&3,i,v=0x5a;uint8_t h[12]={0};
 if(src) { memcpy(h,src,6);memcpy(h+6,src+6,6);for(i=0;i<12;i+=4)mround(&l,&r,le(h+i)); }
 for(i=0;i<n-left;i+=4)mround(&l,&r,le(body+i));
 while(left) { v<<=8;left--;v|=body[i+left]; }
 mround(&l,&r,v);mround(&l,&r,0);put32(out,l);put32(out+4,r);memset(h,0,sizeof h);
}
void wc_wipe(void*p,uint32_t n) { volatile uint8_t*b=p;while(n--)*b++=0; }
