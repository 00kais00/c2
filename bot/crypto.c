#include "crypto.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>

static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))

static void sha256_block(uint32_t s[8], const uint8_t b[64]) {
    uint32_t w[64]; int i;
    for (i=0;i<16;i++) w[i]=(b[i*4]<<24)|(b[i*4+1]<<16)|(b[i*4+2]<<8)|b[i*4+3];
    for (i=16;i<64;i++){uint32_t x0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        uint32_t x1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+x0+w[i-7]+x1;}
    uint32_t a=s[0],b1=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
    for (i=0;i<64;i++){
        uint32_t S1=ROR(e,6)^ROR(e,11)^ROR(e,25); uint32_t ch=(e&f)^((~e)&g);
        uint32_t t1=h+S1+ch+K[i]+w[i];
        uint32_t S0=ROR(a,2)^ROR(a,13)^ROR(a,22); uint32_t mj=(a&b1)^(a&c)^(b1&c);
        uint32_t t2=S0+mj;
        h=g;g=f;f=e;e=d+t1;d=c;c=b1;b1=a;a=t1+t2;}
    s[0]+=a;s[1]+=b1;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;
}
void sha256(const uint8_t *m, size_t n, uint8_t out[32]) {
    uint32_t s[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t i=0; for(;i+64<=n;i+=64) sha256_block(s,m+i);
    uint8_t tail[128]={0}; size_t r=n-i; memcpy(tail,m+i,r); tail[r]=0x80;
    size_t tl=(r<56)?64:128; uint64_t bits=(uint64_t)n*8;
    int j; for(j=0;j<8;j++) tail[tl-1-j]=(uint8_t)(bits>>(j*8));
    for(size_t k=0;k<tl;k+=64) sha256_block(s,tail+k);
    for(j=0;j<8;j++){out[j*4]=s[j]>>24;out[j*4+1]=s[j]>>16;out[j*4+2]=s[j]>>8;out[j*4+3]=s[j];}
}

void hmac_sha256(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t out[32]) {
    uint8_t ip[64], op[64]; int i;
    for(i=0;i<32;i++){ip[i]=key[i]^0x36; op[i]=key[i]^0x5c;}
    memset(ip+32,0x36,32); memset(op+32,0x5c,32);
    uint8_t *tmp=malloc(n+64); if(!tmp) return;
    memcpy(tmp,ip,64); memcpy(tmp+64,m,n);
    uint8_t inner[32]; sha256(tmp,n+64,inner); free(tmp);
    uint8_t outer[96]; memcpy(outer,op,64); memcpy(outer+64,inner,32);
    sha256(outer,96,out);
}

void hkdf_sha256(const uint8_t ikm[32], const uint8_t *salt, size_t sl,
                 const uint8_t *info, size_t il, uint8_t out[32]) {
    uint8_t s[32]={0};
    if (sl) sha256(salt, sl, s);
    uint8_t prk[32]; hmac_sha256(s, ikm, 32, prk);
    uint8_t buf[96]; if (il>94) il=94;
    memcpy(buf, info, il); buf[il]=0x01;
    hmac_sha256(prk, buf, il+1, out);
}

/* ─── ChaCha20 ─── */
static void qr(uint32_t *a,uint32_t *b,uint32_t *c,uint32_t *d){
    *a+=*b;*d^=*a;*d=(*d<<16)|(*d>>16);
    *c+=*d;*b^=*c;*b=(*b<<12)|(*b>>20);
    *a+=*b;*d^=*a;*d=(*d<<8)|(*d>>24);
    *c+=*d;*b^=*c;*b=(*b<<7)|(*b>>25);
}
static void chacha_block(const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t ctr, uint8_t out[64]){
    uint32_t s[16]={0x61707865,0x3320646e,0x79622d32,0x6b206574};
    int i;
    for(i=0;i<8;i++) s[4+i]=(uint32_t)key[i*4]|((uint32_t)key[i*4+1]<<8)
                           |((uint32_t)key[i*4+2]<<16)|((uint32_t)key[i*4+3]<<24);
    s[12]=ctr;
    s[13]=(uint32_t)nonce[0]|((uint32_t)nonce[1]<<8)|((uint32_t)nonce[2]<<16)|((uint32_t)nonce[3]<<24);
    s[14]=(uint32_t)nonce[4]|((uint32_t)nonce[5]<<8)|((uint32_t)nonce[6]<<16)|((uint32_t)nonce[7]<<24);
    s[15]=(uint32_t)nonce[8]|((uint32_t)nonce[9]<<8)|((uint32_t)nonce[10]<<16)|((uint32_t)nonce[11]<<24);
    uint32_t w[16]; memcpy(w,s,64);
    for(i=0;i<10;i++){
        qr(&w[0],&w[4],&w[8],&w[12]);  qr(&w[1],&w[5],&w[9],&w[13]);
        qr(&w[2],&w[6],&w[10],&w[14]); qr(&w[3],&w[7],&w[11],&w[15]);
        qr(&w[0],&w[5],&w[10],&w[15]); qr(&w[1],&w[6],&w[11],&w[12]);
        qr(&w[2],&w[7],&w[8],&w[13]);  qr(&w[3],&w[4],&w[9],&w[14]);}
    for(i=0;i<16;i++){uint32_t v=w[i]+s[i];
        out[i*4]=v;out[i*4+1]=v>>8;out[i*4+2]=v>>16;out[i*4+3]=v>>24;}
}
static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *in, size_t n, uint8_t *out){
    uint8_t ks[64]; uint32_t ctr=1; size_t i, j;
    for(i=0;i<n;i+=64){ chacha_block(key,nonce,ctr++,ks);
        size_t m=(n-i<64)?n-i:64; for(j=0;j<m;j++) out[i+j]=in[i+j]^ks[j]; }
}

/* ─── Poly1305 (one-shot, donna-32) ─── */
#define U8TO32(p) ((uint32_t)(p)[0]|((uint32_t)(p)[1]<<8)|((uint32_t)(p)[2]<<16)|((uint32_t)(p)[3]<<24))

static void poly1305(const uint8_t key[32], const uint8_t *m, size_t n, uint8_t mac[16]){
    uint32_t r0,r1,r2,r3,r4, h0=0,h1=0,h2=0,h3=0,h4=0;
    uint32_t pad0,pad1,pad2,pad3, s1,s2,s3,s4, c;
    r0 = U8TO32(key+0) & 0x3ffffff;
    r1 = (U8TO32(key+3) >> 2) & 0x3ffff03;
    r2 = (U8TO32(key+6) >> 4) & 0x3ffc0ff;
    r3 = (U8TO32(key+9) >> 6) & 0x3f03fff;
    r4 = (U8TO32(key+12) >> 8) & 0x00fffff;
    s1=r1*5; s2=r2*5; s3=r3*5; s4=r4*5;
    pad0=U8TO32(key+16); pad1=U8TO32(key+20);
    pad2=U8TO32(key+24); pad3=U8TO32(key+28);

    while (n>=16){
        h0 += U8TO32(m+0) & 0x3ffffff;
        h1 += (U8TO32(m+3) >> 2) & 0x3ffffff;
        h2 += (U8TO32(m+6) >> 4) & 0x3ffffff;
        h3 += (U8TO32(m+9) >> 6) & 0x3ffffff;
        h4 += (U8TO32(m+12) >> 8) | (1u<<24);
        uint64_t d0=(uint64_t)h0*r0+(uint64_t)h1*s4+(uint64_t)h2*s3+(uint64_t)h3*s2+(uint64_t)h4*s1;
        uint64_t d1=(uint64_t)h0*r1+(uint64_t)h1*r0+(uint64_t)h2*s4+(uint64_t)h3*s3+(uint64_t)h4*s2;
        uint64_t d2=(uint64_t)h0*r2+(uint64_t)h1*r1+(uint64_t)h2*r0+(uint64_t)h3*s4+(uint64_t)h4*s3;
        uint64_t d3=(uint64_t)h0*r3+(uint64_t)h1*r2+(uint64_t)h2*r1+(uint64_t)h3*r0+(uint64_t)h4*s4;
        uint64_t d4=(uint64_t)h0*r4+(uint64_t)h1*r3+(uint64_t)h2*r2+(uint64_t)h3*r1+(uint64_t)h4*r0;
        c=(uint32_t)(d0>>26); h0=(uint32_t)d0 & 0x3ffffff;
        d1+=c; c=(uint32_t)(d1>>26); h1=(uint32_t)d1 & 0x3ffffff;
        d2+=c; c=(uint32_t)(d2>>26); h2=(uint32_t)d2 & 0x3ffffff;
        d3+=c; c=(uint32_t)(d3>>26); h3=(uint32_t)d3 & 0x3ffffff;
        d4+=c; c=(uint32_t)(d4>>26); h4=(uint32_t)d4 & 0x3ffffff;
        h0 += c*5; c=h0>>26; h0&=0x3ffffff; h1 += c;
        m += 16; n -= 16;
    }
    if (n){
        uint8_t b[16]={0}; memcpy(b,m,n); b[n]=1;
        h0 += U8TO32(b+0) & 0x3ffffff;
        h1 += (U8TO32(b+3) >> 2) & 0x3ffffff;
        h2 += (U8TO32(b+6) >> 4) & 0x3ffffff;
        h3 += (U8TO32(b+9) >> 6) & 0x3ffffff;
        h4 += (U8TO32(b+12) >> 8);
        uint64_t d0=(uint64_t)h0*r0+(uint64_t)h1*s4+(uint64_t)h2*s3+(uint64_t)h3*s2+(uint64_t)h4*s1;
        uint64_t d1=(uint64_t)h0*r1+(uint64_t)h1*r0+(uint64_t)h2*s4+(uint64_t)h3*s3+(uint64_t)h4*s2;
        uint64_t d2=(uint64_t)h0*r2+(uint64_t)h1*r1+(uint64_t)h2*r0+(uint64_t)h3*s4+(uint64_t)h4*s3;
        uint64_t d3=(uint64_t)h0*r3+(uint64_t)h1*r2+(uint64_t)h2*r1+(uint64_t)h3*r0+(uint64_t)h4*s4;
        uint64_t d4=(uint64_t)h0*r4+(uint64_t)h1*r3+(uint64_t)h2*r2+(uint64_t)h3*r1+(uint64_t)h4*r0;
        c=(uint32_t)(d0>>26); h0=(uint32_t)d0 & 0x3ffffff;
        d1+=c; c=(uint32_t)(d1>>26); h1=(uint32_t)d1 & 0x3ffffff;
        d2+=c; c=(uint32_t)(d2>>26); h2=(uint32_t)d2 & 0x3ffffff;
        d3+=c; c=(uint32_t)(d3>>26); h3=(uint32_t)d3 & 0x3ffffff;
        d4+=c; c=(uint32_t)(d4>>26); h4=(uint32_t)d4 & 0x3ffffff;
        h0 += c*5; c=h0>>26; h0&=0x3ffffff; h1 += c;
    }
    c=h1>>26; h1&=0x3ffffff; h2+=c;
    c=h2>>26; h2&=0x3ffffff; h3+=c;
    c=h3>>26; h3&=0x3ffffff; h4+=c;
    c=h4>>26; h4&=0x3ffffff; h0+=c*5;
    c=h0>>26; h0&=0x3ffffff; h1+=c;

    uint32_t g0=h0+5; c=g0>>26; g0&=0x3ffffff;
    uint32_t g1=h1+c; c=g1>>26; g1&=0x3ffffff;
    uint32_t g2=h2+c; c=g2>>26; g2&=0x3ffffff;
    uint32_t g3=h3+c; c=g3>>26; g3&=0x3ffffff;
    uint32_t g4=h4+c-(1u<<26);
    uint32_t mask=(g4>>31)-1;
    g0&=mask; g1&=mask; g2&=mask; g3&=mask; g4&=mask;
    mask=~mask;
    h0=(h0&mask)|g0; h1=(h1&mask)|g1; h2=(h2&mask)|g2; h3=(h3&mask)|g3; h4=(h4&mask)|g4;

    uint64_t f; uint32_t o0,o1,o2,o3;
    o0=(h0|(h1<<26)); o1=(h1>>6)|(h2<<20); o2=(h2>>12)|(h3<<14); o3=(h3>>18)|(h4<<8);
    f=(uint64_t)o0+pad0;            o0=(uint32_t)f;
    f=(uint64_t)o1+pad1+(f>>32);    o1=(uint32_t)f;
    f=(uint64_t)o2+pad2+(f>>32);    o2=(uint32_t)f;
    f=(uint64_t)o3+pad3+(f>>32);    o3=(uint32_t)f;
    memcpy(mac+0,&o0,4); memcpy(mac+4,&o1,4); memcpy(mac+8,&o2,4); memcpy(mac+12,&o3,4);
}

/* ─── AEAD (RFC 8439 §2.8) ───
   mac_data = aad || pad16(aad) || ct || pad16(ct) || le64(al) || le64(n)
   pk = أول 32 بايت من بلوك ChaCha20 بالعدّاد 0 (لا يُستخدم للتحصيص). */
static int aead_mac(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t al,
                    const uint8_t *ct, size_t n, uint8_t tag[16]){
    uint8_t blk[64]; chacha_block(key,nonce,0,blk);
    size_t ap = al ? (16 - (al & 15)) & 15 : 0;
    size_t cp = n  ? (16 - (n  & 15)) & 15 : 0;
    size_t tl = al + ap + n + cp + 16;
    uint8_t *b = calloc(1, tl ? tl : 1); if(!b) return -1;
    size_t o = 0;
    if (al){ memcpy(b, aad, al); o = al + ap; }
    if (n) { memcpy(b+o, ct, n); o += n + cp; }
    uint64_t al64 = (uint64_t)al, n64 = (uint64_t)n;
    memcpy(b+o, &al64, 8); memcpy(b+o+8, &n64, 8);
    poly1305(blk, b, tl, tag);
    free(b); return 0;
}

int aead_seal(const uint8_t key[32], const uint8_t nonce[12],
              const uint8_t *aad, size_t al,
              const uint8_t *pt, size_t n, uint8_t *out) {
    chacha_xor(key,nonce,pt,n,out);
    uint8_t tag[16];
    if (aead_mac(key,nonce,aad,al,out,n,tag)!=0) return -1;
    memcpy(out+n,tag,16);
    return (int)(n+16);
}
int aead_open(const uint8_t key[32], const uint8_t nonce[12],
              const uint8_t *aad, size_t al,
              const uint8_t *ct, size_t n, uint8_t *out) {
    if (n < 16) return -1;
    size_t cl = n-16;
    uint8_t tag[16];
    if (aead_mac(key,nonce,aad,al,ct,cl,tag)!=0) return -1;
    uint8_t d=0; int i;
    for(i=0;i<16;i++) d |= tag[i]^ct[cl+i];
    if (d) return -1;
    chacha_xor(key,nonce,ct,cl,out);
    return (int)cl;
}

void rand_bytes(uint8_t *buf, size_t n) {
    if (getrandom(buf,n,0)==(ssize_t)n) return;
    int f=open("/dev/urandom",O_RDONLY);
    if (f>=0){ ssize_t r=read(f,buf,n); (void)r; close(f); }
}
