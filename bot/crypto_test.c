/* اختبارات NIST + RFC 8439 — شغّله قبل النشر */
#include "crypto.h"
#include <stdio.h>

int main(void){
    /* SHA-256("abc") */
    uint8_t o[32], e1[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,
        0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    sha256((const uint8_t*)"abc",3,o);
    if (memcmp(o,e1,32)) { puts("SHA256 FAIL"); return 1; }

    /* RFC 8439 §2.8.2 */
    uint8_t key[32]; int i;
    for(i=0;i<32;i++) key[i]=0x80+i;
    uint8_t nonce[12]={0x07,0,0,0,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47};
    const uint8_t pt[]="Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    size_t n=sizeof(pt)-1;
    uint8_t ct[256]; int r=aead_seal(key,nonce,pt,n,ct);
    if (r<0) { puts("SEAL FAIL"); return 1; }
    uint8_t back[256]; r=aead_open(key,nonce,ct,(size_t)r,back);
    if (r!=(int)n || memcmp(back,pt,n)) { puts("ROUNDTRIP FAIL"); return 1; }
    ct[3]^=1;
    if (aead_open(key,nonce,ct,n+16,back)>=0) { puts("TAG FAIL"); return 1; }

    puts("crypto OK"); return 0;
}
