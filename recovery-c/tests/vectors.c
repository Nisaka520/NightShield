/* Independent v1 writer, for synthetic interop fixtures only. Never linked
 * into the recovery program. Run in a fresh private test directory. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <argon2.h>
#include <sodium.h>
#include "fixture.h"

typedef unsigned char U;
enum { B=1048576 };
static U data[3*B],aux[32];
static size_t used;
static void demand(int ok) { if (!ok) { fputs("Vector setup failed\n",stderr); exit(2); } }
static void put(U *p,uint64_t n,int width) {
    while (width--) { *p++=(U)n; n>>=8; }
}
static void raw(const void *p,size_t n) {
    demand(n<=sizeof(data)-used);
    memcpy(data+used,p,n); used+=n;
}
static void num(uint64_t n,int width) {
    U p[8];
    put(p,n,width); raw(p,(size_t)width);
}
static void str(const char *s) { num(strlen(s),4); raw(s,strlen(s)); }
static void id(void) {
    U p[16];
    do { randombytes_buf(p,16); } while (sodium_is_zero(p,16));
    raw(p,16); sodium_memzero(p,16);
}
static void reset(void) { sodium_memzero(data,sizeof(data)); used=0; }
static void snapshot(unsigned i) {
    const char *names[]={"sample-current","sample-older","sample-oldest"};
    num(100-i,8); str(names[i]); str("guest"); str("dummy-value"); str("local");
    str("line\n\x1b[2J"); str("misc"); num(2,1); str("first"); str("second");
    num(1,1); num(3-i,1); num(i?6:8,1); num(i?30:60,2); num(16,1); id();
}
static void vault(int empty) {
    reset(); raw("VDB1",4); id(); num(7,8); num(!empty,4);
    if (!empty) { id(); num(50,8); snapshot(0); num(2,1); snapshot(1); snapshot(2); }
}
static void package(int kind,int count) {
    reset(); raw("PKG1",4); num(kind,4); num(count,4);
}
static void record(const char *s,int type,size_t length) {
    size_t j;
    num(type,2); num(strlen(s),2); num(length,8); raw(s,strlen(s));
    demand(length<=sizeof(data)-used);
    for (j=0;j<length;j++) data[used++]=(U)(j%251);
}
static void write_bytes(FILE *f,const U *p,size_t n) {
    demand(fwrite(p,1,n,f)==n);
}
static void factor(const char *name,int n) {
    FILE *f=fopen(name,"wbx");
    demand(f!=NULL);
    randombytes_buf(aux,32); write_bytes(f,aux,(size_t)n);
    demand(!fclose(f));
}
static void seal(const char *name,int v,int big,int dual,int carry) {
    FILE *f=fopen(name,"wbx");
    U h[96]={0},dk[32],iv[24],tag[16],pw[]=SAMPLE_TEXT;
    argon2_context ctx={0};
    size_t offset=0,index=0;
    unsigned long long z;
    demand(f!=NULL);
    memcpy(h,v?"USBVLT01":"USBENC01",8);
    h[8]=1; h[10]=80; h[12]=1; h[13]=19; h[14]=1; h[15]=(U)dual;
    put(h+16,big?262144:65536,4); h[20]=3; h[24]=4;
    if (!v) put(h+28,B,4);
    do {
        randombytes_buf(h+32,40);
        memcpy(iv,h+48,24);
        if (!v && used>B) sodium_increment(iv,24);
    } while ((carry && h[48]!=255) || sodium_is_zero(iv,24));
    memcpy(iv,h+48,24);
    put(h+72,used,8);
    ctx.out=dk; ctx.outlen=32; ctx.version=19;
    ctx.pwd=pw; ctx.pwdlen=sizeof(pw)-1;
    if (dual) { ctx.secret=aux; ctx.secretlen=32; }
    ctx.t_cost=3; ctx.lanes=4; ctx.threads=1; ctx.m_cost=big?262144:65536;
    ctx.salt=h+32; ctx.saltlen=16; ctx.ad=h; ctx.adlen=8;
    demand(argon2id_ctx(&ctx)==ARGON2_OK);
    write_bytes(f,h,80);
    while (offset<used) {
        size_t len=used-offset;
        U *p=data+offset;
        if (!v) {
            if (len>B) len=B;
            put(h+80,index++,8); put(h+88,len,4); h[92]=(U)(offset+len==used);
            write_bytes(f,h+80,16);
        }
        demand(crypto_aead_xchacha20poly1305_ietf_encrypt_detached(
            p,tag,&z,p,len,h,v?80:96,NULL,iv,dk)==0 && z==16);
        write_bytes(f,p,len); write_bytes(f,tag,16);
        offset+=len; sodium_increment(iv,24);
    }
    demand(!fclose(f));
    sodium_memzero(dk,32); sodium_memzero(pw,sizeof(pw)); sodium_memzero(&ctx,sizeof(ctx));
    reset();
}
int main(void) {
    demand(sodium_init()>=0);
    factor("short.bin",31); factor("other.bin",32); factor("factor.bin",32);
    vault(1); seal("empty.vault",1,1,1,0);
    vault(0); seal("history.vault",1,0,0,0);
    vault(0); seal("dual.vault",1,0,1,0);
    vault(1); seal("large.vault",1,1,0,0);
    vault(0); data[used-17]=15; seal("badseed.vault",1,0,0,0);
    vault(0); data[68]=0xc0; seal("badutf.vault",1,0,0,0);
    vault(1); num(0,1); seal("extra.vault",1,0,0,0);
    package(1,1); record("a",1,0); seal("zero.bin",0,0,0,0);
    package(2,1); record("only",2,0); seal("emptydir.bin",0,0,0,0);
    package(1,1); record("a",1,B-25); seal("exact.uvenc",0,0,0,0);
    package(1,1); record("a",1,B-24); seal("plus.uvenc",0,0,0,1);
    package(2,3); record("资料",2,0); record("资料/a.bin",1,B+1); record("资料/空",2,0);
    seal("tree.uvenc",0,1,1,1);
    package(2,3); record("x",2,0); record("x/a",1,B-55); record("x/猫",1,25);
    seal("split.uvenc",0,0,0,0);
    package(1,1); record("CON .txt",1,0); seal("device.bin",0,0,0,0);
    package(1,1); record("LPT².log",1,0); seal("lpt.bin",0,0,0,0);
    package(2,2); record("a",2,0); record("a/../p",1,0); seal("escape.bin",0,0,0,0);
    package(2,2); record("a",2,0); record("a/b/c",1,0); seal("missing.bin",0,0,0,0);
    package(2,3); record("a",2,0); record("a/SS",1,0); record("a/ß",1,0);
    seal("case.bin",0,0,0,0);
    package(1,1); record("e\xcc\x81",1,0); seal("nfd.bin",0,0,0,0);
    package(1,1); record("a",1,0); num(0,1); seal("tail.bin",0,0,0,0);
    sodium_memzero(aux,32); return 0;
}
