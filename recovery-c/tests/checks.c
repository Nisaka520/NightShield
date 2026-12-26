/* Unit checks use the real parser in this translation unit only.
 * The production executable has no test bypass. */
#define wmain recovery_entry
#include "../uv_recover.c"
#undef wmain
#include "fixture.h"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Check failed at line %d\n",__LINE__); return 2; } } while (0)

static int derive_fixture(Source *s) {
    Byte pw[]=SAMPLE_TEXT;
    argon2_context c={0};
    int result;
    c.out=s->dk; c.outlen=32; c.pwd=pw; c.pwdlen=sizeof(pw)-1;
    c.salt=s->h+32; c.saltlen=16; c.ad=s->h; c.adlen=8;
    c.m_cost=65536; c.t_cost=3; c.lanes=4; c.threads=1; c.version=19;
    result=argon2id_ctx(&c);
    ERASE(c); ERASE(pw);
    return result==ARGON2_OK;
}
static int source_fixture(Source *s,Anchor *a,char *name) {
    s->file=walk(a,name,0);
    return s->file!=BAD && info(s->file,0,&s->original_id) &&
        move_bytes(s->file,s->h,80,0) && header(s) && derive_fixture(s);
}
static int fields(Anchor *a) {
    const char *titles[]={"sample-current","sample-older","sample-oldest"};
    const char *rest[]={"guest","dummy-value","local","line\n\x1b[2J","misc"};
    char filename[]="history.vault";
    Source s={0};
    Entry e={0};
    Snapshot v;
    Slice r;
    Byte b[4096]={0},tag[16];
    size_t i,j;
    int good=0;
    if (!source_fixture(&s,a,filename) || s.len>sizeof(b) || !move_bytes(s.file,b,(size_t)s.len,0) ||
        !move_bytes(s.file,tag,16,0) || !decrypt_part(&s,b,(size_t)s.len,tag,s.h,80,s.h+48) ||
        !parse_vault(b,(size_t)s.len,0) || le64(b+20)!=7 || le32(b+28)!=1) goto done;
    r.p=b+32; r.n=(size_t)s.len-32;
    if (!entries(r,&e,1) || e.history!=2 || e.created!=50) goto done;
    for (i=0;i<3;i++) {
        r.p=e.version[i]; r.n=(size_t)(b+s.len-r.p);
        if (!snapshot(&r,&v) || v.modified!=100-i || v.alg!=3-i || v.digits!=(i?6u:8u) ||
            v.period!=(i?30u:60u) || v.seed.n!=16 || sodium_is_zero(v.seed.p,16) ||
            v.ntags!=2 || compare(v.tags[0].p,v.tags[0].n,"first",5) ||
            compare(v.tags[1].p,v.tags[1].n,"second",6)) goto done;
        for (j=0;j<6;j++) {
            const char *expected=j?rest[j-1]:titles[i];
            if (compare(v.field[j].p,v.field[j].n,expected,strlen(expected))) goto done;
        }
    }
    b[20]=0;
    if (parse_vault(b,(size_t)s.len,0)) goto done;
    b[20]=7; b[24]=255; b[56+8+4]=0;
    if (parse_vault(b,(size_t)s.len,0)) goto done;
    good=1;
done:
    if (s.file!=BAD) drop(s.file);
    ERASE(s); ERASE(v); ERASE(e); ERASE(b);
    return good;
}
static int rollback(Anchor *a) {
    Source s={0};
    Stream r={0};
    Plan p={0};
    char filename[]="plus.uvenc";
    int good=0;
    p.anchor=a; p.name="rollback";
    if (!source_fixture(&s,a,filename) || s.frames!=2 || s.h[48]!=255) goto done;
    r.src=&s; r.left=s.len; r.buf=(Byte *)malloc(BLOCK); r.tags=(Byte *)malloc(32);
    if (!r.buf || !r.tags || !package(&r,&p) || !preflight(&p)) goto done;
    /* A different saved second tag must stop after file creation. */
    r.tags[16]^=1;
    good=!second_pass(&r,&p) && p.root.live && p.list[0].node.live && r.index==1;
done:
    release_plan(&p,0); discard(r.buf,BLOCK); discard(r.tags,32);
    if (s.file!=BAD) drop(s.file);
    ERASE(s);
    return good && GetFileAttributesW(L"rollback")==INVALID_FILE_ATTRIBUTES &&
        GetLastError()==ERROR_FILE_NOT_FOUND;
}
int main(void) {
    const char *forbidden[]={"","..",".","a:","Nul .ext","cOm0","CONIN$","PRN","LPT¹","aux","NUL",
        "a/b","a\\b","C:\\a","a*","a ","a.","\x7f","\xc2\x80","\xc0\x80","\xed\xa0\x80",
        "\xf4\x90\x80\x80","e\xcc\x81","\xe1\x84\x80\xe1\x85\xa1"};
    Byte a[24],out[24];
    Source s={0};
    Anchor base={BAD,0};
    char *path;
    size_t i;
    CHECK(sodium_init()>=0);
    for (i=0;i<COUNT(forbidden);i++) CHECK(!component(forbidden[i],strlen(forbidden[i]),NULL,NULL));
    CHECK(component("한",3,NULL,NULL) && component("é",2,NULL,NULL));
    randombytes_buf(a,24);
    memset(a,255,23); a[23]&=127;
    CHECK(nonce_at(out,a,1) && sodium_is_zero(out,23) && out[23]==a[23]+1);
    memset(a,255,24);
    CHECK(!nonce_at(out,a,1));
    memcpy(s.h,"USBENC01",8); s.h[8]=1; s.h[10]=80; s.h[12]=1; s.h[13]=19; s.h[14]=1;
    s.h[18]=1; s.h[20]=3; s.h[24]=4; s.h[30]=16; s.h[72]=1; s.h[74]=16;
    s.original_id.size=1048721;
    randombytes_buf(s.h+32,40); s.h[71]&=127;
    CHECK(header(&s) && s.frames==2);
    for (i=0;i<32;i++) {
        s.h[i]^=128; CHECK(!header(&s)); s.h[i]^=128;
    }
    memset(s.h+48,255,24); CHECK(!header(&s));
    s.h[71]=127; s.h[72]=0; s.h[74]=0; s.h[77]=1;
    s.original_id.size=80+(UINT64_C(1)<<40)+32*BLOCK;
    CHECK(header(&s) && s.frames==BLOCK);
    s.h[72]=1; CHECK(!header(&s));
    path=exe_path(&base.no_output);
    CHECK(path && (base.base=walk(&base,path,1))!=BAD);
    discard(path,strlen(path)+1);
    CHECK(fields(&base));
    CHECK(rollback(&base));
    drop(base.base);
    puts("Header, Unicode, nonce, vault fields and second-pass rollback OK.");
    return 0;
}
