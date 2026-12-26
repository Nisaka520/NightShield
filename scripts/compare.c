/* Test-only v1 reader. All inputs come from the fresh synthetic case directory. */
#define wmain recovery_entry
#include "../recovery-c/uv_recover.c"
#undef wmain
#include <fcntl.h>
#include <io.h>

static int read_exact_file(const char *name, Byte *out, size_t length) {
    FILE *f = NULL;
    int ok;
    if (fopen_s(&f, name, "rb") || !f) return 0;
    ok = fread(out, 1, length, f) == length && fgetc(f) == EOF && !ferror(f);
    return fclose(f) == 0 && ok;
}

int main(void) {
    Source s = {0};
    argon2_context ctx = {0};
    Byte phrase_bytes[] = " example-only 演练e\xcc\x81 ";
    Byte expected[4097], encoded[4096+96], extra[32];
    int ok = 0;
    size_t n;
    if (_setmode(_fileno(stdin), _O_BINARY) < 0 || sodium_init() < 0) return 2;
    n = fread(expected, 1, sizeof(expected), stdin);
    if (ferror(stdin) || n < 32 || n > 4096 ||
        !read_exact_file("data/main.vault", encoded, n+96) ||
        !read_exact_file("test.key", extra, 32)) goto done;
    memcpy(s.h, encoded, 80);
    s.original_id.size = n+96;
    if (!header(&s) || !s.vault || !s.h[15] || s.len != n) goto done;
    ctx.out = s.dk; ctx.outlen = 32;
    ctx.pwd = phrase_bytes; ctx.pwdlen = sizeof(phrase_bytes)-1;
    ctx.salt = s.h+32; ctx.saltlen = 16;
    ctx.secret = extra; ctx.secretlen = 32;
    ctx.ad = s.h; ctx.adlen = 8;
    ctx.m_cost = le32(s.h+16); ctx.t_cost = 3; ctx.lanes = 4;
    ctx.threads = 1; ctx.version = ARGON2_VERSION_13;
    ctx.flags = ARGON2_FLAG_CLEAR_PASSWORD | ARGON2_FLAG_CLEAR_SECRET;
    ok = argon2id_ctx(&ctx) == ARGON2_OK &&
        decrypt_part(&s, encoded+80, n, encoded+80+n, s.h, 80, s.h+48) &&
        parse_vault(encoded+80, n, 0) && !memcmp(encoded+80, expected, n);
done:
    ERASE(expected); ERASE(encoded); ERASE(extra); ERASE(phrase_bytes); ERASE(ctx); ERASE(s);
    return ok ? 0 : 1;
}
