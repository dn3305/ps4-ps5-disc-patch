#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64enc(FILE *out, const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i+1] << 8) | p[i+2];
        fputc(b64[(v >> 18) & 63], out); fputc(b64[(v >> 12) & 63], out);
        fputc(b64[(v >> 6) & 63], out); fputc(b64[v & 63], out);
        i += 3;
        if ((i % 57) == 0) fputc('\n', out);
    }
    if (i < n) {
        uint32_t v = (uint32_t)p[i] << 16;
        if (i + 1 < n) v |= (uint32_t)p[i+1] << 8;
        fputc(b64[(v >> 18) & 63], out); fputc(b64[(v >> 12) & 63], out);
        fputc((i + 1 < n) ? b64[(v >> 6) & 63] : '=', out); fputc('=', out);
    }
    fputc('\n', out);
}

static uint8_t *readfile(const char *path, size_t *lenp) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    off_t sz = lseek(fd, 0, SEEK_END);
    lseek(fd, 0, SEEK_SET);
    if (sz < 0 || sz > (64<<20)) { close(fd); return NULL; }
    uint8_t *buf = malloc((size_t)sz + 1);
    if (!buf) { close(fd); return NULL; }
    ssize_t total = 0;
    while (total < sz) {
        ssize_t n = read(fd, buf + total, (size_t)(sz - total));
        if (n <= 0) break;
        total += n;
    }
    close(fd);
    *lenp = (size_t)total;
    return buf;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *files[] = {
        "/system_data/settings/sysreg.000",
        "/system_data/settings/sysreg.001",
        "/system_data/settings/sysreg.002",
        "/system_data/settings/sysreg.003",
        "/system_data/eap/rodata/sysreg.009",
        "/system_data/settings/sysreg.001.bup",
        "/system_data/settings/sysreg.002.bup",
        NULL
    };
    for (int i = 0; files[i]; i++) {
        size_t n = 0;
        uint8_t *buf = readfile(files[i], &n);
        if (!buf) { fprintf(stderr, "ERR %s\n", files[i]); continue; }
        printf("FILE %s %zu\n", files[i], n);
        b64enc(stdout, buf, n);
        printf("ENDFILE %s\n", files[i]);
        free(buf);
    }
    /* compare bup files */
    const char *pairs[][2] = {
        {"/system_data/settings/sysreg.001", "/system_data/settings/sysreg.001.bup"},
        {"/system_data/settings/sysreg.002", "/system_data/settings/sysreg.002.bup"},
        {NULL, NULL}
    };
    for (int i = 0; pairs[i][0]; i++) {
        size_t a = 0, b = 0;
        uint8_t *A = readfile(pairs[i][0], &a);
        uint8_t *B = readfile(pairs[i][1], &b);
        if (!A || !B) { printf("CMP %s %s MISSING\n", pairs[i][0], pairs[i][1]); free(A); free(B); continue; }
        int eq = (a == b) && memcmp(A, B, a) == 0;
        size_t d = 0; int found = -1;
        if (!eq && a == b) { for (d = 0; d < a; d++) if (A[d] != B[d]) { found = (int)d; break; } }
        printf("CMP %s %s equal=%d sizeA=%zu sizeB=%zu firstdiff=%d\n", pairs[i][0], pairs[i][1], eq, a, b, found);
        free(A); free(B);
    }
    printf("DUMP_DONE\n");
    return 0;
}
