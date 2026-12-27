#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

static time_t now;
static int count;

static void walk(const char *path, int depth) {
    if (depth > 5 || count > 2000) return;
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char full[900];
        snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (strstr(de->d_name, "CUSA07319")) printf("DIRMATCH %s\n", full);
            walk(full, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            int match = strstr(full, "CUSA07319") != NULL;
            int big = st.st_size >= (50LL*1024*1024);
            int recent = (now - st.st_mtime) < 3600;
            if (match || (big && recent)) {
                count++;
                printf("FILE size=%lld mtime=%lld age=%lld %s\n", (long long)st.st_size,
                       (long long)st.st_mtime, (long long)(now - st.st_mtime), full);
            }
        }
    }
    closedir(d);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    now = time(NULL);
    printf("=== find_recent start now=%lld ===\n", (long long)now);
    walk("/user", 0);
    walk("/data", 0);
    printf("=== find_recent done count=%d ===\n", count);
    return 0;
}
