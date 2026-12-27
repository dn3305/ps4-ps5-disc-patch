#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

static void walk(const char *path, int depth) {
    if (depth > 3) return;
    DIR *d = opendir(path);
    if (!d) { printf("ERR opendir %s errno=%d\n", path, errno); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char full[900];
        snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) { printf("ERR lstat %s errno=%d\n", full, errno); continue; }
        if (S_ISDIR(st.st_mode)) {
            printf("D %s\n", full);
            walk(full, depth + 1);
        } else {
            printf("F %lld %s\n", (long long)st.st_size, full);
        }
    }
    closedir(d);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== disc_ls start ===\n");
    walk("/mnt/disc", 0);
    printf("=== disc_ls done ===\n");
    return 0;
}
