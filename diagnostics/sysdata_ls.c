#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static void walk(const char *path, int depth) {
    if (depth > 7) return;
    DIR *d = opendir(path);
    if (!d) { printf("ERR opendir %s errno=%d\n", path, errno); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char full[1024];
        snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) { printf("ERR lstat %s errno=%d\n", full, errno); continue; }
        if (S_ISDIR(st.st_mode)) {
            printf("D %s\n", full);
            walk(full, depth + 1);
        } else if (S_ISLNK(st.st_mode)) {
            char buf[512]; ssize_t n = readlink(full, buf, sizeof(buf)-1);
            if (n > 0) { buf[n] = 0; printf("L %s -> %s\n", full, buf); }
            else printf("L %s\n", full);
        } else if (S_ISREG(st.st_mode)) {
            printf("F %lld %s\n", (long long)st.st_size, full);
        } else {
            printf("O %o %s\n", st.st_mode & 0170000, full);
        }
    }
    closedir(d);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== sysdata_ls start ===\n");
    walk("/system_data", 0);
    printf("=== also /system_data/settings? (above) ===\n");
    walk("/data", 0);
    printf("=== sysdata_ls done ===\n");
    return 0;
}
