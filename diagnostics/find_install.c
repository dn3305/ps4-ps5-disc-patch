#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

static void list1(const char *path) {
    DIR *d = opendir(path);
    if (!d) { printf("ERR opendir %s errno=%d\n", path, errno); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char full[900];
        snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) { printf("ERR lstat %s errno=%d\n", full, errno); continue; }
        if (S_ISDIR(st.st_mode)) printf("D %s\n", full);
        else printf("F %lld %s (mtime=%lld)\n", (long long)st.st_size, full, (long long)st.st_mtime);
        if (S_ISDIR(st.st_mode)) {
            DIR *d2 = opendir(full);
            if (!d2) continue;
            struct dirent *de2;
            while ((de2 = readdir(d2)) != NULL) {
                if (!strcmp(de2->d_name, ".") || !strcmp(de2->d_name, "..")) continue;
                char full2[1024];
                snprintf(full2, sizeof(full2), "%s/%s", full, de2->d_name);
                struct stat st2;
                if (lstat(full2, &st2) == 0) {
                    if (S_ISDIR(st2.st_mode)) printf("D   %s\n", full2);
                    else printf("F   %lld %s\n", (long long)st2.st_size, full2);
                }
            }
            closedir(d2);
        }
    }
    closedir(d);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("=== find_install start ===\n");
    const char *paths[] = {"/user", "/user/app", "/user/appmeta", "/mnt/disc", NULL};
    for (int i = 0; paths[i]; i++) {
        printf("---- %s ----\n", paths[i]);
        list1(paths[i]);
    }
    printf("=== find_install done ===\n");
    return 0;
}
