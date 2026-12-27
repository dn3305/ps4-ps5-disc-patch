#include <stdio.h>
#include <dirent.h>
#include <sys/stat.h>
#include <string.h>
#include <errno.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *dirs[] = {"/dev", NULL};
    for (int k = 0; dirs[k]; k++) {
        DIR *d = opendir(dirs[k]);
        if (!d) { printf("opendir(%s) failed errno=%d\n", dirs[k], errno); continue; }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            char path[512];
            snprintf(path, sizeof(path), "%s/%s", dirs[k], de->d_name);
            struct stat st;
            if (stat(path, &st) == 0) {
                printf("%s type=%o mode=%o rdev=%#llx\n", path, st.st_mode & S_IFMT, st.st_mode & 0777,
                       (unsigned long long)st.st_rdev);
            } else {
                printf("%s stat failed errno=%d\n", path, errno);
            }
        }
        closedir(d);
    }
    return 0;
}
