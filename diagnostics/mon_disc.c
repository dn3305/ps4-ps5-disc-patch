#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

static int list_disc(char *out, size_t outsz) {
    DIR *d = opendir("/mnt/disc");
    if (!d) {
        snprintf(out, outsz, "opendir failed errno=%d", errno);
        return -1;
    }
    int count = 0;
    size_t used = 0;
    out[0] = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        count++;
        if (used + 1 < outsz) {
            int n = snprintf(out + used, outsz - used, "%s%s", used ? "," : "", de->d_name);
            if (n > 0) used += (size_t)n;
            if (used >= outsz) used = outsz - 1;
        }
    }
    closedir(d);
    if (count == 0) snprintf(out, outsz, "<empty>");
    return count;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char initial[2048];
    int init_count = list_disc(initial, sizeof(initial));
    printf("MON_DISC start initial_count=%d entries=%s\n", init_count, initial);
    fflush(stdout);

    int max_iters = 1200; /* 120s at 100ms */
    for (int i = 0; i < max_iters; i++) {
        usleep(100000);
        char cur[2048];
        int cnt = list_disc(cur, sizeof(cur));
        if (cnt != init_count || strcmp(cur, initial) != 0) {
            printf("MON_DISC CHANGE at iter=%d t=%.1fs count=%d entries=%s\n", i, i * 0.1, cnt, cur);
            /* Give any follow-up a brief moment, then snapshot again */
            usleep(1000000);
            char cur2[2048];
            int cnt2 = list_disc(cur2, sizeof(cur2));
            printf("MON_DISC AFTER_1S count=%d entries=%s\n", cnt2, cur2);
            fflush(stdout);
            return 0;
        }
        if ((i + 1) % 50 == 0) {
            printf("MON_DISC heartbeat t=%.0fs count=%d entries=%s\n", (i + 1) * 0.1, cnt, cur);
            fflush(stdout);
        }
    }
    printf("MON_DISC timeout no change initial_count=%d entries=%s\n", init_count, initial);
    fflush(stdout);
    return 0;
}
