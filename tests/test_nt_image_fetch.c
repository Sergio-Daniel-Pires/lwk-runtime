#include "nt/nt_image_fetch.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

int main(void) {
    char path[PATH_MAX];
    struct stat st;

    if (lwk_nt_image_fetch(path, sizeof(path)) != 0) {
        fprintf(stderr, "lwk_nt_image_fetch failed\n");
        return 1;
    }
    if (!path[0] || stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size == 0) {
        fprintf(stderr, "invalid fetched image path: %s\n", path);
        return 1;
    }
    printf("[OK] cached ntoskrnl.exe: %s (%lld bytes)\n",
           path, (long long)st.st_size);
    return 0;
}
