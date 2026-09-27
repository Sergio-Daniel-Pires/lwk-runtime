#ifndef NT_IMAGE_FETCH_H
#define NT_IMAGE_FETCH_H

#include <stddef.h>

/* Acquire the selected signed Windows 11 ntoskrnl.exe into the local cache.
 * The returned path is NUL terminated and remains valid until the caller
 * changes the buffer. */
int lwk_nt_image_fetch(char *path, size_t path_size);

#endif
