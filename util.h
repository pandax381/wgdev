#ifndef UTIL_H
#define UTIL_H

#include <stdio.h>
#include <stdint.h>

#ifndef MAX
#define MAX(x, y) ((x) > (y) ? (x) : (y))
#endif
#ifndef MIN
#define MIN(x, y) ((x) < (y) ? (x) : (y))
#endif

#include <endian.h>
#define htonll(x) htobe64(x)
#define ntohll(x) be64toh(x)

extern void
hexdump(FILE *fp, const void *data, size_t size);
extern void
cdump(FILE *fp, const void *data, size_t size, char *name);

#endif
