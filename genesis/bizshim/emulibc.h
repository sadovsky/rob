/* Stands in for BizHawk's waterbox emulibc.h when its Genesis core is built as a plain shared library. */
#ifndef ROB_EMULIBC_H
#define ROB_EMULIBC_H
#include <stddef.h>
#define ECL_ENTRY
#define ECL_EXPORT __attribute__((visibility("default"))) __attribute__((used))
#define ECL_SEALED
#define ECL_INVISIBLE
void *alloc_sealed(size_t size);
void *alloc_invisible(size_t size);
void *alloc_plain(size_t size);
void _debug_puts(const char *);
#endif
