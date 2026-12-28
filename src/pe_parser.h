// AI assistance: Claude Sonnet 5.6 suggested this interface.
#ifndef PE_PARSER_H
#define PE_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct
{
    uint8_t *data;
    size_t size;
} PEFile;

bool pe_load(PEFile *pe, const char *path);
void pe_free(PEFile *pe);

bool pe_read(const PEFile *pe, size_t offset, void *out, size_t len);

bool rva_to_offset(const PEFile *pe, uint32_t rva, size_t *out);

#endif