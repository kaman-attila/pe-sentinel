#ifndef PE_PARSER_H
#define PE_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pe_types.h"

typedef struct
{
    uint8_t *data;
    size_t size;
    uint32_t pe_offset;
    CoffHeader coff;
    size_t opt_offset;
    size_t table_offset;
    uint32_t size_of_headers;
} PEFile;

bool pe_load(PEFile *pe, const char *path);
void pe_free(PEFile *pe);
bool pe_read(const PEFile *pe, size_t offset, void *out, size_t len);
bool pe_parse(PEFile *pe);
bool rva_to_offset(const PEFile *pe, uint32_t rva, size_t *out);
bool pe_print_sections(const PEFile *pe);
bool pe_print_headers(const PEFile *pe);

#endif