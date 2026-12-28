#include "pe_parser.h"
#include "pe_types.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

bool pe_load(PEFile *pe, const char *path)
{
    if (pe == NULL || path == NULL)
    {
        return false;
    }

    pe->data = NULL;
    pe->size = 0;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL)
    {
        perror(path);
        return false;
    }

    if (fseek(fp, 0, SEEK_END) != 0)
    {
        perror("fseek");
        fclose(fp);
        return false;
    }

    long file_size = ftell(fp);
    if (file_size < 0)
    {
        perror("ftell");
        fclose(fp);
        return false;
    }
    if (file_size == 0)
    {
        fprintf(stderr, "Error: %s is empty\n", path);
        fclose(fp);
        return false;
    }

    if (fseek(fp, 0, SEEK_SET) != 0)
    {
        perror("fseek");
        fclose(fp);
        return false;
    }

    uint8_t *buffer = malloc((size_t)file_size);
    if (buffer == NULL)
    {
        perror("malloc");
        fclose(fp);
        return false;
    }

    size_t bytes_read = fread(buffer, 1, (size_t)file_size, fp);
    fclose(fp);

    if (bytes_read != (size_t)file_size)
    {
        fprintf(stderr, "Error: could not read entire file %s\n", path);
        free(buffer);
        return false;
    }

    pe->data = buffer;
    pe->size = (size_t)file_size;
    return true;
}

void pe_free(PEFile *pe)
{
    if (pe == NULL)
    {
        return;
    }

    free(pe->data);
    pe->data = NULL;
    pe->size = 0;
}

bool pe_read(const PEFile *pe, size_t offset, void *out, size_t len)
{
    if (pe == NULL || pe->data == NULL)
    {
        return false;
    }

    if (offset > pe->size || len > pe->size - offset)
    {
        return false;
    }

    if (len == 0)
    {
        return true;
    }

    if (out == NULL)
    {
        return false;
    }

    memcpy(out, pe->data + offset, len);
    return true;
}

bool rva_to_offset(const PEFile *pe, uint32_t rva, size_t *out)
{
    if (pe == NULL || pe->data == NULL || out == NULL)
    {
        return false;
    }

    uint8_t mz[2];
    if (!pe_read(pe, 0, mz, sizeof(mz)) || mz[0] != 'M' || mz[1] != 'Z')
    {
        return false;
    }

    uint32_t pe_offset;
    if (!pe_read(pe, 0x3C, &pe_offset, sizeof(pe_offset)))
    {
        return false;
    }

    uint8_t pe_sig[4];
    if (!pe_read(pe, pe_offset, pe_sig, sizeof(pe_sig)) ||
        pe_sig[0] != 'P' || pe_sig[1] != 'E' ||
        pe_sig[2] != '\0' || pe_sig[3] != '\0')
    {
        return false;
    }

    if (pe_offset > pe->size || pe->size - pe_offset < 4 + sizeof(CoffHeader))
    {
        return false;
    }

    CoffHeader coff;
    if (!pe_read(pe, (size_t)pe_offset + 4, &coff, sizeof(coff)))
    {
        return false;
    }

    if (coff.NumberOfSections > PE_MAX_SECTIONS)
    {
        return false;
    }

    size_t opt_offset = (size_t)pe_offset + 4 + sizeof(CoffHeader);
    if (coff.SizeOfOptionalHeader > pe->size - opt_offset)
    {
        return false;
    }

    if (coff.SizeOfOptionalHeader >= 64)
    {
        uint32_t size_of_headers;
        if (!pe_read(pe, opt_offset + 60, &size_of_headers, sizeof(size_of_headers)))
        {
            return false;
        }

        if (rva < size_of_headers)
        {
            if (rva >= pe->size)
            {
                return false;
            }
            *out = (size_t)rva;
            return true;
        }
    }

    size_t table_offset = opt_offset + coff.SizeOfOptionalHeader;
    size_t table_bytes = (size_t)coff.NumberOfSections * sizeof(SectionHeader);
    if (table_bytes > pe->size - table_offset)
    {
        return false;
    }

    for (uint16_t i = 0; i < coff.NumberOfSections; i++)
    {
        SectionHeader sec;
        size_t sec_offset = table_offset + (size_t)i * sizeof(SectionHeader);
        if (!pe_read(pe, sec_offset, &sec, sizeof(sec)))
        {
            return false;
        }

        if (rva < sec.VirtualAddress)
        {
            continue;
        }

        uint32_t delta = rva - sec.VirtualAddress;
        uint32_t span = (sec.VirtualSize != 0) ? sec.VirtualSize : sec.SizeOfRawData;

        if (delta < span)
        {
            if (sec.PointerToRawData == 0 || delta >= sec.SizeOfRawData)
            {
                return false;
            }

            if (sec.PointerToRawData > pe->size || delta >= pe->size - sec.PointerToRawData)
            {
                return false;
            }

            *out = (size_t)sec.PointerToRawData + delta;
            return true;
        }
    }

    return false;
}