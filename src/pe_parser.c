#include "pe_parser.h"
#include "pe_types.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>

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

    if (rva < pe->size_of_headers)
    {
        if (rva >= pe->size)
        {
            return false;
        }
        *out = (size_t)rva;
        return true;
    }

    for (uint16_t i = 0; i < pe->coff.NumberOfSections; i++)
    {
        SectionHeader sec;
        size_t sec_offset = pe->table_offset + (size_t)i * sizeof(SectionHeader);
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

bool pe_parse(PEFile *pe)
{
    if (pe == NULL || pe->data == NULL)
    {
        return false;
    }

    pe->pe_offset = 0;
    pe->coff = (CoffHeader){0};
    pe->opt_offset = 0;
    pe->table_offset = 0;
    pe->size_of_headers = 0;

    uint8_t mz[2];
    if (!pe_read(pe, 0, mz, sizeof(mz)) || mz[0] != 'M' || mz[1] != 'Z')
    {
        fprintf(stderr, "Missing MZ signature.\n");
        return false;
    }

    uint32_t pe_offset = 0;
    if (!pe_read(pe, 0x3C, &pe_offset, sizeof(pe_offset)))
    {
        fprintf(stderr, "I could not read e_lfanew at offset 0x3C.\n");
        return false;
    }

    uint8_t pe_sig[4];
    if (!pe_read(pe, pe_offset, pe_sig, sizeof(pe_sig)) ||
        memcmp(pe_sig, "PE\0\0", 4) != 0)
    {
        fprintf(stderr, "Missing PE signature at offset 0x%X\n", (unsigned int)pe_offset);
        return false;
    }

    CoffHeader coff;
    if (!pe_read(pe, (size_t)pe_offset + 4, &coff, sizeof(coff)))
    {
        fprintf(stderr, "COFF header is out of bounds\n");
        return false;
    }

    if (coff.NumberOfSections > PE_MAX_SECTIONS)
    {
        fprintf(stderr, "Too many sections (%u, max: %d)\n",
                (unsigned int)coff.NumberOfSections, PE_MAX_SECTIONS);
        return false;
    }

    size_t optional_offset = (size_t)pe_offset + 4 + sizeof(CoffHeader);
    if (coff.SizeOfOptionalHeader > pe->size - optional_offset)
    {
        fprintf(stderr, "Optional header extends past end of file.\n");
        return false;
    }

    uint32_t size_of_headers = 0;
    if (coff.SizeOfOptionalHeader >= 64)
    {
        if (!pe_read(pe, optional_offset + 60, &size_of_headers, sizeof(size_of_headers)))
        {
            fprintf(stderr, "I could not read SizeOfHeaders.\n");
            return false;
        }
    }

    size_t table_offset = optional_offset + coff.SizeOfOptionalHeader;
    size_t table_bytes = (size_t)coff.NumberOfSections * sizeof(SectionHeader);
    if (table_bytes > pe->size - table_offset)
    {
        fprintf(stderr, "Error: section table is truncated\n");
        return false;
    }

    pe->pe_offset = pe_offset;
    pe->coff = coff;
    pe->opt_offset = optional_offset;
    pe->table_offset = table_offset;
    pe->size_of_headers = size_of_headers;
    return true;
}

bool pe_print_sections(const PEFile *pe)
{
    if (pe == NULL || pe->pe_offset > pe->size || pe->size - pe->pe_offset < 4 + sizeof(CoffHeader))
    {
        fprintf(stderr, "Error: COFF header is out of bounds\n");
        return false;
    }

    printf("Number of sections: %u\n", (unsigned int)pe->coff.NumberOfSections);

    if (pe->coff.NumberOfSections > PE_MAX_SECTIONS)
    {
        fprintf(stderr, "Error: too many sections (%u, max %d)\n",
                (unsigned int)pe->coff.NumberOfSections, PE_MAX_SECTIONS);
        return false;
    }

    for (uint16_t i = 0; i < pe->coff.NumberOfSections; i++)
    {
        SectionHeader sec;
        size_t offset = pe->table_offset + (size_t)i * sizeof(SectionHeader);

        if (!pe_read(pe, offset, &sec, sizeof(sec)))
        {
            fprintf(stderr, "Error: could not read section header %u\n", (unsigned int)i);
            return false;
        }

        char r = (sec.Characteristics & PE_SCN_MEM_READ) ? 'R' : '-';
        char w = (sec.Characteristics & PE_SCN_MEM_WRITE) ? 'W' : '-';
        char x = (sec.Characteristics & PE_SCN_MEM_EXECUTE) ? 'X' : '-';

        printf("%-8.8s  VA: 0x%08X  VSize: 0x%08X  RawOff: 0x%08X  RawSize: 0x%08X  Perm: %c%c%c\n",
               (const char *)sec.Name,
               (unsigned int)sec.VirtualAddress,
               (unsigned int)sec.VirtualSize,
               (unsigned int)sec.PointerToRawData,
               (unsigned int)sec.SizeOfRawData,
               r, w, x);
    }

    return true;
}

bool pe_print_headers(const PEFile *pe)
{
    printf("DOS header @ 0x0\n");
    printf("e_magic: MZ\n");
    printf("e_lfanew: 0x%X\n", (unsigned int)pe->pe_offset);

    printf("PE signature @ 0x%X\n", (unsigned int)pe->pe_offset);

    printf("COFF header @ 0x%X\n", (unsigned int)(pe->pe_offset + 4));
    printf("Machine: 0x%04X\n", (unsigned int)pe->coff.Machine);
    printf("Sections: %u\n", (unsigned int)pe->coff.NumberOfSections);
    printf("Time: %u\n", (unsigned int)pe->coff.TimeDateStamp);
    printf("Pointer to Symbol: %u\n", (unsigned int)pe->coff.PointerToSymbolTable);
    printf("Symbol count: %u\n", (unsigned int)pe->coff.NumberOfSymbols);
    printf("Header size: %u\n", (unsigned int)pe->coff.SizeOfOptionalHeader);
    printf("Characteristics: %u\n", (unsigned int)pe->coff.Characteristics);

    printf("Optional header @ 0x%zX\n", pe->opt_offset);
    printf("Entry point RV @ 0x%zX\n", pe->opt_offset + 16);
}