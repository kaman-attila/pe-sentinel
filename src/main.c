#include "pe_parser.h"
#include "pe_types.h"

#include <stdio.h>
#include <stdint.h>

bool pe_print_sections(const PEFile *pe, uint32_t pe_offset)
{
    if (pe == NULL || pe_offset > pe->size || pe->size - pe_offset < 4 + sizeof(CoffHeader))
    {
        fprintf(stderr, "Error: COFF header is out of bounds\n");
        return false;
    }

    CoffHeader coff;
    if (!pe_read(pe, (size_t)pe_offset + 4, &coff, sizeof(coff)))
    {
        fprintf(stderr, "Error: could not read COFF header\n");
        return false;
    }

    printf("Number of sections: %u\n", (unsigned int)coff.NumberOfSections);

    if (coff.NumberOfSections > PE_MAX_SECTIONS)
    {
        fprintf(stderr, "Error: too many sections (%u, max %d)\n",
                (unsigned int)coff.NumberOfSections, PE_MAX_SECTIONS);
        return false;
    }

    size_t header_span = 4 + sizeof(CoffHeader) + coff.SizeOfOptionalHeader;
    if (pe->size - pe_offset < header_span)
    {
        fprintf(stderr, "Error: optional header extends past end of file\n");
        return false;
    }

    size_t table_offset = (size_t)pe_offset + header_span;
    size_t table_bytes = (size_t)coff.NumberOfSections * sizeof(SectionHeader);
    if (pe->size - table_offset < table_bytes)
    {
        fprintf(stderr, "Error: section table is truncated\n");
        return false;
    }

    for (uint16_t i = 0; i < coff.NumberOfSections; i++)
    {
        SectionHeader sec;
        size_t offset = table_offset + (size_t)i * sizeof(SectionHeader);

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

int main(int argc, char *argv[])
{
    if (argc != 2)
    {
        fprintf(stderr, "Usage: %s <file>\n", argv[0]);
        return 1;
    }

    PEFile pe;
    if (!pe_load(&pe, argv[1]))
    {
        return 1;
    }
    int status = 1;

    uint8_t buffer[2];
    if (!pe_read(&pe, 0, buffer, sizeof(buffer)))
    {
        fprintf(stderr, "I could not read first 2 bytes.\n");
        goto cleanup;
    }

    if (buffer[0] != 'M' || buffer[1] != 'Z')
    {
        fprintf(stderr, "Missing MZ signature.\n");
        goto cleanup;
    }

    uint32_t pe_offset;
    if (!pe_read(&pe, 0x3C, &pe_offset, sizeof(pe_offset)))
    {
        fprintf(stderr, "I could not read e_lfanew at offset 0x3C.\n");
        goto cleanup;
    }

    uint8_t sig[4];
    if (!pe_read(&pe, pe_offset, sig, sizeof(sig)))
    {
        fprintf(stderr, "I could not read PE signature at offset 0x%X\n", pe_offset);
        goto cleanup;
    }

    if (sig[0] != 'P' || sig[1] != 'E' || sig[2] != '\0' || sig[3] != '\0')
    {
        fprintf(stderr, "Missing PE signature at offset 0x%X\n", pe_offset);
        goto cleanup;
    }

    uint32_t entry_point_rva;
    if (!pe_read(&pe, (size_t)pe_offset + 40, &entry_point_rva, sizeof(entry_point_rva)))
    {
        fprintf(stderr, "I could not read AddressOfEntryPoint.\n");
        goto cleanup;
    }

    printf("Entry point RVA: 0x%08X\n", (unsigned int)entry_point_rva);

    size_t entry_offset;
    if (rva_to_offset(&pe, entry_point_rva, &entry_offset))
    {
        printf("Entry point file offset: 0x%zX\n", entry_offset);
    }
    else
    {
        printf("Entry point has no file offset\n");
    }

    if (!pe_print_sections(&pe, pe_offset))
    {
        goto cleanup;
    }

    status = 0;

cleanup:
    pe_free(&pe);
    return status;
}