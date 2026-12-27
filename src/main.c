#include "pe_parser.h"

#include <stdio.h>
#include <stdint.h>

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

    status = 0;

cleanup:
    pe_free(&pe);
    return status;
}