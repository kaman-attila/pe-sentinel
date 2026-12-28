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

    if (!pe_parse(&pe))
    {
        pe_free(&pe);
        return 1;
    }

    if (pe.coff.SizeOfOptionalHeader >= 20)
    {
        uint32_t entry_point_rva = 0;
        if (pe_read(&pe, pe.opt_offset + 16, &entry_point_rva, sizeof(entry_point_rva)))
        {
            size_t ep_offset = 0;
            if (rva_to_offset(&pe, entry_point_rva, &ep_offset))
            {
                printf("Entry point RVA: 0x%08X -> Raw offset: 0x%zX\n", (unsigned int)entry_point_rva, ep_offset);
            }
            else
            {
                printf("Entry point RVA: 0x%08X (unmapped)\n", (unsigned int)entry_point_rva);
            }
        }
    }

    if (!pe_print_sections(&pe))
    {
        pe_free(&pe);
        return 1;
    }

    pe_free(&pe);
    return 0;
}