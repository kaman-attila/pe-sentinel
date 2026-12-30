#include "pe_parser.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>

typedef struct
{
    bool headers;
    bool entrypoint;
    bool base;
    bool sections;
} Options;

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        fprintf(stderr, "Usage: %s <file>\n", argv[0]);
        return 1;
    }

    Options opt = {0};

    for (int i = 2; i < argc; i++)
    {
        if (strcmp(argv[i], "--sections") == 0)
        {
            opt.sections = true;
        }
        else if (strcmp(argv[i], "--headers") == 0)
        {
            opt.headers = true;
        }
        else if (strcmp(argv[i], "--entrypoint") == 0)
        {
            opt.entrypoint = true;
        }
        else if (strcmp(argv[i], "--base") == 0)
        {
            opt.base = true;
        }
        else if (strcmp(argv[i], "--all") == 0)
        {
            opt.sections = true;
            opt.headers = true;
            opt.entrypoint = true;
            opt.base = true;
        }
        else
        {
            printf("Unknown flag: %s", argv[i]);
            return 1;
        }
    }

    if (argc == 2)
    {
        opt.sections = true;
        opt.headers = true;
        opt.entrypoint = true;
        opt.base = true;
    }

    PEFile pe;

    if (opt.headers && !pe_print_headers(&pe))
    {
        pe_free(&pe);
        return 1;
    }

    if (!pe_load(&pe, argv[1]))
    {
        return 1;
    }

    if (!pe_parse(&pe))
    {
        pe_free(&pe);
        return 1;
    }

    if (opt.entrypoint && pe.coff.SizeOfOptionalHeader >= 20)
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

    if (opt.base)
    {
        uint16_t magic = 0;
        if (pe.coff.SizeOfOptionalHeader < 32 || !pe_read(&pe, pe.opt_offset, &magic, sizeof(magic)))
        {
            fprintf(stderr, "Optional header is too small.\n");
            pe_free(&pe);
            return 1;
        }

        if (magic == 0x20B)
        {
            uint64_t image_base = 0;
            if (!pe_read(&pe, pe.opt_offset + 24, &image_base, sizeof(image_base)))
            {
                fprintf(stderr, "I could not read ImageBase.\n");
                pe_free(&pe);
                return 1;
            }
            printf("ImageBase: 0x%016" PRIX64 "\n", image_base);
        }
        else if (magic == 0x10B)
        {
            uint32_t image_base = 0;
            if (!pe_read(&pe, pe.opt_offset + 28, &image_base, sizeof(image_base)))
            {
                fprintf(stderr, "I could not read ImageBase.\n");
                pe_free(&pe);
                return 1;
            }
            printf("ImageBase: 0x%016" PRIX64 "\n", image_base);
        }
    }

    if (opt.sections && !pe_print_sections(&pe))
    {
        pe_free(&pe);
        return 1;
    }

    pe_free(&pe);
    return 0;
}