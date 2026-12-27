#include <limits.h>
#include <stdio.h>
#include <stdint.h>

int main(int argc, char *argv[])
{
    if (argc != 2)
    {
        fprintf(stderr, "Usage: %s <file>\n", argv[0]);
        return 1;
    }

    FILE *file = fopen(argv[1], "rb");
    if (file == NULL)
    {
        perror(argv[1]);
        return 1;
    }

    uint8_t buffer[2];
    if (fread(buffer, 1, sizeof(buffer), file) != sizeof(buffer))
    {
        fprintf(stderr, "I could not read first 2 bytes.\n");
        return 0;
    }

    if (buffer[0] != 'M' || buffer[1] != 'Z')
    {
        fprintf(stderr, "Missing MZ signature.\n");
        return 0;
    }

    if (fseek(file, 0x3C, SEEK_SET) != 0)
    {
        perror("fseek failed");
        return 0;
    }

    uint8_t raw[4];
    if (fread(raw, 1, sizeof(raw), file) != sizeof(raw))
    {
        fprintf(stderr, "I could not read e_lfanew at offset 0x3C.\n");
        return 0;
    }

    uint32_t pe_offset =
        ((uint32_t)raw[0]) |
        ((uint32_t)raw[1] << 8) |
        ((uint32_t)raw[2] << 16) |
        ((uint32_t)raw[3] << 24);

    if ((uint64_t)pe_offset > (uint64_t)LONG_MAX || fseek(file, (long)pe_offset, SEEK_SET) != 0)
    {
        fprintf(stderr, "I could not seek to PE offset 0x.%X\n", pe_offset);
        return 0;
    }

    uint8_t sig[4];
    if (fread(sig, 1, sizeof(sig), file) != sizeof(sig))
    {
        fprintf(stderr, "I could not read PE signature at offset 0x.%X\n", pe_offset);
        return 0;
    }

    if (sig[0] != 'P' || sig[1] != 'E' || sig[2] != '\0' || sig[3] != '\0')
    {
        fprintf(stderr, "Missing PE signature at offset 0x.%X\n", pe_offset);
        return 0;
    }

    fclose(file);
    return 0;
}