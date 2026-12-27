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

    fclose(file);
    return 0;
}