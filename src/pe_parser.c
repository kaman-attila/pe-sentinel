#include "pe_parser.h"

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