// AI assistance: Claude Sonnet 5.6 suggested this interface.
#ifndef PE_TYPES_H
#define PE_TYPES_H

#include <stdint.h>

#pragma pack(push, 1)

typedef struct
{
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} CoffHeader;

#pragma pack(pop)

_Static_assert(sizeof(CoffHeader) == 20, "CoffHeader must be 20 bytes");

#endif