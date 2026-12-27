// AI assistance: Claude Sonnet 5.6 suggested CoffHeader interface.
#ifndef PE_TYPES_H
#define PE_TYPES_H

#include <stdint.h>

#define PE_MAX_SECTIONS 96
#define PE_SCN_MEM_EXECUTE 0x20000000u
#define PE_SCN_MEM_READ 0x40000000u
#define PE_SCN_MEM_WRITE 0x80000000u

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

typedef struct
{
    uint8_t Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} SectionHeader;

#pragma pack(pop)

_Static_assert(sizeof(CoffHeader) == 20, "CoffHeader must be 20 bytes");
_Static_assert(sizeof(SectionHeader) == 40, "SectionHeader must be 40 bytes");

#endif