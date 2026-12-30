// AI assistance: Claude Sonnet 5.6 suggested most of the interfaces.
#ifndef PE_TYPES_H
#define PE_TYPES_H

#pragma once
#include <stdint.h>

#define PE_MAX_SECTIONS 96
#define PE_SCN_MEM_EXECUTE 0x20000000u
#define PE_SCN_MEM_READ 0x40000000u
#define PE_SCN_MEM_WRITE 0x80000000u

#define PE_INVALID_OFFSET UINT64_MAX
#define PE_DIR_EXPORT 0
#define PE_DIR_IMPORT 1

#define PE_ORDINAL_FLAG32 UINT32_C(0x80000000)
#define PE_ORDINAL_FLAG64 UINT64_C(0x8000000000000000)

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

typedef struct
{
    uint32_t VirtualAddress;
    uint32_t Size;
} PeDataDirectory;

typedef struct
{
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
} PeImportDescriptor;

typedef struct
{
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
} PeExportDirectory;

typedef struct
{
    uint8_t Name[8];
    uint32_t Value;
    int16_t SectionNumber;
    uint16_t Type;
    uint8_t StorageClass;
    uint8_t NumberOfAuxSymbols;
} PeCoffSymbol;

#pragma pack(pop)

_Static_assert(sizeof(CoffHeader) == 20, "CoffHeader must be 20 bytes");
_Static_assert(sizeof(SectionHeader) == 40, "SectionHeader must be 40 bytes");
_Static_assert(sizeof(PeDataDirectory) == 8, "PeDataDirectory must be 8 bytes");
_Static_assert(sizeof(PeImportDescriptor) == 20, "PeImportDescriptor must be 20 bytes");
_Static_assert(sizeof(PeExportDirectory) == 40, "PeExportDirectory must be 40 bytes");
_Static_assert(sizeof(PeCoffSymbol) == 18, "PeCoffSymbol must be 18 bytes");

#endif