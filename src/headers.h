#ifndef PE_HEADERS_H
#define PE_HEADERS_H

#include <stdint.h>
#include "pe.h"

const char *machine_str(uint16_t m);
void print_section_flags(uint32_t c);
void print_optional(uint16_t magic,
                    uint32_t entry, uint64_t imagebase,
                    uint32_t secalign, uint32_t filealign,
                    uint32_t sizeimg, uint32_t sizehdrs,
                    uint16_t subsystem, uint16_t dllchar,
                    uint32_t ndirs, const IMAGE_DATA_DIRECTORY dd[16]);

#endif /* PE_HEADERS_H */