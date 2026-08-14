#ifndef PE_RELOCS_H
#define PE_RELOCS_H

#include <stdio.h>
#include <stdint.h>
#include "pe.h"

void parse_relocs(FILE *fp, const IMAGE_SECTION_HEADER *sec,
                  uint16_t nsec, uint32_t reloc_rva);

#endif /* PE_RELOCS_H */