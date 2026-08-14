#ifndef PE_IMPORTS_H
#define PE_IMPORTS_H

#include <stdio.h>
#include <stdint.h>
#include "pe.h"

void parse_imports(FILE *fp, const IMAGE_SECTION_HEADER *sec,
                   uint16_t nsec, uint16_t magic, uint32_t imp_rva);

#endif /* PE_IMPORTS_H */