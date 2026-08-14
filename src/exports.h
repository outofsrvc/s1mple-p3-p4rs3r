#ifndef PE_EXPORTS_H
#define PE_EXPORTS_H

#include <stdio.h>
#include <stdint.h>
#include "pe.h"

void parse_exports(FILE *fp, const IMAGE_SECTION_HEADER *sec,
                   uint16_t nsec, uint32_t exp_rva, uint32_t exp_size);

#endif /* PE_EXPORTS_H */