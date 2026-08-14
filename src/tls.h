#ifndef PE_TLS_H
#define PE_TLS_H

#include <stdio.h>
#include <stdint.h>
#include "pe.h"

void parse_tls(FILE *fp, const IMAGE_SECTION_HEADER *sec,
               uint16_t nsec, uint16_t magic, uint64_t imagebase,
               uint32_t tls_rva);

#endif /* PE_TLS_H */