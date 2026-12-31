/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_CRC64_H
#define FDO_CORE_CRC64_H

#include "fdo_types.h"

/* Reflected ECMA-182 CRC-64 used by LS1046A FMan KeyGen / ehash */
#define FDO_CRC64_ECMA182_POLY  0xC96C5795D7870F42ULL
#define FDO_CRC64_ECMA182_SEED  0xFFFFFFFFFFFFFFFFULL
#define FDO_EHASH_MASK_MAX      0x7FFFU

uint64_t fdo_crc64_ecma182(const uint8_t *data, size_t len);
uint16_t fdo_ehash_bucket_from_crc(uint64_t crc, uint8_t shift, uint16_t mask);
uint16_t fdo_ehash_bucket_index(const uint8_t *key, size_t key_len,
				uint8_t shift, uint16_t mask);

#endif /* FDO_CORE_CRC64_H */
