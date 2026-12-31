/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_QEF_H
#define FDO_CORE_QEF_H

#include "fdo_types.h"

#define FDO_QEF_MAGIC_BE32        0x51454601U /* 'Q','E','F', layout_version=1 */
#define FDO_QEF_UCODE_OFF         124U        /* First struct qe_microcode entry */
#define FDO_QEF_UC_IRAM_REL       100U        /* __be32 IRAM load offset */
#define FDO_QEF_UC_COUNT_REL      104U        /* __be32 instruction word count */
#define FDO_QEF_UC_CODE_REL       108U        /* __be32 code byte offset in blob */
#define FDO_QEF_UC_MAJOR_REL      112U        /* u8 family, major, minor at blob+236 */
#define FDO_QEF_CODE_OFFSET       244U
#define FDO_QEF_SOC_LS1043        0x0413U     /* Used by 210.10.1 (FMan v3H) */
#define FDO_QEF_SOC_LS1046        0x0416U     /* Used by 106.4.18 / 108.4.9 */
#define FDO_QEF_CRC32_POLY        0xEDB88320U /* U-Boot crc32_no_comp, init 0, no final xor */

struct fdo_qef_info {
	uint32_t length;
	uint16_t soc_model;
	uint16_t family;
	uint8_t  major;
	uint8_t  minor;
	uint32_t iram_offset;
	uint32_t code_offset;
	uint32_t word_count;
	uint32_t crc32_stored;
	uint32_t crc32_computed;
	char     id[64];
};

uint32_t fdo_qef_crc32_no_comp(const uint8_t *buf, size_t len);
int fdo_qef_validate_and_parse(const uint8_t *blob, size_t blob_len,
			       struct fdo_qef_info *out);

#endif /* FDO_CORE_QEF_H */
