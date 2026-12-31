/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "fdo_core/fdo_qef.h"
#include "fdo_core/fdo_types.h"

/*
 * Builds a QEF v1 container matching fman.c load_fman_ctrl_code():
 *   0x00: length (be32)
 *   0x04: "QEF\x01"
 *   0x08: id[62]
 *   0x47: count = 1
 *   0x48: soc_model (be16)
 *   124 + 100 (224): iram_offset (be32)
 *   124 + 104 (228): wcount (be32)
 *   124 + 108 (232): code_offset (be32) = 244
 *   124 + 112 (236): family, major, minor (u8 x 3)
 *   length - 4: U-Boot crc32_no_comp(0, blob, length - 4)
 */
static void build_synthetic_qef(uint8_t *buf, size_t len, uint16_t soc_model,
				uint8_t fam, uint8_t maj, uint8_t min,
				const char *id_str)
{
	uint32_t wcount = (uint32_t)((len - FDO_QEF_CODE_OFFSET - 4U) / 4U);
	uint32_t crc;

	memset(buf, 0, len);
	fdo_put_be32(buf + 0x00U, (uint32_t)len);
	fdo_put_be32(buf + 0x04U, FDO_QEF_MAGIC_BE32);
	memcpy(buf + 0x08U, id_str, strlen(id_str));
	buf[0x47U] = 1U;
	fdo_put_be16(buf + 0x48U, soc_model);

	/* struct qe_microcode[0] at offset 124 */
	fdo_put_be32(buf + FDO_QEF_UCODE_OFF + FDO_QEF_UC_IRAM_REL, 0U);
	fdo_put_be32(buf + FDO_QEF_UCODE_OFF + FDO_QEF_UC_COUNT_REL, wcount);
	fdo_put_be32(buf + FDO_QEF_UCODE_OFF + FDO_QEF_UC_CODE_REL, FDO_QEF_CODE_OFFSET);
	buf[FDO_QEF_UCODE_OFF + FDO_QEF_UC_MAJOR_REL + 0U] = fam;
	buf[FDO_QEF_UCODE_OFF + FDO_QEF_UC_MAJOR_REL + 1U] = maj;
	buf[FDO_QEF_UCODE_OFF + FDO_QEF_UC_MAJOR_REL + 2U] = min;

	/* Stamp slot 0 version word at code_offset + 4 */
	fdo_put_be32(buf + FDO_QEF_CODE_OFFSET + 4U,
		     ((uint32_t)fam << 16) | ((uint32_t)maj << 8) | (uint32_t)min);
	crc = fdo_qef_crc32_no_comp(buf, len - 4U);
	fdo_put_be32(buf + len - 4U, crc);
}

int main(void)
{
	uint8_t blob[FDO_QEF_CODE_OFFSET + (64U * 4U) + 4U];
	struct fdo_qef_info info;

	/* 1. Valid 210.10.1 blob (soc_model 0x0413, version at blob[236..238]) */
	build_synthetic_qef(blob, sizeof(blob), FDO_QEF_SOC_LS1043, 210U, 10U, 1U,
			    "Microcode version 210.10.1 for LS1043 r1.0");
	assert(blob[112] == 0U); /* header.reserved[] stays zero on real QEFs */
	assert(fdo_qef_validate_and_parse(blob, sizeof(blob), &info) == FDO_OK);
	assert(info.family == 210U && info.major == 10U && info.minor == 1U);
	assert(info.soc_model == FDO_QEF_SOC_LS1043);
	assert(info.code_offset == 244U && info.word_count == 64U);

	/* 2. Valid 106.4.18 blob (soc_model 0x0416) */
	build_synthetic_qef(blob, sizeof(blob), FDO_QEF_SOC_LS1046, 106U, 4U, 18U,
			    "Microcode version 106.4.18 for LS1046 r1.0");
	assert(fdo_qef_validate_and_parse(blob, sizeof(blob), &info) == FDO_OK);
	assert(info.family == 106U && info.major == 4U && info.minor == 18U);
	assert(info.soc_model == FDO_QEF_SOC_LS1046);

	/* 3. Bit flip anywhere in payload must fail CRC-32 check */
	blob[FDO_QEF_CODE_OFFSET + 12U] ^= 0x01U;
	assert(fdo_qef_validate_and_parse(blob, sizeof(blob), &info) == FDO_EIO);
	blob[FDO_QEF_CODE_OFFSET + 12U] ^= 0x01U;

	/* 4. Mismatched wcount must be rejected */
	fdo_put_be32(blob + FDO_QEF_UCODE_OFF + FDO_QEF_UC_COUNT_REL, 63U);
	assert(fdo_qef_validate_and_parse(blob, sizeof(blob), &info) == FDO_EINVAL);

	/* 5. Unsupported SoC model must be rejected */
	build_synthetic_qef(blob, sizeof(blob), 0x1234U, 210U, 10U, 1U, "Bad SoC");
	assert(fdo_qef_validate_and_parse(blob, sizeof(blob), &info) == FDO_EOPNOTSUPP);

	/* 6. Bad magic must be rejected */
	blob[0x04U] = 'X';
	assert(fdo_qef_validate_and_parse(blob, sizeof(blob), &info) == FDO_EINVAL);

	printf("PASS: test_qef_crc32 (blob[236..238] version, wcount/code_off, crc32_no_comp, 0x0413 & 0x0416)\n");
	return 0;
}
