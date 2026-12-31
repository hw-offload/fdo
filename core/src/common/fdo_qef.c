/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF container validator and parser.
 * Matches fman.c load_fman_ctrl_code() (QE_FW_UCODE_OFF=124; version at +112
 * = blob[236..238], wcount at +104 = blob[228..231], code_offset at +108 =
 * blob[232..235]) and uses U-Boot crc32_no_comp(0, blob, length - 4).
 */
#include "fdo_core/fdo_qef.h"
#include "fdo_core/fdo_types.h"

uint32_t fdo_qef_crc32_no_comp(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0U;
	size_t i;
	int bit;

	for (i = 0; i < len; i++) {
		crc ^= (uint32_t)buf[i];
		for (bit = 0; bit < 8; bit++) {
			if (crc & 1U)
				crc = (crc >> 1) ^ FDO_QEF_CRC32_POLY;
			else
				crc >>= 1;
		}
	}
	return crc;
}

int fdo_qef_validate_and_parse(const uint8_t *blob, size_t blob_len,
			       struct fdo_qef_info *out)
{
	uint32_t hdr_len, magic, iram_off, code_off, wcount, crc_stored, crc_calc;
	uint16_t soc_model;
	uint8_t count;
	size_t i;

	if (!blob || !out)
		return FDO_EINVAL;
	if (blob_len < FDO_QEF_CODE_OFFSET + 8U)
		return FDO_EINVAL;

	hdr_len = fdo_get_be32(blob + 0x00U);
	magic = fdo_get_be32(blob + 0x04U);
	if (magic != FDO_QEF_MAGIC_BE32)
		return FDO_EINVAL;
	if ((uint64_t)hdr_len != (uint64_t)blob_len)
		return FDO_EINVAL;

	count = blob[0x47U];
	if (count != 1U)
		return FDO_EINVAL;

	soc_model = fdo_get_be16(blob + 0x48U);
	if (soc_model != FDO_QEF_SOC_LS1043 && soc_model != FDO_QEF_SOC_LS1046)
		return FDO_EOPNOTSUPP;

	iram_off = fdo_get_be32(blob + FDO_QEF_UCODE_OFF + FDO_QEF_UC_IRAM_REL);
	wcount   = fdo_get_be32(blob + FDO_QEF_UCODE_OFF + FDO_QEF_UC_COUNT_REL);
	code_off = fdo_get_be32(blob + FDO_QEF_UCODE_OFF + FDO_QEF_UC_CODE_REL);

	if (code_off < FDO_QEF_CODE_OFFSET || (code_off & 3U) != 0U)
		return FDO_EINVAL;
	if ((iram_off & 3U) != 0U)
		return FDO_EINVAL;
	if (wcount < 48U || wcount > 16384U) /* >= 24-slot vector table, <= 64 KiB IRAM */
		return FDO_EINVAL;
	/* Account for 16-byte IRAM burst padding during load_fman_ctrl_code() */
	if ((uint64_t)iram_off + ((((uint64_t)wcount * 4ULL) + 15ULL) & ~15ULL) > 65536ULL)
		return FDO_ERANGE;
	if ((uint64_t)code_off + ((uint64_t)wcount * 4ULL) + 4ULL != (uint64_t)hdr_len)
		return FDO_EINVAL;

	crc_stored = fdo_get_be32(blob + (hdr_len - 4U));
	crc_calc = fdo_qef_crc32_no_comp(blob, (size_t)(hdr_len - 4U));
	if (crc_stored != crc_calc)
		return FDO_EIO;

	fdo_memzero(out, sizeof(*out));
	out->length = hdr_len;
	out->soc_model = soc_model;
	out->family = (uint16_t)blob[FDO_QEF_UCODE_OFF + FDO_QEF_UC_MAJOR_REL + 0U];
	out->major  = blob[FDO_QEF_UCODE_OFF + FDO_QEF_UC_MAJOR_REL + 1U];
	out->minor  = blob[FDO_QEF_UCODE_OFF + FDO_QEF_UC_MAJOR_REL + 2U];
	out->iram_offset = iram_off;
	out->code_offset = code_off;
	out->word_count = wcount;
	out->crc32_stored = crc_stored;
	out->crc32_computed = crc_calc;

	for (i = 0; i < 62U; i++) {
		out->id[i] = (char)blob[0x08U + i];
		if (out->id[i] == '\0')
			break;
	}
	out->id[62U] = '\0';

	return FDO_OK;
}
