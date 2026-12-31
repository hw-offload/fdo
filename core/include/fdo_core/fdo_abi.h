/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_ABI_H
#define FDO_CORE_ABI_H

#include "fdo_types.h"

#define FDO_DPAA1_SUBSTRATE_MAGIC    0x46444F31U /* "FDO1" */
#define FDO_DPAA1_SUBSTRATE_VERSION  1U

/* Capability bits exported by the morphed OS DPAA1 driver */
#define FDO_SUB_CAP_BMAN_HW_RECYCLE_BARRIER  (1U << 0)
#define FDO_SUB_CAP_RX_PARSE_RESULT_PREFIX   (1U << 1)
#define FDO_SUB_CAP_VOLATILE_IRAM_OVERRIDE   (1U << 2)
#define FDO_SUB_CAP_OH_PORTS                 (1U << 3)
#define FDO_SUB_CAP_QMAN_CEETM               (1U << 4)
#define FDO_SUB_CAP_CAAM_QI_SHARE            (1U << 5)
#define FDO_SUB_CAP_OFFLOAD_TX_WQ6_CGR       (1U << 6)
#define FDO_SUB_CAP_HC_INV0_SYNC             (1U << 7)
#define FDO_SUB_CAP_ARM64_PFDR_CACHE_CLEAN   (1U << 8)
#define FDO_SUB_CAP_RX_ALIGN_256_ORDER0      (1U << 9)
#define FDO_SUB_CAP_KG_SCHEME_HANDOFF        (1U << 10)

enum fdo_ucode_source {
	FDO_UCODE_SRC_NONE     = 0,
	FDO_UCODE_SRC_DT       = 1,
	FDO_UCODE_SRC_OVERRIDE = 2,
};

struct fdo_substrate_info {
	uint32_t magic;
	uint32_t version;

	/* Active microcode actually uploaded into FMan IRAM by load_fman_ctrl_code() */
	uint16_t ucode_family;           /* 210, 106, 108, or 0 if none */
	uint8_t  ucode_major;
	uint8_t  ucode_minor;
	uint8_t  ucode_source;           /* enum fdo_ucode_source */
	uint8_t  hc_oh_hw_port_id;       /* O/H port for HC INV0 SYNC (0x02) */
	uint8_t  sec_oh_hw_port_id;      /* O/H port for inline IPsec / post-SEC frag (0x05) */
	uint8_t  reserved0;

	/* RX buffer geometry */
	uint16_t rx_priv_data_size;
	uint16_t parse_result_offset;
	uint16_t hash_result_offset;
	uint16_t rx_buf_start_align;     /* 256 (fmbm_rebm = 0x01000000) */

	/* MURAM geometry */
	uint32_t muram_total_bytes;      /* 393216 (384 KiB) on LS1046A */
	uint32_t muram_pcd_reserved;     /* 65536 (64 KiB PCD reservation) */
	uint32_t muram_pcd_free_bytes;
	uint32_t muram_pcd_largest_free; /* Largest contiguous free run (Risk #13) */
	uint32_t flags;                  /* FDO_SUB_CAP_* */
};

#endif /* FDO_CORE_ABI_H */
