/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_210_MC_H
#define FDO_CORE_210_MC_H

#include "fdo_types.h"
#include "fdo_hal.h"

/*
 * F-355 (W3-5): routed multicast replication records for QEF 210.10.1 FE-VM
 * external hash. Matches reference fman_pcd_mc.h wire layout byte-for-byte.
 *
 * Root:   header | 50-byte routed key | 04 11 12 21|29 02 | params | ctx ptr
 * Member: header (next = following member, 0 ends) | 41 01 | params | ctx ptr
 */
#define FDO_FE_OWNER_MC               0x05U
#define FDO_MC_MAX_MEMBERS            8U

#define FDO_OPC_REPLICATE_PKT         0x02U

#define FDO_MC_KEY_OFF                8U
#define FDO_MC_ROOT_KEY_SIZE          50U
#define FDO_MC_ROOT_OPC_OFF           60U
#define FDO_MC_ROOT_PARAM_OFF         76U
#define FDO_MC_ROOT_REPL_OFF          96U  /* 8-byte aligned for atomic 64b swap */
#define FDO_MC_ROOT_CTX_PTR_OFF       104U

#define FDO_MC_MEMBER_OPC_OFF         8U
#define FDO_MC_MEMBER_PARAM_OFF       24U
#define FDO_MC_MEMBER_ENQ_OFF         44U
#define FDO_MC_MEMBER_CTX_PTR_OFF     60U
#define FDO_MC_REC_USED               112U

#define FDO_MC_ADDR_MASK              0x0000FFFFFFFFFFFFULL

struct fdo_210_mc_member {
	uint32_t tx_fqid;   /* Egress port no-confirm TX FQ (1..0x00ffffff) */
	uint16_t eth_type;  /* 0x0800 or 0x86dd, uniform across all members */
	uint8_t  dst[6];    /* Group MAC */
	uint8_t  src[6];    /* Egress interface MAC */
};

bool fdo_210_mc_addr_ok(uint64_t addr);
int  fdo_210_mc_members_check(const struct fdo_210_mc_member *m,
			      uint32_t count);
int  fdo_210_mc_encode_member(uint8_t *rec,
			      const struct fdo_210_mc_member *m,
			      uint64_t next_dma, uint64_t ctx_dma);
int  fdo_210_mc_encode_root(uint8_t *rec, const uint8_t *key,
			    uint16_t eth_type, uint32_t stats_off,
			    uint64_t first_member_dma, uint64_t ctx_dma);
int  fdo_210_mc_root_swap_first(const struct fdo_hal_ops *hal,
				uint8_t *root_rec,
				uint64_t new_first_dma);

#endif /* FDO_CORE_210_MC_H */
