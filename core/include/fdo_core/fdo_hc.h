/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_HC_H
#define FDO_CORE_HC_H

#include "fdo_types.h"

/*
 * F-284 / F-285: FMan Host-Command (HC) O/H port 0x02 SYNC transport constants
 * and F-293 permanent inv0_faulted latch (matches fman_pcd_hc.c).
 */
#define FDO_HC_DEFAULT_HWPORT      0x02U
#define FDO_HC_DEFAULT_CHANNEL     0x809U
#define FDO_HC_FRAME_LEN           140U /* 4 header words + 31-word KG union */

#define FDO_HC_HCOR_GBL            0x20000000U
#define FDO_HC_HCOR_OPCODE_SYNC    0x00000002U
#define FDO_HC_NIA_FM_CTL_AC_HC    0x0000000CU

struct fdo_hc_state {
	bool     inv0_faulted;  /* F-293: permanent latch after INV0 timeout */
	bool     hc_faulted;    /* F-285: permanent latch after HC timeout */
	uint32_t seq;
	uint64_t sync_ok;
	uint64_t sync_timeouts;
	uint64_t hc_sent;
};

struct fdo_instance;

int  fdo_hc_encode_sync_frame(uint8_t out_frame[FDO_HC_FRAME_LEN], uint32_t seq);
int  fdo_hc_check_conf_frame(const uint8_t in_frame[FDO_HC_FRAME_LEN],
			     uint32_t expected_seq, uint32_t *out_status);
bool fdo_hc_is_faulted(const struct fdo_instance *fdo);
void fdo_hc_mark_inv0_faulted(struct fdo_instance *fdo);
int  fdo_hc_sync_barrier(struct fdo_instance *fdo);

#endif /* FDO_CORE_HC_H */
