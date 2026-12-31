/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_210_IPSEC_OH_H
#define FDO_CORE_210_IPSEC_OH_H

#include "fdo_types.h"
#include "fdo_flow_ir.h"
#include "fdo_hal.h"
#include "fdo_210_ehash.h"

/*
 * W1-1..W1-7 inline IPsec O/H port 0x05, F-343 NAT-T 16-SPI preempt table,
 * and F-342 post-SEC O/H fragmentation contracts.
 */
#define FDO_IPSEC_OH_PORT_MIN       0x02U
#define FDO_IPSEC_OH_PORT_MAX       0x07U
#define FDO_IPSEC_OH_DEFAULT_PORT   0x05U

/* F-343: 136-byte 0x06 PREEMPT_IPSEC param layout (fman_pcd.c:8215-8350) */
#define FDO_NATT_MAX_SPI            16U
#define FDO_NATT_PREEMPT_SIZE       136U
#define FDO_NATT_ARR_MASK_OFF       0U
#define FDO_NATT_SPI_ARRAY_OFF      8U
#define FDO_NATT_SPI_ENTRY_SIZE     8U  /* { be32 spi, be32 fqid } */

struct fdo_instance;

int fdo_210_ipsec_validate_spec(const struct fdo_flow_spec *spec);
bool fdo_210_ipsec_oh_port_valid(uint8_t hw_port_id);

/*
 * F-343: mutate a live 0x06+0x17+0x03 NAT-T ehash record's 16-SPI array.
 * rec_key_size must match the record's key_size (50 for routed).
 */
int fdo_210_natt_slot_add(struct fdo_instance *fdo,
			  uint8_t *record, uint8_t rec_key_size,
			  uint32_t spi_be, uint32_t sec_fqid,
			  uint8_t *slot_out);
int fdo_210_natt_slot_del(struct fdo_instance *fdo,
			  uint8_t *record, uint8_t rec_key_size,
			  uint8_t slot, bool *out_empty);

/* F-342: populate FE emit context for post-SEC O/H 0x05 fragmentation */
int fdo_210_ipsec_oh_frag_ctx(uint32_t fe_stats_off, uint32_t fe_frag_off,
			      uint8_t frag_bpid, struct fdo_fe_emit_ctx *out);

#endif /* FDO_CORE_210_IPSEC_OH_H */
