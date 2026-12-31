/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_KEYGEN_H
#define FDO_CORE_KEYGEN_H

#include "fdo_types.h"
#include "fdo_flow_ir.h"

#define FDO_KG_MAX_SCHEMES      32U

/* Verified LS1046A key sizes */
#define FDO_KEY_LEN_ROUTED_DUAL 50U  /* F-259 dual-lane GEC routed key */
#define FDO_KEY_LEN_L2_BRIDGE   16U  /* B7a L2 DA/SA/TCI/EtherType key */
#define FDO_KEY_LEN_EKFC_V4     14U  /* Legacy 14B PORT_ID|SIP|DIP|PROTO|SPORT|DPORT */
#define FDO_KEY_LEN_EKFC_V6     38U  /* Legacy 38B IPv6 EKFC */

#define FDO_FE_FAMILY_V4        0x40U
#define FDO_FE_FAMILY_V6        0x60U

struct fdo_kg_allocator {
	uint32_t allocated_mask; /* Bit i == 1 means HW scheme i is owned */
	uint32_t s0_rss_mask;    /* Schemes reserved for OS S0 RSS */
};

void fdo_kg_alloc_init(struct fdo_kg_allocator *alloc, uint32_t s0_rss_mask);
int  fdo_kg_alloc_scheme(struct fdo_kg_allocator *alloc, uint8_t *scheme_id_out);
int  fdo_kg_free_scheme(struct fdo_kg_allocator *alloc, uint8_t scheme_id);

/* Byte-exact silicon key serializers */
int fdo_key_serialize_routed_50b(const struct fdo_flow_tuple *t,
				 uint8_t out[FDO_KEY_LEN_ROUTED_DUAL]);
int fdo_key_serialize_l2_16b(const struct fdo_flow_tuple *t,
			     uint8_t out[FDO_KEY_LEN_L2_BRIDGE]);
int fdo_key_serialize_ekfc_v4(const struct fdo_flow_tuple *t,
			      uint8_t out[FDO_KEY_LEN_EKFC_V4]);

#endif /* FDO_CORE_KEYGEN_H */
