/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_KEYGEN_H
#define FDO_CORE_KEYGEN_H

#include "fdo_types.h"
#include "fdo_flow_ir.h"
#include "fdo_hal.h"

#define FDO_KG_MAX_SCHEMES         32U
#define FDO_KG_SCHEME_WORDS        23U
#define FDO_KG_NUM_GEC_REGS        8U

/* FMan KeyGen CCSR register offsets (RM §5.10, base = FMan + 0xC1000) */
#define FDO_FMKG_BASE_OFF          0x000C1000U
#define FDO_FMKG_GCR_OFF           (FDO_FMKG_BASE_OFF + 0x000U)
#define FDO_FMKG_AWR_OFF           (FDO_FMKG_BASE_OFF + 0x100U) /* 23-word indirect window */
#define FDO_FMKG_AR_OFF            (FDO_FMKG_BASE_OFF + 0x1FCU)

#define FDO_FMKG_GCR_EN            0x80000000U

/* FMKG_AR indirect access fields (RM §5.10.3.11) */
#define FDO_FMKG_AR_GO             0x80000000U
#define FDO_FMKG_AR_READ           0x40000000U
#define FDO_FMKG_AR_WRITE          0x00000000U
#define FDO_FMKG_AR_ER             0x20000000U
#define FDO_FMKG_AR_SEL_SCHEME     0x00000000U
#define FDO_FMKG_AR_SEL_CLS_PLAN   0x01000000U
#define FDO_FMKG_AR_SEL_PORT_ENTRY 0x02000000U
#define FDO_FMKG_AR_NUM_SHIFT      16U
#define FDO_FMKG_AR_WSEL_SHIFT     8U
#define FDO_FMKG_AR_WSEL_SPC       0x00008000U /* WSEL[0]: write SPC counter */
#define FDO_FMKG_AR_WSEL_ALL_CP    0x0000FF00U /* All 8 CP entries */
#define FDO_FMKG_AR_WSEL_PE_SP     0x00008000U /* Port Entry word 0: FMKG_PE_SP */
#define FDO_FMKG_AR_WSEL_PE_BOTH   0x0000C000U /* Port Entry words 0+1: SP + CPP */
#define FDO_FMKG_AR_POLL_COUNT     1000U

/* Cold-boot hardware reset defaults (RM §8.7.4, F-323 verified) */
#define FDO_KG_BMCL_RESET          0xFFFFFFFFU
#define FDO_KG_GEC_RESET           0x00FF0000U

/* KeyGen scheme mode & NIA constants */
#define FDO_KG_MODE_EN             0x80000000U /* Scheme Initialized (SI/EN) */
#define FDO_KG_MODE_NIA_BMI_ENQ    0x00500002U /* BMI direct enqueue */
#define FDO_KG_MODE_NIA_PLCR       0x404C0000U /* KG_SCH_MODE_NIA_PLCR | NIA_ENG_PLCR */
#define FDO_KG_MODE_NIA_AC_CC      0x00000006U /* FM_CTL AC_CC / FE-VM */
#define FDO_KG_PPC_NONE            0x00000000U /* RM §8.7.4 / F-323: 0 when no policer */
#define FDO_KG_HC_NO_FQID_GEN      0x80000000U
#define FDO_KG_VSP_NO_KSPEN        0x80000000U

/* KeyGen known-field extraction bits (FMKG_SE_EKFC, RM §8.7.4) */
#define FDO_KG_KN_PORT_ID          0x80000000U
#define FDO_KG_KN_MACDST           0x40000000U
#define FDO_KG_KN_MACSRC           0x20000000U
#define FDO_KG_KN_TCI1             0x10000000U
#define FDO_KG_KN_ETYPE            0x04000000U
#define FDO_KG_KN_IPSRC1           0x00100000U
#define FDO_KG_KN_IPDST1           0x00080000U
#define FDO_KG_KN_PTYPE1           0x00040000U
#define FDO_KG_KN_L4PSRC           0x00000004U
#define FDO_KG_KN_L4PDST           0x00000002U

/* Verified F-259 50-byte dual-lane GEC extraction commands */
#define FDO_KG_GEC_DUAL_FAMILY     0x80F07B00U /* L3 byte 0 & 0xF0 (0x40 v4 / 0x60 v6) */
#define FDO_KG_GEC_DUAL_V4_ADDRS   0x87FF0B0CU /* 8B IPv4 SIP+DIP @ +12 */
#define FDO_KG_GEC_DUAL_V6_SRC     0x8FFF1B08U /* 16B IPv6 SIP @ +8 */
#define FDO_KG_GEC_DUAL_V6_DST     0x8FFF1B18U /* 16B IPv6 DIP @ +24 */
#define FDO_KG_GEC_DUAL_PROTO      0x80FF7200U /* 1B IP proto / nxthdr */
#define FDO_KG_GEC_DUAL_L4_PORTS   0x83FF7E00U /* 4B L4 sport+dport @ +0 */
#define FDO_KG_GEC_DUAL_VLAN1_TCI  0x81FF0500U /* 2B outer VLAN1 TCI @ +0 */
#define FDO_KG_GEC_DUAL_PPPOE_SID  0x81FF0802U /* 2B PPPoE session ID @ +2 */

/* Verified LS1046A key sizes */
#define FDO_KEY_LEN_ROUTED_DUAL    50U  /* F-259 dual-lane GEC routed key */
#define FDO_KEY_LEN_L2_BRIDGE      16U  /* B7a L2 DA/SA/TCI/EtherType key */
#define FDO_KEY_LEN_EKFC_V4        14U  /* Legacy 14B PORT_ID|SIP|DIP|PROTO|SPORT|DPORT */
#define FDO_KEY_LEN_EKFC_V6        38U  /* Legacy 38B IPv6 EKFC */

#define FDO_FE_FAMILY_V4           0x40U
#define FDO_FE_FAMILY_V6           0x60U

/* 23-word KeyGen Scheme Entry image matching FMKG_AWR[0..22] */
struct fdo_kg_scheme_regs {
	uint32_t mode;
	uint32_t ekfc;
	uint32_t ekdv;
	uint32_t bmch;
	uint32_t bmcl;
	uint32_t fqb;
	uint32_t hc;
	uint32_t ppc;
	uint32_t gec[FDO_KG_NUM_GEC_REGS];
	uint32_t spc;
	uint32_t dv0;
	uint32_t dv1;
	uint32_t ccbs;
	uint32_t mv;
	uint32_t om;
	uint32_t vsp;
};

FDO_STATIC_ASSERT(sizeof(struct fdo_kg_scheme_regs) == FDO_KG_SCHEME_WORDS * 4U,
		  kg_scheme_regs_92b);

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

/* Scheme register-image builders */
void fdo_kg_scheme_init_reset(struct fdo_kg_scheme_regs *r);
void fdo_kg_build_routed_50b_scheme(struct fdo_kg_scheme_regs *r,
				    uint32_t default_fqid,
				    uint32_t match_vector,
				    uint32_t next_nia);
void fdo_kg_build_l2_ekfc_scheme(struct fdo_kg_scheme_regs *r,
				 uint32_t default_fqid,
				 uint32_t match_vector,
				 uint32_t next_nia);

/* Freestanding FMKG_AR indirect hardware programming API */
int fdo_kg_hw_write_scheme(const struct fdo_hal_ops *hal, uint8_t scheme_id,
			   const struct fdo_kg_scheme_regs *regs,
			   bool update_spc, bool verify_readback);
int fdo_kg_hw_read_scheme(const struct fdo_hal_ops *hal, uint8_t scheme_id,
			  struct fdo_kg_scheme_regs *out);
int fdo_kg_hw_clear_scheme(const struct fdo_hal_ops *hal, uint8_t scheme_id);
int fdo_kg_hw_read_spc(const struct fdo_hal_ops *hal, uint8_t scheme_id,
		       uint32_t *spc_out);
int fdo_kg_hw_cls_plan0_passall(const struct fdo_hal_ops *hal, uint8_t hw_port_id);
int fdo_kg_hw_port_bind_scheme(const struct fdo_hal_ops *hal, uint8_t hw_port_id,
			       uint8_t scheme_id, bool bind);
int fdo_kg_hw_port_init_partition(const struct fdo_hal_ops *hal, uint8_t hw_port_id,
				  uint32_t schemes_vec, uint32_t cpp);

#endif /* FDO_CORE_KEYGEN_H */
