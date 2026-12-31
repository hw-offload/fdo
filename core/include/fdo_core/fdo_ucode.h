/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_UCODE_H
#define FDO_CORE_UCODE_H

#include "fdo_types.h"
#include "fdo_abi.h"
#include "fdo_flow_ir.h"
#include "fdo_hal.h"
#include "fdo_hc.h"
#include "fdo_keygen.h"
#include "fdo_muram.h"

enum fdo_ucode_tier {
	FDO_TIER_UNKNOWN        = 0,
	FDO_TIER_106_ASSISTED   = 1, /* Public QEF 106.x / 108.x */
	FDO_TIER_210_AUTONOMOUS = 2, /* Proprietary QEF 210.10.1 */
};

#define FDO_CAP_DDR_EHASH_AUTONOMOUS   (1U << 0)
#define FDO_CAP_FE_VM_PACKET_EDIT      (1U << 1)
#define FDO_CAP_HW_PARSER_KEYGEN_RSS   (1U << 2)
#define FDO_CAP_SOFT_PARSER_CUSTOM     (1U << 3)
#define FDO_CAP_MURAM_MASKED_CC_ACL    (1U << 4)
#define FDO_CAP_MURAM_ELEPHANT_CACHE   (1U << 5)
#define FDO_CAP_HW_POLICER_FMPL        (1U << 6)
#define FDO_CAP_HW_QOS_CEETM           (1U << 7)
#define FDO_CAP_RX_PARSE_HASH_ASSIST   (1U << 8)
#define FDO_CAP_INLINE_IPSEC_OH        (1U << 9)
#define FDO_CAP_HW_TIMESTAMP_AGING     (1U << 10)

#define FDO_MAX_PORTS                  16U

struct fdo_port_s0_snapshot {
	bool     valid;
	bool     is_oh_port;
	uint8_t  hw_port_id;
	uint32_t port_ccsr_offset;
	uint32_t fmbm_rcfg;
	uint32_t fmbm_rfne;
	uint32_t fmbm_rccb;
};

struct fdo_instance;
struct fdo_flow_handle;

struct fdo_ucode_ops {
	const char          *name;
	enum fdo_ucode_tier  tier;
	uint32_t             cap_mask;

	int  (*init_global)(struct fdo_instance *fdo);
	void (*teardown_global)(struct fdo_instance *fdo);

	int  (*port_engage)(struct fdo_instance *fdo, uint8_t hw_port_id, uint32_t family_mask);
	int  (*port_disengage_s0)(struct fdo_instance *fdo, uint8_t hw_port_id);
	int  (*port_recover)(struct fdo_instance *fdo, uint8_t hw_port_id);

	int  (*flow_add)(struct fdo_instance *fdo, const struct fdo_flow_spec *spec,
			 struct fdo_flow_handle **out_handle);
	int  (*flow_del)(struct fdo_instance *fdo, struct fdo_flow_handle *handle);
	int  (*flow_stats)(struct fdo_instance *fdo, struct fdo_flow_handle *handle,
			   struct fdo_flow_stats *out_stats);
};

struct fdo_instance {
	struct fdo_hal_ops          hal;
	struct fdo_substrate_info   sub;
	const struct fdo_ucode_ops *ops;
	struct fdo_muram_budget     muram;
	struct fdo_kg_allocator     kg_alloc;
	struct fdo_hc_state         hc;
	struct fdo_port_s0_snapshot s0_snap[FDO_MAX_PORTS];
	bool                        initialized;
	bool                        experimental_106_hm_cache;
	void                       *backend_priv;
};

/* Core lifecycle & dispatch API */
int  fdo_core_init(struct fdo_instance *fdo, const struct fdo_hal_ops *hal);
void fdo_core_teardown(struct fdo_instance *fdo);
int  fdo_core_port_engage(struct fdo_instance *fdo, uint8_t hw_port_id,
			  uint32_t family_mask);
int  fdo_core_port_disengage_s0(struct fdo_instance *fdo, uint8_t hw_port_id);
int  fdo_core_port_recover(struct fdo_instance *fdo, uint8_t hw_port_id);
int  fdo_core_flow_add(struct fdo_instance *fdo, const struct fdo_flow_spec *spec,
		       struct fdo_flow_handle **out_handle);
int  fdo_core_flow_del(struct fdo_instance *fdo, struct fdo_flow_handle *handle);
int  fdo_core_flow_stats(struct fdo_instance *fdo, struct fdo_flow_handle *handle,
			 struct fdo_flow_stats *out_stats);

/* Internal backend vtables and S0 helpers */
extern const struct fdo_ucode_ops fdo_ucode_210_ops;
extern const struct fdo_ucode_ops fdo_ucode_106_ops;

const struct fdo_ucode_ops *fdo_ucode_select_ops(const struct fdo_substrate_info *sub);
int  fdo_s0_capture_port(struct fdo_instance *fdo, const struct fdo_port_hw_info *pinfo);
int  fdo_s0_restore_port(struct fdo_instance *fdo, uint8_t hw_port_id);

#endif /* FDO_CORE_UCODE_H */
