/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean exported DPAA1 substrate declarations for out-of-tree linux/kmod/pcd.
 * Eliminates all private drivers/net/ethernet/freescale/fman header includes.
 */
#ifndef FDO_KMOD_FMAN_COMPAT_H
#define FDO_KMOD_FMAN_COMPAT_H

#include <linux/device.h>
#include <linux/io.h>
#include <linux/list.h>
#include <linux/types.h>
#include <linux/fsl/fman_pcd.h>

/* Added to <linux/list.h> in Linux 6.18. */
#ifndef list_last_entry_or_null
#define list_last_entry_or_null(ptr, type, member) ({ \
	struct list_head *head__ = (ptr); \
	struct list_head *pos__ = READ_ONCE(head__->prev); \
	pos__ != head__ ? list_entry(pos__, type, member) : NULL; \
})
#endif

struct fman;
struct fman_port;
struct fman_keygen;
struct muram_info;

#define FMAN_BMI_FIFO_UNITS		0x100

enum fman_port_type {
	FMAN_PORT_TYPE_TX = 0,
	FMAN_PORT_TYPE_RX,
	FMAN_PORT_TYPE_OH,
};

/* Exact struct fman_port_init_params from drivers/net/ethernet/freescale/fman/fman.h */
struct fman_port_init_params {
	u8 port_id;
	enum fman_port_type port_type;
	u16 port_speed;
	u16 liodn_offset;
	u8 num_of_tasks;
	u8 num_of_extra_tasks;
	u8 num_of_open_dmas;
	u8 num_of_extra_open_dmas;
	u32 size_of_fifo;
	u32 extra_size_of_fifo;
	u8 deq_pipeline_depth;
	u16 max_frame_length;
	u16 liodn_base;
};

/* Exported FMan core & substrate accessors (0001 + 0009) */
extern struct device *fman_get_dev(struct fman *fman);
extern struct muram_info *fman_get_muram(struct fman *fman);
extern struct fman_pcd *fman_get_pcd(struct fman *fman);
extern void fdo_substrate_set_pcd(struct fman *fman, struct fman_pcd *pcd);
extern void __iomem *fdo_substrate_get_ccsr_base(struct fman *fman);
extern void __iomem *fdo_substrate_get_muram_base(struct fman *fman);
extern void __iomem *fdo_substrate_get_hwp_regs(struct fman *fman);
extern struct fman_keygen *fdo_substrate_get_keygen(struct fman *fman);
extern int fdo_substrate_get_port_icid(struct fman *fman, u8 hw_port_id);
extern u32 fman_get_bmi_max_fifo_size(struct fman *fman);
extern int fman_set_port_params(struct fman *fman,
				struct fman_port_init_params *port_params);
extern u32 fman_get_fpm_extc(struct fman *fman);
extern void fman_set_fpm_extc(struct fman *fman, u32 val);
extern int fman_fpm_extc_sync(struct fman *fman, u32 *value,
			      unsigned int *polls);
extern void fman_fpm_inv0_poison(struct fman *fman);
extern bool fman_fpm_inv0_faulted(struct fman *fman);
extern u32 fman_get_fpm_port_status(struct fman *fman, u8 port_id);
extern u32 fman_get_fpm_task_status(struct fman *fman, u8 tnum);
extern u8 fman_get_id(struct fman *fman);
extern u16 fman_get_max_frm(void);

/* Exported MURAM helpers (0009) */
extern unsigned long fman_muram_alloc(struct muram_info *muram, size_t size);
extern void fman_muram_free_mem(struct muram_info *muram, unsigned long offset,
				size_t size);
extern unsigned long fman_muram_offset_to_vbase(struct muram_info *muram,
						unsigned long offset);
extern unsigned long fman_muram_vbase_to_offset(struct muram_info *muram,
						unsigned long vbase);
extern size_t fman_muram_avail(struct muram_info *muram);

/* Exported FMan port helpers (0001 + 0009) */
extern struct fman_port *fman_port_lookup_rx(struct fman *fm, u8 port_id);
extern struct fman_port *fman_port_lookup_oh(struct fman *fm, u8 port_id);
extern u8 fman_port_get_id(struct fman_port *port);
extern int fman_port_disable(struct fman_port *port);
extern int fman_port_enable(struct fman_port *port);
extern bool fman_port_rx_enabled(struct fman_port *port);
extern u32 fman_port_get_qman_channel_id(struct fman_port *port);
extern u32 fman_port_get_default_fqid(struct fman_port *port);
extern u8 fman_port_get_total_tnums(struct fman_port *port);
extern u32 fman_port_get_params_page(struct fman_port *port);
extern int fman_port_set_params_page(struct fman_port *port, u32 muram_off,
				     void __iomem *page);
extern int fman_port_adv_offload(struct fman_port *port, void __iomem *page,
				 bool on);
extern int fman_port_set_cc_base(struct fman_port *port, u32 cc_base);
extern int fman_port_set_cc_base_prepared(struct fman_port *port, u32 cc_base,
					  bool keep_disabled);
extern int fman_port_set_oh_cc_base(struct fman_port *port, u32 cc_base);
extern int fman_port_set_fe_nia(struct fman_port *port, bool enable);
extern int fman_port_verify_fe_detached(struct fman_port *port);
extern int fman_port_set_kg_direct_scheme(struct fman_port *port, u8 scheme_id);
extern void fman_port_clear_kg_direct_scheme(struct fman_port *port);
extern int fman_port_set_lcv_split(struct fman_port *port, u32 catchall_bit,
				   u32 v4_bit, u32 v6_bit);
extern int fman_port_clear_lcv_split(struct fman_port *port);
extern int fman_port_sp_attach(struct fman_port *port, u32 hxs_slot, u32 label,
			       u32 *saved_ssa);
extern int fman_port_sp_disarm(struct fman_port *port, u32 hxs_slot,
			       u32 saved_ssa);
extern struct fman_port *fman_port_oh_prepare(struct fman *fm, u8 hw_port_id,
					      u32 miss_fqid);
extern int fman_port_oh_adv_offload(struct fman_port *port,
				    void __iomem *params_page);
extern int fman_port_oh_enable(struct fman_port *port, bool enable);
extern u32 fman_port_oh_discards(struct fman_port *port);
extern int fman_port_set_rx_align(struct fman_port *port, u32 align);
extern u32 fman_port_get_rx_align(struct fman_port *port);

/* Exported KeyGen helper (0001) */
extern int keygen_port_hashing_init(struct fman_keygen *keygen, u8 hw_port_id,
				    u32 hash_base_fqid, u32 hash_size);

/* Out-of-tree PCD lifecycle & kernel shim registration (fdo_pcd_shim_provider.c) */
int fdo_pcd_runtime_init(struct fman *fm);
void fdo_pcd_runtime_exit(struct fman *fm);

#endif /* FDO_KMOD_FMAN_COMPAT_H */
