/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NXP FMan PCD subsystem - private intra-module API.
 *
 * Declarations for helpers exported from fman_pcd.c to its per-engine
 * sibling translation units (fman_pcd_kg.c, fman_pcd_cc.c,
 * fman_pcd_manip.c, fman_pcd_plcr.c, fman_pcd_replic.c). All link
 * together into fsl_dpaa_fman.ko, so no EXPORT_SYMBOL is needed and
 * these symbols are NOT visible to out-of-tree modules. The public ABI
 * lives in <linux/fsl/fman_pcd.h>.
 *
 * Copyright 2026 Mono Networks / VyOS LS1046A maintainers.
 */

#ifndef __FMAN_PCD_INTERNAL_H
#define __FMAN_PCD_INTERNAL_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/types.h>

struct fman;
struct fman_pcd;

/* MURAM accounting wrappers.  Best-effort accounting; gen_pool is
 * authoritative.  Return value follows fman_muram_alloc() convention:
 * an unsigned long offset, or IS_ERR_VALUE() negative errno cast.
 */
unsigned long fman_pcd_muram_alloc(struct fman_pcd *pcd, size_t size);
void fman_pcd_muram_free(struct fman_pcd *pcd, unsigned long offset,
			 size_t size);

/* Container accessors.  Sibling files use these instead of dereferencing
 * struct fman_pcd directly (the struct definition is intentionally kept
 * private to fman_pcd.c).
 */
struct fman *fman_pcd_get_fman(struct fman_pcd *pcd);
struct mutex *fman_pcd_get_lock(struct fman_pcd *pcd);
/* F-255: true when @hw_port_id's FE profile keys on EKFC alone (no F-224
 * dual-lane GEC override). */
bool fman_pcd_fe_port_ekfc_only(struct fman_pcd *pcd, u8 hw_port_id);
struct list_head *fman_pcd_get_kg_list(struct fman_pcd *pcd);
/* F-210(v6-enable-decl): master gate for the dormant IPv6 FE path. */
bool fman_pcd_v6_enabled(void);
/* F-211(v6-miss-nia-decl): commit the v6 node's word3 miss-NIA (gro+28). */
void fman_pcd_fe_v6node_set_miss_nia(struct fman_pcd *pcd, u32 node_off,
				     u32 nia);
/* F-219: per-port v6 intent (global master AND port bitmap). */
bool fman_pcd_port_wants_v6(struct fman_pcd *pcd, u8 hw_port_id);
/* F-185(miss-nia-decl): vendor-node miss-NIA commit (arm_fe path). */
void fman_pcd_fe_node_set_miss_nia(struct fman_pcd *pcd, u32 node_off,
				   u32 nia);
/* F-332: program en_exthash_node miss NIA -> 4-core RSS scheme + readback. */
int fman_pcd_fe_node_set_miss_kg(struct fman_pcd *pcd, u32 node_off,
				 u8 rss_sid);
/* F-352: FE owns the profile and its secondary RSS continuation. */
struct fman_port;
struct fman_pcd_plcr_hw_profile;

int fman_pcd_plcr_alloc_punt(struct fman_pcd *pcd, u8 port_id,
			   const struct fman_pcd_plcr_hw_profile *hw, u8 *id);
int fman_pcd_plcr_destroy_punt(struct fman_pcd *pcd, u8 port_id, u8 profile_id);
int fman_pcd_fe_prepare_punt(struct fman_pcd *pcd, u8 port_id, u32 node_off,
			    u8 rss_sid,
			    const struct fman_pcd_plcr_hw_profile *punt, bool *unowned);
int fman_pcd_fe_retire_punt(struct fman_pcd *pcd, u8 port_id);
struct list_head *fman_pcd_get_cc_list(struct fman_pcd *pcd);
struct list_head *fman_pcd_get_manip_list(struct fman_pcd *pcd);
struct list_head *fman_pcd_get_plcr_list(struct fman_pcd *pcd);
struct list_head *fman_pcd_get_replic_list(struct fman_pcd *pcd);

/* Intra-module CC-tree accessor (fman_pcd_cc.c -> fman_pcd_kg.c): MURAM
 * byte offset of the tree's root group table, for the KGSE_CCBS graft.
 */
struct fman_pcd_cc_tree;
u32 fman_pcd_cc_tree_group_table_off(const struct fman_pcd_cc_tree *t);

/* Debug helpers (fman_pcd_cc.c / fman_pcd_cc_test.c).  Intra-module. */
struct seq_file;
struct dentry;
void fman_pcd_cc_seq_dump(struct fman_pcd *pcd, struct seq_file *m);
static inline void fman_pcd_cc_test_debugfs_init(struct dentry *parent,
						 struct fman_pcd *pcd) { (void)parent; (void)pcd; }

/* Error-observability taps (fman_pcd_dcsr.c).  Intra-module. */
static inline void fman_pcd_dcsr_debugfs_init(struct dentry *parent,
					      struct fman_pcd *pcd) { (void)parent; (void)pcd; }

/* F-284 opt-in Host-Command SYNC probe (fman_pcd_hc.c). */
void fman_pcd_hc_debugfs_init(struct dentry *parent,
			      struct fman_pcd *pcd);
/* F-285 opt-in production ehash barrier. */
int fman_pcd_hc_ehash_sync(struct fman_pcd *pcd);

/* F-323: G4 secondary class KeyGen scheme lifecycle (fman_pcd_kg.c). */
int fman_pcd_kg_port_add_class_scheme(struct fman_pcd *pcd, u8 hw_port_id,
				      u8 cc_row, u32 ekfc, const u32 gec[8],
				      bool custom_gec, u8 *scheme_id_out,
				      bool *retained_out);
int fman_pcd_kg_port_del_class_scheme(struct fman_pcd *pcd, u8 hw_port_id,
				      u8 scheme_id);
int fman_pcd_kg_scheme_get_spc(struct fman_pcd *pcd, u8 scheme_id, u32 *spc);
/* F-332: look up port's secondary miss_rss scheme id (0 or -ENOENT). */
int fman_pcd_kg_port_get_miss_rss_scheme(struct fman_pcd *pcd,
					 u8 hw_port_id, u8 *scheme_id_out);
/* F-339: the two schemes of an O/H port with a flow table. */
int fman_pcd_kg_oh_arm(struct fman_pcd *pcd, u8 hw_port_id, u32 ekfc,
		       u32 miss_fqid, u8 *miss_sid);
int fman_pcd_kg_oh_disarm(struct fman_pcd *pcd, u8 hw_port_id);

#endif /* __FMAN_PCD_INTERNAL_H */
