// SPDX-License-Identifier: GPL-2.0-only
/*
 * Out-of-tree PCD runtime lifecycle & kernel fdo_pcd_ops shim provider.
 *
 * Registers fdo.ko's out-of-tree PCD engine with the thin in-kernel
 * fman_pcd_shim (0009) so in-kernel consumers (fman_port_plcr_*, dpaa_ceetm
 * DSCP map, dpaa_eth tc-flower drop & ethtool -N ntuple) work seamlessly
 * without 0002-fman-pcd-post-fixup-subsystem.patch in the kernel tree.
 */
#include <linux/errno.h>
#include <linux/kernel.h>

#include "fdo_fman_compat.h"
#include "fman_pcd_internal.h"

static struct fman_pcd *fdo_pcd_active;
static bool fdo_pcd_ops_registered;

static const struct fdo_pcd_ops fdo_kmod_pcd_ops = {
	.plcr_install           = fman_pcd_plcr_install,
	.plcr_destroy           = fman_pcd_plcr_destroy,
	.plcr_read_counters     = fman_pcd_plcr_read_counters,
	.plcr_update_next_nia   = fman_pcd_plcr_update_next_nia,
	.plcr_read_nias         = fman_pcd_plcr_read_nias,
	.dscp_map_set           = fman_pcd_dscp_map_set,
	.dscp_map_clear_all     = fman_pcd_dscp_map_clear_all,
	.fe_engage              = fman_pcd_fe_engage,
	.fe_ehash_keysize       = fman_pcd_fe_ehash_keysize,
	.fe_flow_add            = fman_pcd_fe_flow_add,
	.fe_flow_del_owner      = fman_pcd_fe_flow_del_owner,
	.cc_static_install      = fman_pcd_cc_static_install,
	.cc_static_get_base     = fman_pcd_cc_static_get_base,
	.cc_static_destroy      = fman_pcd_cc_static_destroy,
	.port_ensure_params_page = fman_pcd_port_ensure_params_page,
	.kg_port_attach_oh_cc   = fman_pcd_kg_port_attach_oh_cc,
	.kg_port_detach_oh_cc   = fman_pcd_kg_port_detach_oh_cc,
	.kg_port_attach_cc      = fman_pcd_kg_port_attach_cc,
	.kg_port_detach_cc      = fman_pcd_kg_port_detach_cc,
	.hm_install             = fman_pcd_hm_install,
	.hm_destroy             = fman_pcd_hm_destroy,
};

int fdo_pcd_runtime_init(struct fman *fm)
{
	struct fman_pcd *pcd;
	int rc;

	if (!fm)
		return -ENODEV;
	if (fdo_pcd_active)
		return 0;

	pcd = fman_pcd_init(fm);
	if (IS_ERR(pcd))
		return PTR_ERR(pcd);

	fdo_substrate_set_pcd(fm, pcd);
	rc = fdo_pcd_ops_register(&fdo_kmod_pcd_ops);
	if (rc) {
		fdo_substrate_set_pcd(fm, NULL);
		fman_pcd_release(pcd);
		return rc;
	}

	fdo_pcd_active = pcd;
	fdo_pcd_ops_registered = true;
	pr_info("fdo: out-of-tree PCD runtime active and registered with kernel shim\n");
	return 0;
}

void fdo_pcd_runtime_exit(struct fman *fm)
{
	if (fdo_pcd_ops_registered) {
		fdo_pcd_ops_unregister(&fdo_kmod_pcd_ops);
		fdo_pcd_ops_registered = false;
	}
	if (fdo_pcd_active) {
		if (fm)
			fdo_substrate_set_pcd(fm, NULL);
		fman_pcd_release(fdo_pcd_active);
		fdo_pcd_active = NULL;
	}
}
