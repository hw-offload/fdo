/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Optional WireGuard fast-path (VyOS dpaa_wgfp) hook compatibility header.
 * When built against a VyOS Frontier kernel carrying <linux/fsl/dpaa_wgfp.h>,
 * delegates directly to the real kernel exports. On vanilla Linux / OpenWrt
 * kernels without dpaa_wgfp, degrades cleanly to zero-cost inline no-ops.
 */
#ifndef _FDO_WGFP_COMPAT_H
#define _FDO_WGFP_COMPAT_H

#if defined(__has_include) && __has_include(<linux/fsl/dpaa_wgfp.h>)
#include <linux/fsl/dpaa_wgfp.h>
#else
#include <linux/netdevice.h>

#define DPAA_WGFP_FAM_V4 BIT(0)
#define DPAA_WGFP_FAM_V6 BIT(1)

static inline int dpaa_wgfp_port_quiesce(struct net_device *dev)
{
	(void)dev;
	return 0;
}

static inline int dpaa_wgfp_policy_revoke(void)
{
	return 0;
}

static inline void dpaa_wgfp_set_family_policy(u8 (*fn)(struct net_device *dev))
{
	(void)fn;
}

static inline void dpaa_wgfp_set_egress_policy(bool (*fn)(int ifindex))
{
	(void)fn;
}
#endif

#endif /* _FDO_WGFP_COMPAT_H */
