/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_PCD_TELEMETRY_H
#define FDO_PCD_TELEMETRY_H

#include <linux/types.h>

struct fman_pcd;

struct fdo_pcd_hc_counters {
	bool active;
	bool failed;
	u32  tx_fqid;
	u32  conf_fqid;
	u32  err_fqid;
	u64  sent;
	u64  confirmed;
	u64  err_frames;
	u64  timeouts;
	u64  bad_seq;
	u64  ern;
};

struct fdo_pcd_health_counters {
	struct fdo_pcd_hc_counters hc;
	u32 ehash_sync_timeouts;
	u32 ehash_sync_recovered;
	u32 ehash_sync_wedged;
	u32 ehash_insert_sync_timeouts;
	u32 ehash_poison_clears;
	u32 fe_disengage_retained;
	u32 quarantined_flows;
	u32 quarantined_cu;
	u32 quarantined_mc;
	u8  frag_pool_bpid;
};

void fman_pcd_hc_get_counters(struct fdo_pcd_hc_counters *out);
void fman_pcd_get_health_counters(struct fman_pcd *pcd,
				  struct fdo_pcd_health_counters *out);

#endif /* FDO_PCD_TELEMETRY_H */
