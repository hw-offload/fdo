/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 106.x / 108.x Tier 106-B masked MURAM CC drop/steering ACL helper.
 * Uses only RM §5.12 CC masked tables (never 210-only ehash or FE-VM opcodes).
 */
#include "fdo_core/fdo_flow_ir.h"
#include "fdo_core/fdo_types.h"

bool fdo_106_cc_acl_eligible(const struct fdo_flow_spec *spec);

bool fdo_106_cc_acl_eligible(const struct fdo_flow_spec *spec)
{
	if (!spec)
		return false;
	/* Stateless hardware drop ACL only in Tier 106-B */
	return (spec->actions.action_mask == FDO_ACT_DROP);
}
