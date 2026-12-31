/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 210.10.1 inline IPsec O/H port 0x05 validation helpers (W1-1..W1-7).
 */
#include "fdo_core/fdo_flow_ir.h"
#include "fdo_core/fdo_types.h"

int fdo_210_ipsec_validate_spec(const struct fdo_flow_spec *spec);

int fdo_210_ipsec_validate_spec(const struct fdo_flow_spec *spec)
{
	if (!spec)
		return FDO_EINVAL;

	if (spec->flow_class == FDO_FLOW_IPSEC_OUTBOUND) {
		/* Outbound IPsec MUST target CAAM SEC SA FQID, never 0 */
		if (spec->actions.target_tx_fqid == 0U)
			return FDO_EINVAL;
		return FDO_OK;
	}
	if (spec->flow_class == FDO_FLOW_IPSEC_INBOUND) {
		/* Inbound post-SEC flow must carry O/H disambiguation tag */
		if (spec->match.in_xfrm_tag == 0U)
			return FDO_EINVAL;
		return FDO_OK;
	}
	if (spec->flow_class == FDO_FLOW_IPSEC_NATT_IN) {
		if (spec->match.ip_proto != 17U) /* UDP */
			return FDO_EINVAL;
		return FDO_OK;
	}
	return FDO_EINVAL;
}
