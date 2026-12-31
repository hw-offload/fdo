/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_types.h"

void fdo_kg_alloc_init(struct fdo_kg_allocator *alloc, uint32_t s0_rss_mask)
{
	if (!alloc)
		return;
	alloc->s0_rss_mask = s0_rss_mask;
	alloc->allocated_mask = s0_rss_mask;
}

int fdo_kg_alloc_scheme(struct fdo_kg_allocator *alloc, uint8_t *scheme_id_out)
{
	uint8_t i;

	if (!alloc || !scheme_id_out)
		return FDO_EINVAL;

	for (i = 0; i < FDO_KG_MAX_SCHEMES; i++) {
		uint32_t bit = (1U << i);
		if ((alloc->allocated_mask & bit) == 0U) {
			alloc->allocated_mask |= bit;
			*scheme_id_out = i;
			return FDO_OK;
		}
	}
	return FDO_ENOSPC;
}

int fdo_kg_free_scheme(struct fdo_kg_allocator *alloc, uint8_t scheme_id)
{
	uint32_t bit;

	if (!alloc || scheme_id >= FDO_KG_MAX_SCHEMES)
		return FDO_EINVAL;
	bit = (1U << scheme_id);
	/* Never free an OS-owned S0 RSS scheme */
	if (alloc->s0_rss_mask & bit)
		return FDO_EPERM;
	alloc->allocated_mask &= ~bit;
	return FDO_OK;
}

/*
 * Exact F-259 50-byte dual-lane GEC routed key layout:
 *   [0]      family byte (0x40 IPv4, 0x60 IPv6)
 *   [1..4]   IPv4 src (zero if v6)
 *   [5..8]   IPv4 dst (zero if v6)
 *   [9..24]  IPv6 src (zero if v4)
 *   [25..40] IPv6 dst (zero if v4)
 *   [41]     ip_proto
 *   [42..43] src_port (NBO)
 *   [44..45] dst_port (NBO)
 *   [46..47] ingress_vlan_vid & 0x0FFF (BE16)
 *   [48..49] pppoe_session_id (BE16)
 */
int fdo_key_serialize_routed_50b(const struct fdo_flow_tuple *t,
				 uint8_t out[FDO_KEY_LEN_ROUTED_DUAL])
{
	if (!t || !out)
		return FDO_EINVAL;

	fdo_memzero(out, FDO_KEY_LEN_ROUTED_DUAL);
	if (t->addr_family == 4U) {
		out[0] = FDO_FE_FAMILY_V4;
		fdo_memcpy(&out[1], &t->src_ip.v4, 4U);
		fdo_memcpy(&out[5], &t->dst_ip.v4, 4U);
	} else if (t->addr_family == 6U) {
		out[0] = FDO_FE_FAMILY_V6;
		fdo_memcpy(&out[9], t->src_ip.v6, 16U);
		fdo_memcpy(&out[25], t->dst_ip.v6, 16U);
	} else {
		return FDO_EINVAL;
	}

	out[41] = t->ip_proto;
	fdo_memcpy(&out[42], &t->src_port, 2U);
	fdo_memcpy(&out[44], &t->dst_port, 2U);
	fdo_put_be16(&out[46], (uint16_t)(t->ingress_vlan_vid & 0x0fffU));
	fdo_put_be16(&out[48], t->pppoe_session_id);
	return FDO_OK;
}

/*
 * Exact F-255 / B7a 16-byte L2 bridge key layout:
 *   [0..5]   dst_mac
 *   [6..11]  src_mac
 *   [12..13] outer_vlan_tci (BE16, 0 if untagged)
 *   [14..15] eth_type (NBO: 0x0800 IPv4 / 0x86DD IPv6)
 */
int fdo_key_serialize_l2_16b(const struct fdo_flow_tuple *t,
			     uint8_t out[FDO_KEY_LEN_L2_BRIDGE])
{
	if (!t || !out)
		return FDO_EINVAL;

	fdo_memcpy(&out[0], t->dst_mac, 6U);
	fdo_memcpy(&out[6], t->src_mac, 6U);
	fdo_put_be16(&out[12], t->outer_vlan_tci);
	fdo_memcpy(&out[14], &t->eth_type, 2U);
	return FDO_OK;
}

/* Legacy 14-byte IPv4 EKFC key: 0x00 | SIP(4) | DIP(4) | PROTO(1) | SPORT(2) | DPORT(2) */
int fdo_key_serialize_ekfc_v4(const struct fdo_flow_tuple *t,
			      uint8_t out[FDO_KEY_LEN_EKFC_V4])
{
	if (!t || !out || t->addr_family != 4U)
		return FDO_EINVAL;

	out[0] = 0U; /* F-188: PORT_ID reads scheme default 0x00 */
	fdo_memcpy(&out[1], &t->src_ip.v4, 4U);
	fdo_memcpy(&out[5], &t->dst_ip.v4, 4U);
	out[9] = t->ip_proto;
	fdo_memcpy(&out[10], &t->src_port, 2U);
	fdo_memcpy(&out[12], &t->dst_port, 2U);
	return FDO_OK;
}
