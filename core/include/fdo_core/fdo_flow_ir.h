/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_FLOW_IR_H
#define FDO_CORE_FLOW_IR_H

#include "fdo_types.h"

enum fdo_flow_class {
	FDO_FLOW_IPV4_ROUTED    = 1,
	FDO_FLOW_IPV6_ROUTED    = 2,
	FDO_FLOW_L2_BRIDGED     = 3,
	FDO_FLOW_IPSEC_OUTBOUND = 4,
	FDO_FLOW_IPSEC_INBOUND  = 5,
	FDO_FLOW_IPSEC_NATT_IN  = 6,
	FDO_FLOW_MCAST_REPL     = 7,
};

/* Action bitmask in deterministic silicon execution order */
#define FDO_ACT_PREEMPT_MTU_FRAG (1U << 0)
#define FDO_ACT_SEC_POLICER      (1U << 1)
#define FDO_ACT_STRIP_ALL_VLAN   (1U << 2)
#define FDO_ACT_STRIP_PPPOE      (1U << 3)
#define FDO_ACT_STRIP_ETH        (1U << 4)
#define FDO_ACT_SNAT             (1U << 5)
#define FDO_ACT_DNAT             (1U << 6)
#define FDO_ACT_DEC_TTL_HLIM     (1U << 7)
#define FDO_ACT_REMARK_DSCP      (1U << 8)
#define FDO_ACT_INSERT_L3_TNL    (1U << 9)
#define FDO_ACT_REWRITE_L2_MAC   (1U << 10)
#define FDO_ACT_PUSH_VLAN        (1U << 11)
#define FDO_ACT_PUSH_VLAN_OUTER  (1U << 12)
#define FDO_ACT_PUSH_PPPOE       (1U << 13)
#define FDO_ACT_SET_QOS_FQID     (1U << 14)
#define FDO_ACT_POLICER_PROFILE  (1U << 15)
#define FDO_ACT_TIMESTAMP_AGING  (1U << 16)
#define FDO_ACT_DROP             (1U << 17)
#define FDO_ACT_SPAT             (1U << 18)
#define FDO_ACT_DPAT             (1U << 19)

union fdo_ip_addr {
	uint32_t v4;                     /* Network byte order (big-endian) */
	uint8_t  v6[16];
};

struct fdo_flow_tuple {
	uint8_t  ingress_hw_port_id;     /* FMan physical RX or O/H port ID */
	uint8_t  table_idx;              /* 0 = primary routed, 1..3 = bridge/class */
	uint8_t  ip_proto;               /* IPPROTO_TCP(6), IPPROTO_UDP(17), 0 for L2 */
	uint8_t  addr_family;            /* 4, 6, or 0 for L2 */
	uint8_t  vlan_present  : 1,
		 pppoe_present : 1,
		 is_elephant   : 1,
		 reserved_bits : 5;
	uint16_t ingress_vlan_vid;       /* Host-order 1..4094 (50B key [46..47] & 0x12 validate) */
	uint16_t outer_vlan_tci;         /* Host-order TCI for B7a 16B L2 key */
	uint16_t eth_type;               /* Network byte order (0x0800 / 0x86DD) for L2 */
	uint16_t pppoe_session_id;       /* Host-order session ID (50B key [48..49]) */
	uint16_t in_xfrm_tag;            /* Inbound IPsec O/H 0x05 disambiguation tag */
	uint32_t vrf_scope_id;           /* X10 VRF / netns scope tag */
	uint8_t  src_mac[6];
	uint8_t  dst_mac[6];
	union fdo_ip_addr src_ip;
	union fdo_ip_addr dst_ip;
	uint16_t src_port;               /* Network byte order */
	uint16_t dst_port;               /* Network byte order */
};

struct fdo_flow_actions {
	uint32_t action_mask;
	uint8_t  egress_hw_port_id;
	uint8_t  egress_bpid;
	uint16_t policer_profile_id;
	uint32_t target_tx_fqid;         /* LFQ_HW, CEETM class, or CAAM SEC SA FQID */
	uint8_t  new_src_mac[6];
	uint8_t  new_dst_mac[6];
	uint16_t push_vlan_tpid;         /* Network byte order */
	uint16_t push_vlan_tci;          /* Network byte order */
	uint16_t push_vlan_tpid2;        /* W3-2a outer S-tag TPID */
	uint16_t push_vlan_tci2;         /* W3-2a outer S-tag TCI */
	uint16_t push_pppoe_session_id;  /* Host-order egress PPPoE SID */
	uint16_t egress_mtu;             /* Non-zero for F-262 MTU-shrink frag */
	uint8_t  remark_dscp;
	uint8_t  tnl_type;               /* 0=none, 1=4o6, 2=6o4 (F-358 0x44) */
	uint8_t  tnl_hdr_len;            /* 20 or 40 */
	uint8_t  reserved0;
	uint8_t  tnl_hdr[40];
	union fdo_ip_addr nat_src_ip;
	union fdo_ip_addr nat_dst_ip;
	uint16_t nat_src_port;           /* Network byte order */
	uint16_t nat_dst_port;           /* Network byte order */
};

struct fdo_flow_stats {
	uint64_t packets;
	uint64_t bytes;
	uint32_t hw_timestamp;
	uint32_t reserved0;
	uint64_t last_seen_ns;
};

struct fdo_flow_spec {
	enum fdo_flow_class     flow_class;
	uint64_t                os_cookie;
	struct fdo_flow_tuple   match;
	struct fdo_flow_actions actions;
};

#endif /* FDO_CORE_FLOW_IR_H */
