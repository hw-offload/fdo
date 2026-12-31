/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * fdo-ctl — Minimal pure-C99 Generic Netlink CLI for FDO (zero Python deps).
 * Uses libmnl to talk directly to GENL family "fdo" (uapi/fdo.yaml).
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <libmnl/libmnl.h>
#include <linux/genetlink.h>
#include <linux/if_ether.h>
#include <uapi/linux/fdo/fdo.h>

static uint16_t g_family_id;

static bool attr_ok(const struct nlattr *attr, enum mnl_attr_data_type type)
{
	return mnl_attr_validate(attr, type) >= 0;
}

static bool parse_port_id_u8(const char *s, uint8_t *out)
{
	char *end = NULL;
	unsigned long val;

	if (!s || *s == '\0' || *s == '-' || *s == '+')
		return false;
	errno = 0;
	val = strtoul(s, &end, 0);
	if (errno != 0 || !end || *end != '\0' || val > 0xffUL)
		return false;
	*out = (uint8_t)val;
	return true;
}

static int resolve_family_cb(const struct nlmsghdr *nlh, void *data)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	uint16_t *fam = data;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		if (mnl_attr_get_type(attr) == CTRL_ATTR_FAMILY_ID &&
		    attr_ok(attr, MNL_TYPE_U16))
			*fam = mnl_attr_get_u16(attr);
	}
	return MNL_CB_OK;
}

static int fdo_resolve_family(struct mnl_socket *nl, uint16_t *fam_out)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct genlmsghdr *genl;
	unsigned int seq = (unsigned int)time(NULL);
	unsigned int portid = mnl_socket_get_portid(nl);
	ssize_t ret;

	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = GENL_ID_CTRL;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = seq;

	genl = mnl_nlmsg_put_extra_header(nlh, sizeof(*genl));
	genl->cmd = CTRL_CMD_GETFAMILY;
	genl->version = 1;

	mnl_attr_put_strz(nlh, CTRL_ATTR_FAMILY_NAME, FDO_GENL_NAME);

	if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0)
		return -errno;

	*fam_out = 0;
	ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	while (ret > 0) {
		ret = mnl_cb_run(buf, (size_t)ret, seq, portid,
				 resolve_family_cb, fam_out);
		if (ret <= 0)
			break;
		ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	}
	if (ret < 0)
		return -errno;
	return *fam_out ? 0 : -ENOENT;
}

static int parse_info_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	const char *ver = "unknown";
	uint16_t ufam = 0, upatch = 0;
	uint8_t umaj = 0, umin = 0, rstate = 0;
	uint32_t genl_ver = 0, nfman = 0, nflows = 0, mflows = 0, unres = 0;
	uint64_t caps = 0, epoch = 0;

	mnl_attr_for_each_nested(attr, nest) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_INFO_ATTR_DRIVER_VERSION:
			if (attr_ok(attr, MNL_TYPE_NUL_STRING))
				ver = mnl_attr_get_str(attr);
			break;
		case FDO_INFO_ATTR_GENL_VERSION:
			if (attr_ok(attr, MNL_TYPE_U32))
				genl_ver = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_UCODE_FAMILY:
			if (attr_ok(attr, MNL_TYPE_U16))
				ufam = mnl_attr_get_u16(attr);
			break;
		case FDO_INFO_ATTR_UCODE_MAJOR:
			if (attr_ok(attr, MNL_TYPE_U8))
				umaj = mnl_attr_get_u8(attr);
			break;
		case FDO_INFO_ATTR_UCODE_MINOR:
			if (attr_ok(attr, MNL_TYPE_U8))
				umin = mnl_attr_get_u8(attr);
			break;
		case FDO_INFO_ATTR_UCODE_PATCH:
			if (attr_ok(attr, MNL_TYPE_U16))
				upatch = mnl_attr_get_u16(attr);
			break;
		case FDO_INFO_ATTR_CAPABILITIES:
			if (attr_ok(attr, MNL_TYPE_U64))
				caps = mnl_attr_get_u64(attr);
			break;
		case FDO_INFO_ATTR_NUM_FMAN:
			if (attr_ok(attr, MNL_TYPE_U32))
				nfman = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_NUM_FLOWS:
			if (attr_ok(attr, MNL_TYPE_U32))
				nflows = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_MAX_FLOWS:
			if (attr_ok(attr, MNL_TYPE_U32))
				mflows = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_POLICY_EPOCH:
			if (attr_ok(attr, MNL_TYPE_U64))
				epoch = mnl_attr_get_u64(attr);
			break;
		case FDO_INFO_ATTR_REVOKE_STATE:
			if (attr_ok(attr, MNL_TYPE_U8))
				rstate = mnl_attr_get_u8(attr);
			break;
		case FDO_INFO_ATTR_UNRESOLVED_FLOWS:
			if (attr_ok(attr, MNL_TYPE_U32))
				unres = mnl_attr_get_u32(attr);
			break;
		default:
			break;
		}
	}

	printf("driver_version: %s\n", ver);
	printf("genl_version: %u\n", genl_ver);
	printf("ucode: %u.%u.%u (patch %u)\n", ufam, umaj, umin, upatch);
	printf("capabilities: 0x%016" PRIx64 "\n", caps);
	printf("fman_count: %u\n", nfman);
	printf("flows: %u / %u (unresolved: %u)\n", nflows, mflows, unres);
	printf("policy_epoch: %" PRIu64 " revoke_state: %u\n", epoch, rstate);
	return MNL_CB_OK;
}

static int parse_muram_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	uint32_t total = 0, free_b = 0, flow_b = 0;

	mnl_attr_for_each_nested(attr, nest) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_MURAM_ATTR_TOTAL_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32))
				total = mnl_attr_get_u32(attr);
			break;
		case FDO_MURAM_ATTR_FREE_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32))
				free_b = mnl_attr_get_u32(attr);
			break;
		case FDO_MURAM_ATTR_FLOW_TABLE_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32))
				flow_b = mnl_attr_get_u32(attr);
			break;
		default:
			break;
		}
	}
	printf("muram_total: %u\nmuram_free: %u\nmuram_flow_table: %u\n",
	       total, free_b, flow_b);
	return MNL_CB_OK;
}

static void fmt_ip(const void *raw, size_t len, uint16_t l3, char *out, size_t outsz)
{
	if (l3 == ETH_P_IP && len == 4) {
		if (!inet_ntop(AF_INET, raw, out, (socklen_t)outsz))
			snprintf(out, outsz, "?");
	} else if (l3 == ETH_P_IPV6 && len == 16) {
		if (!inet_ntop(AF_INET6, raw, out, (socklen_t)outsz))
			snprintf(out, outsz, "?");
	} else {
		snprintf(out, outsz, "-");
	}
}

struct flow_accum {
	uint64_t id, pkts, bytes;
	uint32_t iif, oif, hw_id;
	uint16_t l3, sport, dport;
	uint8_t  l4, offloaded, port_id, nat_flags;
	const void *src_raw, *dst_raw;
	size_t src_len, dst_len;
};

static void parse_flow_attr(const struct nlattr *attr, struct flow_accum *f)
{
	switch (mnl_attr_get_type(attr)) {
	case FDO_FLOW_ATTR_ID:
		if (attr_ok(attr, MNL_TYPE_U64))
			f->id = mnl_attr_get_u64(attr);
		break;
	case FDO_FLOW_ATTR_L3_PROTO:
		if (attr_ok(attr, MNL_TYPE_U16))
			f->l3 = mnl_attr_get_u16(attr);
		break;
	case FDO_FLOW_ATTR_L4_PROTO:
		if (attr_ok(attr, MNL_TYPE_U8))
			f->l4 = mnl_attr_get_u8(attr);
		break;
	case FDO_FLOW_ATTR_SRC_IP:
		f->src_raw = mnl_attr_get_payload(attr);
		f->src_len = mnl_attr_get_payload_len(attr);
		break;
	case FDO_FLOW_ATTR_DST_IP:
		f->dst_raw = mnl_attr_get_payload(attr);
		f->dst_len = mnl_attr_get_payload_len(attr);
		break;
	case FDO_FLOW_ATTR_SPORT:
		if (attr_ok(attr, MNL_TYPE_U16))
			f->sport = ntohs(mnl_attr_get_u16(attr));
		break;
	case FDO_FLOW_ATTR_DPORT:
		if (attr_ok(attr, MNL_TYPE_U16))
			f->dport = ntohs(mnl_attr_get_u16(attr));
		break;
	case FDO_FLOW_ATTR_IIF:
		if (attr_ok(attr, MNL_TYPE_U32))
			f->iif = mnl_attr_get_u32(attr);
		break;
	case FDO_FLOW_ATTR_OIF:
		if (attr_ok(attr, MNL_TYPE_U32))
			f->oif = mnl_attr_get_u32(attr);
		break;
	case FDO_FLOW_ATTR_PACKETS:
		if (attr_ok(attr, MNL_TYPE_U64))
			f->pkts = mnl_attr_get_u64(attr);
		break;
	case FDO_FLOW_ATTR_BYTES:
		if (attr_ok(attr, MNL_TYPE_U64))
			f->bytes = mnl_attr_get_u64(attr);
		break;
	case FDO_FLOW_ATTR_HW_FLOW_ID:
		if (attr_ok(attr, MNL_TYPE_U32))
			f->hw_id = mnl_attr_get_u32(attr);
		break;
	case FDO_FLOW_ATTR_OFFLOADED:
		if (attr_ok(attr, MNL_TYPE_U8))
			f->offloaded = mnl_attr_get_u8(attr);
		break;
	case FDO_FLOW_ATTR_PORT_ID:
		if (attr_ok(attr, MNL_TYPE_U8))
			f->port_id = mnl_attr_get_u8(attr);
		break;
	case FDO_FLOW_ATTR_NAT_FLAGS:
		if (attr_ok(attr, MNL_TYPE_U8))
			f->nat_flags = mnl_attr_get_u8(attr);
		break;
	default:
		break;
	}
}

static void print_flow_accum(const struct flow_accum *f)
{
	char src_s[INET6_ADDRSTRLEN] = "-";
	char dst_s[INET6_ADDRSTRLEN] = "-";

	if (f->src_raw)
		fmt_ip(f->src_raw, f->src_len, f->l3, src_s, sizeof(src_s));
	if (f->dst_raw)
		fmt_ip(f->dst_raw, f->dst_len, f->l3, dst_s, sizeof(dst_s));

	printf("id=0x%" PRIx64 " hw=%u off=%u port=0x%02x l3=0x%04x l4=%u "
	       "%s:%u -> %s:%u iif=%u oif=%u pkts=%" PRIu64 " bytes=%" PRIu64 " nat=0x%x\n",
	       f->id, f->hw_id, f->offloaded, f->port_id, f->l3, f->l4,
	       src_s, f->sport, dst_s, f->dport, f->iif, f->oif,
	       f->pkts, f->bytes, f->nat_flags);
}

/* FDO_CMD_DUMP_FLOWS / FDO_CMD_GET_FLOW emit flat top-level FDO_FLOW_ATTR_* */
static int parse_flow_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	struct flow_accum f;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);
	memset(&f, 0, sizeof(f));

	mnl_attr_for_each(attr, nlh, sizeof(*genl))
		parse_flow_attr(attr, &f);

	print_flow_accum(&f);
	return MNL_CB_OK;
}

static int parse_flow_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	struct flow_accum f;

	memset(&f, 0, sizeof(f));
	mnl_attr_for_each_nested(attr, nest)
		parse_flow_attr(attr, &f);
	print_flow_accum(&f);
	return MNL_CB_OK;
}

static int parse_port_stats_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	const char *ifname = "?";
	uint32_t ifindex = 0;
	uint64_t hw_rx_p = 0, hw_rx_b = 0, hw_tx_p = 0, hw_tx_b = 0;
	uint64_t cpu_rx_p = 0, cpu_rx_b = 0, cpu_tx_p = 0, cpu_tx_b = 0;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_PORT_STATS_ATTR_IFINDEX:
			if (attr_ok(attr, MNL_TYPE_U32))
				ifindex = mnl_attr_get_u32(attr);
			break;
		case FDO_PORT_STATS_ATTR_IFNAME:
			if (attr_ok(attr, MNL_TYPE_NUL_STRING))
				ifname = mnl_attr_get_str(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_RX_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64))
				hw_rx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_RX_BYTES:
			if (attr_ok(attr, MNL_TYPE_U64))
				hw_rx_b = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_TX_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64))
				hw_tx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_TX_BYTES:
			if (attr_ok(attr, MNL_TYPE_U64))
				hw_tx_b = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_RX_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64))
				cpu_rx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_RX_BYTES:
			if (attr_ok(attr, MNL_TYPE_U64))
				cpu_rx_b = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_TX_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64))
				cpu_tx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_TX_BYTES:
			if (attr_ok(attr, MNL_TYPE_U64))
				cpu_tx_b = mnl_attr_get_u64(attr);
			break;
		default:
			break;
		}
	}

	printf("%-10s (if=%u)  HW rx=%" PRIu64 "/%" PRIu64 "B tx=%" PRIu64 "/%" PRIu64 "B  "
	       "CPU rx=%" PRIu64 "/%" PRIu64 "B tx=%" PRIu64 "/%" PRIu64 "B\n",
	       ifname, ifindex,
	       hw_rx_p, hw_rx_b, hw_tx_p, hw_tx_b,
	       cpu_rx_p, cpu_rx_b, cpu_tx_p, cpu_tx_b);
	return MNL_CB_OK;
}

static int parse_health_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	uint32_t verdict = 0, reason = 0, sub_ver = 0, sub_flags = 0;
	uint32_t fpm_ps = 0, fpm_ts = 0, cc_eng = 0;
	uint32_t m_tot = 0, m_free = 0, m_lfree = 0;
	uint32_t sync_to = 0, sync_rec = 0, sync_wd = 0, ins_to = 0, p_clr = 0, ret = 0;
	uint32_t q_fl = 0, q_cu = 0, q_mc = 0;
	uint32_t bm_dep = 0, bm_seed = 0, qm_cgr = 0;
	uint32_t sa_tot = 0, sa_in = 0, sa_out = 0, oh_disc = 0;
	uint32_t mc_grp = 0, mc_hw = 0;
	uint8_t tier = 0, src = 0, hc_flt = 0, bm_prb = 0, bm_sb = 0, bm_fb = 0;
	uint64_t hc_s = 0, hc_c = 0, hc_e = 0, hc_t = 0, hc_b = 0, hc_ern = 0;
	uint64_t bm_to = 0, qm_ern = 0, sa_err = 0, sa_rel = 0, tnl_ok = 0, tnl_rej = 0;
	const char *vstr = "unknown";

	mnl_attr_for_each_nested(attr, nest) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_HEALTH_ATTR_VERDICT:
			if (attr_ok(attr, MNL_TYPE_U32)) verdict = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_REASON_MASK:
			if (attr_ok(attr, MNL_TYPE_U32)) reason = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_UCODE_TIER:
			if (attr_ok(attr, MNL_TYPE_U8)) tier = mnl_attr_get_u8(attr);
			break;
		case FDO_HEALTH_ATTR_UCODE_SOURCE:
			if (attr_ok(attr, MNL_TYPE_U8)) src = mnl_attr_get_u8(attr);
			break;
		case FDO_HEALTH_ATTR_SUBSTRATE_VERSION:
			if (attr_ok(attr, MNL_TYPE_U32)) sub_ver = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_SUBSTRATE_FLAGS:
			if (attr_ok(attr, MNL_TYPE_U32)) sub_flags = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_FPM_PORT_STATUS:
			if (attr_ok(attr, MNL_TYPE_U32)) fpm_ps = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_FPM_TASK_STATUS:
			if (attr_ok(attr, MNL_TYPE_U32)) fpm_ts = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_CC_ENGAGED_COUNT:
			if (attr_ok(attr, MNL_TYPE_U32)) cc_eng = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_MURAM_TOTAL_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32)) m_tot = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_MURAM_FREE_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32)) m_free = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_MURAM_LARGEST_FREE_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32)) m_lfree = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_HC_INV0_FAULTED:
			if (attr_ok(attr, MNL_TYPE_U8)) hc_flt = mnl_attr_get_u8(attr);
			break;
		case FDO_HEALTH_ATTR_HC_SENT:
			if (attr_ok(attr, MNL_TYPE_U64)) hc_s = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_HC_CONFIRMED:
			if (attr_ok(attr, MNL_TYPE_U64)) hc_c = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_HC_ERR_FRAMES:
			if (attr_ok(attr, MNL_TYPE_U64)) hc_e = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_HC_TIMEOUTS:
			if (attr_ok(attr, MNL_TYPE_U64)) hc_t = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_HC_BAD_SEQ:
			if (attr_ok(attr, MNL_TYPE_U64)) hc_b = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_HC_ERN:
			if (attr_ok(attr, MNL_TYPE_U64)) hc_ern = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_EHASH_SYNC_TIMEOUTS:
			if (attr_ok(attr, MNL_TYPE_U32)) sync_to = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_EHASH_SYNC_RECOVERED:
			if (attr_ok(attr, MNL_TYPE_U32)) sync_rec = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_EHASH_SYNC_WEDGED:
			if (attr_ok(attr, MNL_TYPE_U32)) sync_wd = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_EHASH_INSERT_SYNC_TIMEOUTS:
			if (attr_ok(attr, MNL_TYPE_U32)) ins_to = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_EHASH_POISON_CLEARS:
			if (attr_ok(attr, MNL_TYPE_U32)) p_clr = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_FE_DISENGAGE_RETAINED:
			if (attr_ok(attr, MNL_TYPE_U32)) ret = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_QUARANTINED_FLOWS:
			if (attr_ok(attr, MNL_TYPE_U32)) q_fl = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_QUARANTINED_CU:
			if (attr_ok(attr, MNL_TYPE_U32)) q_cu = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_QUARANTINED_MC:
			if (attr_ok(attr, MNL_TYPE_U32)) q_mc = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_BMAN_PROBED:
			if (attr_ok(attr, MNL_TYPE_U8)) bm_prb = mnl_attr_get_u8(attr);
			break;
		case FDO_HEALTH_ATTR_BMAN_DEPLETED_POOLS:
			if (attr_ok(attr, MNL_TYPE_U32)) bm_dep = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_BMAN_RELEASE_TIMEOUTS:
			if (attr_ok(attr, MNL_TYPE_U64)) bm_to = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_BMAN_STEER_BPID:
			if (attr_ok(attr, MNL_TYPE_U8)) bm_sb = mnl_attr_get_u8(attr);
			break;
		case FDO_HEALTH_ATTR_BMAN_STEER_SEEDED:
			if (attr_ok(attr, MNL_TYPE_U32)) bm_seed = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_BMAN_FRAG_BPID:
			if (attr_ok(attr, MNL_TYPE_U8)) bm_fb = mnl_attr_get_u8(attr);
			break;
		case FDO_HEALTH_ATTR_QMAN_CONGESTED_CGRS:
			if (attr_ok(attr, MNL_TYPE_U32)) qm_cgr = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_QMAN_ERN_TOTAL:
			if (attr_ok(attr, MNL_TYPE_U64)) qm_ern = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_IPSEC_SAS_TOTAL:
			if (attr_ok(attr, MNL_TYPE_U32)) sa_tot = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_IPSEC_SAS_IN:
			if (attr_ok(attr, MNL_TYPE_U32)) sa_in = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_IPSEC_SAS_OUT:
			if (attr_ok(attr, MNL_TYPE_U32)) sa_out = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_IPSEC_STEER_ERRORS:
			if (attr_ok(attr, MNL_TYPE_U64)) sa_err = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_IPSEC_IN_RELABELLED:
			if (attr_ok(attr, MNL_TYPE_U64)) sa_rel = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_IPSEC_OH_DISCARDS:
			if (attr_ok(attr, MNL_TYPE_U32)) oh_disc = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_MC_GROUPS:
			if (attr_ok(attr, MNL_TYPE_U32)) mc_grp = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_MC_HW_ROOTS:
			if (attr_ok(attr, MNL_TYPE_U32)) mc_hw = mnl_attr_get_u32(attr);
			break;
		case FDO_HEALTH_ATTR_TNL_OK:
			if (attr_ok(attr, MNL_TYPE_U64)) tnl_ok = mnl_attr_get_u64(attr);
			break;
		case FDO_HEALTH_ATTR_TNL_REJECTED:
			if (attr_ok(attr, MNL_TYPE_U64)) tnl_rej = mnl_attr_get_u64(attr);
			break;
		default:
			break;
		}
	}

	if (verdict == 0) vstr = "OK";
	else if (verdict == 1) vstr = "DEGRADED";
	else if (verdict == 2) vstr = "FAULTED";

	printf("verdict: %s (reason_mask=0x%08x)\n", vstr, reason);
	printf("substrate: v%u flags=0x%x ucode_tier=%u ucode_src=%u\n",
	       sub_ver, sub_flags, tier, src);
	printf("fman: fpm_ps=0x%08x fpm_ts=0x%08x cc_engaged=%u\n",
	       fpm_ps, fpm_ts, cc_eng);
	printf("muram: free=%u / %u (largest_free=%u)\n", m_free, m_tot, m_lfree);
	printf("hc_sync: faulted=%u sent=%" PRIu64 " conf=%" PRIu64
	       " err=%" PRIu64 " to=%" PRIu64 " bad_seq=%" PRIu64 " ern=%" PRIu64 "\n",
	       hc_flt, hc_s, hc_c, hc_e, hc_t, hc_b, hc_ern);
	printf("ehash_sync: to=%u rec=%u wedged=%u ins_to=%u poison_clr=%u retained=%u "
	       "quarantine=(flows=%u cu=%u mc=%u)\n",
	       sync_to, sync_rec, sync_wd, ins_to, p_clr, ret, q_fl, q_cu, q_mc);
	printf("bman: probed=%u depleted=%u rel_to=%" PRIu64
	       " steer_bpid=%u(%u) frag_bpid=%u\n",
	       bm_prb, bm_dep, bm_to, bm_sb, bm_seed, bm_fb);
	printf("qman: congested_cgrs=%u ern_total=%" PRIu64 "\n", qm_cgr, qm_ern);
	printf("ipsec: sas=%u (in=%u out=%u) steer_err=%" PRIu64
	       " relabelled=%" PRIu64 " oh_discards=%u\n",
	       sa_tot, sa_in, sa_out, sa_err, sa_rel, oh_disc);
	printf("mc_tnl: mc_groups=%u mc_hw_roots=%u tnl_ok=%" PRIu64
	       " tnl_rej=%" PRIu64 "\n",
	       mc_grp, mc_hw, tnl_ok, tnl_rej);
	return MNL_CB_OK;
}

static int parse_hw_port_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	const char *ifname = "?";
	uint8_t pid = 0, eng = 0, fam = 0, ret = 0, rx_en = 0, is_oh = 0;
	uint32_t tnums = 0, rx_f = 0, rx_bad = 0, rx_disc = 0, rx_oob = 0;
	uint32_t tx_f = 0, tx_disc = 0, oh_disc = 0, fqid = 0, fq_f = 0, fq_b = 0;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_HW_PORT_ATTR_PORT_ID:
			if (attr_ok(attr, MNL_TYPE_U8)) pid = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_IFNAME:
			if (attr_ok(attr, MNL_TYPE_NUL_STRING)) ifname = mnl_attr_get_str(attr);
			break;
		case FDO_HW_PORT_ATTR_ENGAGED:
			if (attr_ok(attr, MNL_TYPE_U8)) eng = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_FAMILY_MASK:
			if (attr_ok(attr, MNL_TYPE_U8)) fam = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_FE_RETAINED:
			if (attr_ok(attr, MNL_TYPE_U8)) ret = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_RX_ENABLED:
			if (attr_ok(attr, MNL_TYPE_U8)) rx_en = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_IS_OH_PORT:
			if (attr_ok(attr, MNL_TYPE_U8)) is_oh = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_TOTAL_TNUMS:
			if (attr_ok(attr, MNL_TYPE_U32)) tnums = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_BMI_RX_FRAMES:
			if (attr_ok(attr, MNL_TYPE_U32)) rx_f = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_BMI_RX_BAD:
			if (attr_ok(attr, MNL_TYPE_U32)) rx_bad = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_BMI_RX_DISCARD:
			if (attr_ok(attr, MNL_TYPE_U32)) rx_disc = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_BMI_RX_OOB:
			if (attr_ok(attr, MNL_TYPE_U32)) rx_oob = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_BMI_TX_FRAMES:
			if (attr_ok(attr, MNL_TYPE_U32)) tx_f = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_BMI_TX_DISCARD:
			if (attr_ok(attr, MNL_TYPE_U32)) tx_disc = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_OH_DISCARDS:
			if (attr_ok(attr, MNL_TYPE_U32)) oh_disc = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_LFQ_HW_FQID:
			if (attr_ok(attr, MNL_TYPE_U32)) fqid = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_LFQ_HW_FRAMES:
			if (attr_ok(attr, MNL_TYPE_U32)) fq_f = mnl_attr_get_u32(attr);
			break;
		case FDO_HW_PORT_ATTR_LFQ_HW_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32)) fq_b = mnl_attr_get_u32(attr);
			break;
		default:
			break;
		}
	}

	if (is_oh) {
		printf("%-8s port=0x%02x (O/H) oh_discards=%u\n",
		       ifname, pid, oh_disc);
	} else {
		printf("%-8s port=0x%02x eng=%u fam=0x%x rx_en=%u ret=%u tnums=%u "
		       "bmi_rx=%u(bad=%u disc=%u oob=%u) bmi_tx=%u(disc=%u) "
		       "lfq_hw=0x%x(q=%u/%uB)\n",
		       ifname, pid, eng, fam, rx_en, ret, tnums,
		       rx_f, rx_bad, rx_disc, rx_oob, tx_f, tx_disc,
		       fqid, fq_f, fq_b);
	}
	return MNL_CB_OK;
}

static int parse_qos_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	const char *ifname = "?";
	uint8_t kind = 0, pid = 0, act = 0, dscp = 0, red_off = 0;
	uint32_t prof = 0;
	uint64_t g = 0, y = 0, r = 0, rd = 0;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_QOS_ATTR_KIND:
			if (attr_ok(attr, MNL_TYPE_U8)) kind = mnl_attr_get_u8(attr);
			break;
		case FDO_QOS_ATTR_PORT_ID:
			if (attr_ok(attr, MNL_TYPE_U8)) pid = mnl_attr_get_u8(attr);
			break;
		case FDO_QOS_ATTR_IFNAME:
			if (attr_ok(attr, MNL_TYPE_NUL_STRING)) ifname = mnl_attr_get_str(attr);
			break;
		case FDO_QOS_ATTR_PROFILE_ID:
			if (attr_ok(attr, MNL_TYPE_U32)) prof = mnl_attr_get_u32(attr);
			break;
		case FDO_QOS_ATTR_ACTIVE:
			if (attr_ok(attr, MNL_TYPE_U8)) act = mnl_attr_get_u8(attr);
			break;
		case FDO_QOS_ATTR_DSCP_MAP_ACTIVE:
			if (attr_ok(attr, MNL_TYPE_U8)) dscp = mnl_attr_get_u8(attr);
			break;
		case FDO_QOS_ATTR_RED_OFFLOADED:
			if (attr_ok(attr, MNL_TYPE_U8)) red_off = mnl_attr_get_u8(attr);
			break;
		case FDO_QOS_ATTR_GREEN_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64)) g = mnl_attr_get_u64(attr);
			break;
		case FDO_QOS_ATTR_YELLOW_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64)) y = mnl_attr_get_u64(attr);
			break;
		case FDO_QOS_ATTR_RED_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64)) r = mnl_attr_get_u64(attr);
			break;
		case FDO_QOS_ATTR_RED_DROPS:
			if (attr_ok(attr, MNL_TYPE_U64)) rd = mnl_attr_get_u64(attr);
			break;
		default:
			break;
		}
	}

	if (kind == 1) {
		printf("policer %-12s profile=%u active=%u green=%" PRIu64
		       " yellow=%" PRIu64 " red=%" PRIu64 " drops=%" PRIu64 "\n",
		       ifname, prof, act, g, y, r, rd);
	} else {
		printf("ceetm   %-12s port=0x%02x active=%u dscp_map=%u red_offload=%u\n",
		       ifname, pid, act, dscp, red_off);
	}
	return MNL_CB_OK;
}

static int parse_qbman_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	const char *label = "?";
	uint8_t kind = 0, cong = 0, state = 0;
	uint32_t id = 0, cnt = 0, bytes = 0;
	uint64_t errs = 0;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_QBMAN_ATTR_KIND:
			if (attr_ok(attr, MNL_TYPE_U8)) kind = mnl_attr_get_u8(attr);
			break;
		case FDO_QBMAN_ATTR_ID:
			if (attr_ok(attr, MNL_TYPE_U32)) id = mnl_attr_get_u32(attr);
			break;
		case FDO_QBMAN_ATTR_CONGESTED:
			if (attr_ok(attr, MNL_TYPE_U8)) cong = mnl_attr_get_u8(attr);
			break;
		case FDO_QBMAN_ATTR_STATE:
			if (attr_ok(attr, MNL_TYPE_U8)) state = mnl_attr_get_u8(attr);
			break;
		case FDO_QBMAN_ATTR_COUNT:
			if (attr_ok(attr, MNL_TYPE_U32)) cnt = mnl_attr_get_u32(attr);
			break;
		case FDO_QBMAN_ATTR_BYTES:
			if (attr_ok(attr, MNL_TYPE_U32)) bytes = mnl_attr_get_u32(attr);
			break;
		case FDO_QBMAN_ATTR_ERRORS:
			if (attr_ok(attr, MNL_TYPE_U64)) errs = mnl_attr_get_u64(attr);
			break;
		case FDO_QBMAN_ATTR_LABEL:
			if (attr_ok(attr, MNL_TYPE_NUL_STRING)) label = mnl_attr_get_str(attr);
			break;
		default:
			break;
		}
	}

	if (kind == 1)
		printf("bman_pool %-18s bpid=%-3u seeded=%u rel_timeouts=%" PRIu64 "\n",
		       label, id, cnt, errs);
	else if (kind == 2)
		printf("qman_cgr  %-18s cgrid=%-3u congested=%u\n", label, id, cong);
	else
		printf("qman_fq   %-18s fqid=0x%06x state=%u frames=%u bytes=%u ern=%" PRIu64 "\n",
		       label, id, state, cnt, bytes, errs);
	return MNL_CB_OK;
}

static int parse_sa_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	uint32_t hw_id = 0, spi = 0, reqid = 0;
	uint16_t fam = 0;
	uint8_t dir = 0;
	uint64_t pkts = 0, bytes = 0;
	const void *dst_raw = NULL;
	size_t dst_len = 0;
	char dst_s[INET6_ADDRSTRLEN] = "-";

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_SA_ATTR_HW_SA_ID:
			if (attr_ok(attr, MNL_TYPE_U32)) hw_id = mnl_attr_get_u32(attr);
			break;
		case FDO_SA_ATTR_SPI:
			if (attr_ok(attr, MNL_TYPE_U32)) spi = ntohl(mnl_attr_get_u32(attr));
			break;
		case FDO_SA_ATTR_FAMILY:
			if (attr_ok(attr, MNL_TYPE_U16)) fam = mnl_attr_get_u16(attr);
			break;
		case FDO_SA_ATTR_DST:
			dst_raw = mnl_attr_get_payload(attr);
			dst_len = mnl_attr_get_payload_len(attr);
			break;
		case FDO_SA_ATTR_REQID:
			if (attr_ok(attr, MNL_TYPE_U32)) reqid = mnl_attr_get_u32(attr);
			break;
		case FDO_SA_ATTR_DIR:
			if (attr_ok(attr, MNL_TYPE_U8)) dir = mnl_attr_get_u8(attr);
			break;
		case FDO_SA_ATTR_PACKETS:
			if (attr_ok(attr, MNL_TYPE_U64)) pkts = mnl_attr_get_u64(attr);
			break;
		case FDO_SA_ATTR_BYTES:
			if (attr_ok(attr, MNL_TYPE_U64)) bytes = mnl_attr_get_u64(attr);
			break;
		default:
			break;
		}
	}

	if (dst_raw)
		fmt_ip(dst_raw, dst_len, fam == AF_INET6 ? ETH_P_IPV6 : ETH_P_IP,
		       dst_s, sizeof(dst_s));
	printf("sa_id=%u dir=%s spi=0x%08x dst=%s reqid=%u pkts=%" PRIu64 " bytes=%" PRIu64 "\n",
	       hw_id, dir ? "out" : "in", spi, dst_s, reqid, pkts, bytes);
	return MNL_CB_OK;
}

static int reply_cb(const struct nlmsghdr *nlh, void *data)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	(void)data;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	if (genl->cmd == FDO_CMD_GET_PORT_STATS)
		return parse_port_stats_msg(nlh);
	if (genl->cmd == FDO_CMD_DUMP_FLOWS || genl->cmd == FDO_CMD_GET_FLOW)
		return parse_flow_msg(nlh);
	if (genl->cmd == FDO_CMD_GET_HW_PORTS)
		return parse_hw_port_msg(nlh);
	if (genl->cmd == FDO_CMD_GET_QOS_STATS)
		return parse_qos_msg(nlh);
	if (genl->cmd == FDO_CMD_GET_QBMAN_STATS)
		return parse_qbman_msg(nlh);
	if (genl->cmd == FDO_CMD_DUMP_SAS)
		return parse_sa_msg(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_ATTR_INFO:
			parse_info_nest(attr);
			break;
		case FDO_ATTR_MURAM:
			parse_muram_nest(attr);
			break;
		case FDO_ATTR_FLOW:
			parse_flow_nest(attr);
			break;
		case FDO_ATTR_HEALTH:
			parse_health_nest(attr);
			break;
		default:
			break;
		}
	}
	return MNL_CB_OK;
}

static int send_cmd(struct mnl_socket *nl, uint8_t cmd, uint16_t extra_flags,
		    bool has_port, uint8_t port_id,
		    bool has_fam, uint8_t fam_mask)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct genlmsghdr *genl;
	unsigned int seq = (unsigned int)time(NULL) + 1;
	unsigned int portid = mnl_socket_get_portid(nl);
	ssize_t ret;

	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = g_family_id;
	nlh->nlmsg_flags = NLM_F_REQUEST | extra_flags;
	nlh->nlmsg_seq = seq;

	genl = mnl_nlmsg_put_extra_header(nlh, sizeof(*genl));
	genl->cmd = cmd;
	genl->version = FDO_GENL_VERSION;

	if (has_port)
		mnl_attr_put_u8(nlh, FDO_ATTR_PORT_ID, port_id);
	if (has_fam)
		mnl_attr_put_u8(nlh, FDO_ATTR_FAMILY_MASK, fam_mask);

	if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0)
		return -errno;

	ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	while (ret > 0) {
		ret = mnl_cb_run(buf, (size_t)ret, seq, portid, reply_cb, NULL);
		if (ret <= 0)
			break;
		ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	}
	return ret < 0 ? -errno : 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s <command> [args]\n"
		"Commands:\n"
		"  info                          Query FDO driver, ucode, and flow summary\n"
		"  muram                         Query MURAM arena accounting\n"
		"  health                        Query unified FMan/HC/BMan/QMan/IPsec health\n"
		"  hw-ports                      Dump per-port FMan BMI, tnums, LFQ_HW, O/H\n"
		"  qos                           Dump FMPL policer and QMan CEETM telemetry\n"
		"  qbman                         Dump BMan pools, congested CGRs, and FDO FQs\n"
		"  flows                         Dump all hardware-offloaded flows\n"
		"  sas                           Dump all hardware-offloaded IPsec SAs\n"
		"  port-stats                    Dump per-interface HW vs CPU traffic split\n"
		"  engage <port_id> [v4|v6|both] Engage FMan HW port (hex or decimal, 0..255)\n"
		"  disengage <port_id>           Disengage FMan HW port back to S0\n"
		"  flush-flows                   Flush all hardware-offloaded flows\n"
		"  flush-sas                     Flush all hardware-offloaded IPsec SAs\n",
		prog);
}

int main(int argc, char **argv)
{
	struct mnl_socket *nl;
	uint8_t pid;
	int rc;

	if (argc < 2 || strcmp(argv[1], "-h") == 0 ||
	    strcmp(argv[1], "--help") == 0) {
		usage(argv[0]);
		return argc < 2 ? 2 : 0;
	}

	nl = mnl_socket_open(NETLINK_GENERIC);
	if (!nl) {
		perror("mnl_socket_open");
		return 1;
	}
	if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
		perror("mnl_socket_bind");
		mnl_socket_close(nl);
		return 1;
	}

	rc = fdo_resolve_family(nl, &g_family_id);
	if (rc < 0) {
		fprintf(stderr, "fdo-ctl: GENL family '%s' not found (%s)\n",
			FDO_GENL_NAME, strerror(-rc));
		mnl_socket_close(nl);
		return 1;
	}

	if (strcmp(argv[1], "info") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_INFO, NLM_F_ACK, false, 0, false, 0);
	} else if (strcmp(argv[1], "muram") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_MURAM, NLM_F_ACK, false, 0, false, 0);
	} else if (strcmp(argv[1], "health") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_HEALTH, NLM_F_ACK, false, 0, false, 0);
	} else if (strcmp(argv[1], "hw-ports") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_HW_PORTS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "qos") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_QOS_STATS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "qbman") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_QBMAN_STATS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "flows") == 0 || strcmp(argv[1], "dump-flows") == 0) {
		rc = send_cmd(nl, FDO_CMD_DUMP_FLOWS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "sas") == 0 || strcmp(argv[1], "dump-sas") == 0) {
		rc = send_cmd(nl, FDO_CMD_DUMP_SAS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "port-stats") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_PORT_STATS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "flush-flows") == 0) {
		rc = send_cmd(nl, FDO_CMD_FLUSH_FLOWS, NLM_F_ACK, false, 0, false, 0);
	} else if (strcmp(argv[1], "flush-sas") == 0) {
		rc = send_cmd(nl, FDO_CMD_FLUSH_SAS, NLM_F_ACK, false, 0, false, 0);
	} else if (strcmp(argv[1], "engage") == 0 && argc >= 3) {
		uint8_t fam = FDO_FAM_V4 | FDO_FAM_V6;
		if (!parse_port_id_u8(argv[2], &pid)) {
			fprintf(stderr, "fdo-ctl: invalid port_id '%s' (expected 0..255)\n", argv[2]);
			mnl_socket_close(nl);
			return 2;
		}
		if (argc >= 4) {
			if (strcmp(argv[3], "v4") == 0)
				fam = FDO_FAM_V4;
			else if (strcmp(argv[3], "v6") == 0)
				fam = FDO_FAM_V6;
			else if (strcmp(argv[3], "both") != 0) {
				usage(argv[0]);
				mnl_socket_close(nl);
				return 2;
			}
		}
		rc = send_cmd(nl, FDO_CMD_ENGAGE, NLM_F_ACK, true, pid, true, fam);
	} else if (strcmp(argv[1], "disengage") == 0 && argc >= 3) {
		if (!parse_port_id_u8(argv[2], &pid)) {
			fprintf(stderr, "fdo-ctl: invalid port_id '%s' (expected 0..255)\n", argv[2]);
			mnl_socket_close(nl);
			return 2;
		}
		rc = send_cmd(nl, FDO_CMD_DISENGAGE, NLM_F_ACK, true, pid, false, 0);
	} else {
		usage(argv[0]);
		mnl_socket_close(nl);
		return 2;
	}

	if (rc < 0)
		fprintf(stderr, "fdo-ctl: command '%s' failed: %s\n",
			argv[1], strerror(-rc));

	mnl_socket_close(nl);
	return rc < 0 ? 1 : 0;
}
