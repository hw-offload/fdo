/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * fdo-ctl — Pure-C99 Generic Netlink CLI & telemetry tool for FDO
 * (zero Python dependencies; links only against libmnl).
 *
 * Supports human-readable output and machine-readable JSON (--json) across
 * every FDO subsystem (FMan, MURAM, HC SYNC, BMan, QMan, CEETM, FMPL Policer,
 * IPsec SAs, flows, and live FDO_MCGRP_EVENTS multicast streaming).
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <libmnl/libmnl.h>
#include <linux/genetlink.h>
#include <linux/if_ether.h>
#include <linux/netlink.h>
#include <uapi/linux/fdo/fdo.h>

static uint16_t g_family_id;
static uint32_t g_events_mcgrp_id;
static bool g_json;
static bool g_json_array_mode;
static bool g_json_first;
static bool g_json_inline;
static unsigned int g_seq_counter = 1U;
static volatile sig_atomic_t g_stop;

struct fdo_resolve_ctx {
	uint16_t family_id;
	uint32_t events_mcgrp_id;
};

static void on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static bool attr_ok(const struct nlattr *attr, enum mnl_attr_data_type type)
{
	return mnl_attr_validate(attr, type) >= 0;
}

static bool parse_u32_arg(const char *s, unsigned long max_val, uint32_t *out)
{
	char *end = NULL;
	unsigned long val;

	if (!s || *s == '\0' || *s == '-' || *s == '+')
		return false;
	errno = 0;
	val = strtoul(s, &end, 0);
	if (errno != 0 || !end || *end != '\0' || val > max_val)
		return false;
	*out = (uint32_t)val;
	return true;
}

static void json_put_str(const char *s)
{
	putchar('"');
	if (s) {
		for (; *s != '\0'; s++) {
			unsigned char c = (unsigned char)*s;

			if (c == '"' || c == '\\') {
				putchar('\\');
				putchar((int)c);
			} else if (c == '\n') {
				fputs("\\n", stdout);
			} else if (c == '\r') {
				fputs("\\r", stdout);
			} else if (c == '\t') {
				fputs("\\t", stdout);
			} else if (c < 0x20U) {
				printf("\\u%04x", (unsigned int)c);
			} else {
				putchar((int)c);
			}
		}
	}
	putchar('"');
}

static void json_item_sep(void)
{
	if (g_json_array_mode) {
		if (!g_json_first)
			putchar(',');
		g_json_first = false;
	}
}

static void json_obj_end(void)
{
	if (!g_json_array_mode && !g_json_inline)
		putchar('\n');
}

static void parse_mcgrp_entry(const struct nlattr *entry,
			      struct fdo_resolve_ctx *ctx)
{
	struct nlattr *a;
	const char *name = NULL;
	uint32_t id = 0;

	mnl_attr_for_each_nested(a, entry) {
		if (mnl_attr_get_type(a) == CTRL_ATTR_MCAST_GRP_NAME &&
		    attr_ok(a, MNL_TYPE_NUL_STRING))
			name = mnl_attr_get_str(a);
		else if (mnl_attr_get_type(a) == CTRL_ATTR_MCAST_GRP_ID &&
			 attr_ok(a, MNL_TYPE_U32))
			id = mnl_attr_get_u32(a);
	}
	if (name && strcmp(name, FDO_MCGRP_EVENTS_NAME) == 0)
		ctx->events_mcgrp_id = id;
}

static int resolve_family_cb(const struct nlmsghdr *nlh, void *data)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	struct fdo_resolve_ctx *ctx = data;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		uint16_t type = mnl_attr_get_type(attr);

		if (type == CTRL_ATTR_FAMILY_ID && attr_ok(attr, MNL_TYPE_U16)) {
			ctx->family_id = mnl_attr_get_u16(attr);
		} else if (type == CTRL_ATTR_MCAST_GROUPS) {
			struct nlattr *grp;

			mnl_attr_for_each_nested(grp, attr)
				parse_mcgrp_entry(grp, ctx);
		}
	}
	return MNL_CB_OK;
}

static int fdo_resolve_family(struct mnl_socket *nl,
			      struct fdo_resolve_ctx *ctx)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh;
	struct genlmsghdr *genl;
	unsigned int seq = (unsigned int)time(NULL) + g_seq_counter++;
	unsigned int portid = mnl_socket_get_portid(nl);
	ssize_t ret;

	memset(ctx, 0, sizeof(*ctx));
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

	ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	while (ret > 0) {
		ret = mnl_cb_run(buf, (size_t)ret, seq, portid,
				 resolve_family_cb, ctx);
		if (ret <= 0)
			break;
		ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	}
	if (ret < 0)
		return -errno;
	return ctx->family_id ? 0 : -ENOENT;
}

struct fb_accum {
	uint64_t admission_gate;
	uint64_t policy_fenced;
	uint64_t unsupported_proto;
	uint64_t unsupported_action;
	uint64_t neigh_unresolved;
	uint64_t port_unengaged;
	uint64_t max_flows;
	uint64_t hw_error;
};

static void parse_fallback_nest(const struct nlattr *nest, struct fb_accum *fb)
{
	struct nlattr *a;

	mnl_attr_for_each_nested(a, nest) {
		if (!attr_ok(a, MNL_TYPE_U64))
			continue;
		switch (mnl_attr_get_type(a)) {
		case FDO_FALLBACK_ATTR_ADMISSION_GATE:
			fb->admission_gate = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_POLICY_FENCED:
			fb->policy_fenced = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_UNSUPPORTED_PROTO:
			fb->unsupported_proto = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_UNSUPPORTED_ACTION:
			fb->unsupported_action = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_NEIGH_UNRESOLVED:
			fb->neigh_unresolved = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_PORT_UNENGAGED:
			fb->port_unengaged = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_MAX_FLOWS:
			fb->max_flows = mnl_attr_get_u64(a);
			break;
		case FDO_FALLBACK_ATTR_HW_ERROR:
			fb->hw_error = mnl_attr_get_u64(a);
			break;
		default:
			break;
		}
	}
}

static int parse_info_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	struct fb_accum fb;
	const char *ver = "unknown";
	uint16_t ufam = 0, upatch = 0;
	uint8_t umaj = 0, umin = 0, rstate = 0;
	uint32_t genl_ver = 0, nfman = 0, nflows = 0, mflows = 0, unres = 0;
	uint64_t caps = 0, epoch = 0;

	memset(&fb, 0, sizeof(fb));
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
		case FDO_INFO_ATTR_FALLBACK:
			parse_fallback_nest(attr, &fb);
			break;
		default:
			break;
		}
	}

	if (g_json) {
		fputs("{\"driver_version\":", stdout);
		json_put_str(ver);
		printf(",\"genl_version\":%u,\"ucode\":{\"family\":%u,\"major\":%u,"
		       "\"minor\":%u,\"patch\":%u},\"capabilities\":%" PRIu64
		       ",\"capabilities_hex\":\"0x%016" PRIx64 "\",\"fman_count\":%u,"
		       "\"flows\":{\"active\":%u,\"max\":%u,\"unresolved\":%u},"
		       "\"policy_epoch\":%" PRIu64 ",\"revoke_state\":%u,"
		       "\"fallback_reasons\":{\"admission_gate\":%" PRIu64
		       ",\"policy_fenced\":%" PRIu64 ",\"unsupported_proto\":%" PRIu64
		       ",\"unsupported_action\":%" PRIu64 ",\"neigh_unresolved\":%" PRIu64
		       ",\"port_unengaged\":%" PRIu64 ",\"max_flows\":%" PRIu64
		       ",\"hw_error\":%" PRIu64 "}}",
		       genl_ver, ufam, umaj, umin, upatch, caps, caps, nfman,
		       nflows, mflows, unres, epoch, rstate,
		       fb.admission_gate, fb.policy_fenced, fb.unsupported_proto,
		       fb.unsupported_action, fb.neigh_unresolved, fb.port_unengaged,
		       fb.max_flows, fb.hw_error);
		json_obj_end();
		return MNL_CB_OK;
	}

	printf("driver_version: %s\n", ver);
	printf("genl_version: %u\n", genl_ver);
	printf("ucode: %u.%u.%u (patch %u)\n", ufam, umaj, umin, upatch);
	printf("capabilities: 0x%016" PRIx64 "\n", caps);
	printf("fman_count: %u\n", nfman);
	printf("flows: %u / %u (unresolved: %u)\n", nflows, mflows, unres);
	printf("policy_epoch: %" PRIu64 " revoke_state: %u\n", epoch, rstate);
	printf("fallbacks: admit=%" PRIu64 " fenced=%" PRIu64 " proto=%" PRIu64
	       " act=%" PRIu64 " neigh=%" PRIu64 " uneng=%" PRIu64
	       " max=%" PRIu64 " hw_err=%" PRIu64 "\n",
	       fb.admission_gate, fb.policy_fenced, fb.unsupported_proto,
	       fb.unsupported_action, fb.neigh_unresolved, fb.port_unengaged,
	       fb.max_flows, fb.hw_error);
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
	if (g_json) {
		printf("{\"total_bytes\":%u,\"free_bytes\":%u,\"flow_table_bytes\":%u}",
		       total, free_b, flow_b);
		json_obj_end();
		return MNL_CB_OK;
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

	if (g_json) {
		json_item_sep();
		printf("{\"id\":%" PRIu64 ",\"hw_flow_id\":%u,\"offloaded\":%u,"
		       "\"port_id\":%u,\"l3_proto\":%u,\"l4_proto\":%u,\"src_ip\":",
		       f->id, f->hw_id, f->offloaded, f->port_id, f->l3, f->l4);
		json_put_str(src_s);
		printf(",\"sport\":%u,\"dst_ip\":", f->sport);
		json_put_str(dst_s);
		printf(",\"dport\":%u,\"iif\":%u,\"oif\":%u,\"packets\":%" PRIu64
		       ",\"bytes\":%" PRIu64 ",\"nat_flags\":%u}",
		       f->dport, f->iif, f->oif, f->pkts, f->bytes, f->nat_flags);
		json_obj_end();
		return;
	}

	printf("id=0x%" PRIx64 " hw=%u off=%u port=0x%02x l3=0x%04x l4=%u "
	       "%s:%u -> %s:%u iif=%u oif=%u pkts=%" PRIu64 " bytes=%" PRIu64 " nat=0x%x\n",
	       f->id, f->hw_id, f->offloaded, f->port_id, f->l3, f->l4,
	       src_s, f->sport, dst_s, f->dport, f->iif, f->oif,
	       f->pkts, f->bytes, f->nat_flags);
}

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

	if (g_json) {
		json_item_sep();
		printf("{\"ifindex\":%u,\"ifname\":", ifindex);
		json_put_str(ifname);
		printf(",\"hw\":{\"rx_packets\":%" PRIu64 ",\"rx_bytes\":%" PRIu64
		       ",\"tx_packets\":%" PRIu64 ",\"tx_bytes\":%" PRIu64
		       "},\"cpu\":{\"rx_packets\":%" PRIu64 ",\"rx_bytes\":%" PRIu64
		       ",\"tx_packets\":%" PRIu64 ",\"tx_bytes\":%" PRIu64 "}}",
		       hw_rx_p, hw_rx_b, hw_tx_p, hw_tx_b,
		       cpu_rx_p, cpu_rx_b, cpu_tx_p, cpu_tx_b);
		json_obj_end();
		return MNL_CB_OK;
	}

	printf("%-10s (if=%u)  HW rx=%" PRIu64 "/%" PRIu64 "B tx=%" PRIu64 "/%" PRIu64 "B  "
	       "CPU rx=%" PRIu64 "/%" PRIu64 "B tx=%" PRIu64 "/%" PRIu64 "B\n",
	       ifname, ifindex,
	       hw_rx_p, hw_rx_b, hw_tx_p, hw_tx_b,
	       cpu_rx_p, cpu_rx_b, cpu_tx_p, cpu_tx_b);
	return MNL_CB_OK;
}

struct health_accum {
	uint32_t verdict, reason, sub_ver, sub_flags;
	uint32_t fpm_ps, fpm_ts, cc_eng;
	uint32_t m_tot, m_free, m_lfree;
	uint32_t sync_to, sync_rec, sync_wd, ins_to, p_clr, ret;
	uint32_t q_fl, q_cu, q_mc;
	uint32_t bm_dep, bm_seed, qm_cgr;
	uint32_t sa_tot, sa_in, sa_out, oh_disc;
	uint32_t mc_grp, mc_hw;
	uint8_t  tier, src, hc_flt, bm_prb, bm_sb, bm_fb;
	uint64_t hc_s, hc_c, hc_e, hc_t, hc_b, hc_ern;
	uint64_t bm_to, qm_ern, sa_err, sa_rel, tnl_ok, tnl_rej;
};

static void parse_health_attr_a(const struct nlattr *attr, struct health_accum *h)
{
	switch (mnl_attr_get_type(attr)) {
	case FDO_HEALTH_ATTR_VERDICT:
		if (attr_ok(attr, MNL_TYPE_U32)) h->verdict = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_REASON_MASK:
		if (attr_ok(attr, MNL_TYPE_U32)) h->reason = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_UCODE_TIER:
		if (attr_ok(attr, MNL_TYPE_U8)) h->tier = mnl_attr_get_u8(attr);
		break;
	case FDO_HEALTH_ATTR_UCODE_SOURCE:
		if (attr_ok(attr, MNL_TYPE_U8)) h->src = mnl_attr_get_u8(attr);
		break;
	case FDO_HEALTH_ATTR_SUBSTRATE_VERSION:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sub_ver = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_SUBSTRATE_FLAGS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sub_flags = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_FPM_PORT_STATUS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->fpm_ps = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_FPM_TASK_STATUS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->fpm_ts = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_CC_ENGAGED_COUNT:
		if (attr_ok(attr, MNL_TYPE_U32)) h->cc_eng = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_MURAM_TOTAL_BYTES:
		if (attr_ok(attr, MNL_TYPE_U32)) h->m_tot = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_MURAM_FREE_BYTES:
		if (attr_ok(attr, MNL_TYPE_U32)) h->m_free = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_MURAM_LARGEST_FREE_BYTES:
		if (attr_ok(attr, MNL_TYPE_U32)) h->m_lfree = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_HC_INV0_FAULTED:
		if (attr_ok(attr, MNL_TYPE_U8)) h->hc_flt = mnl_attr_get_u8(attr);
		break;
	case FDO_HEALTH_ATTR_HC_SENT:
		if (attr_ok(attr, MNL_TYPE_U64)) h->hc_s = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_HC_CONFIRMED:
		if (attr_ok(attr, MNL_TYPE_U64)) h->hc_c = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_HC_ERR_FRAMES:
		if (attr_ok(attr, MNL_TYPE_U64)) h->hc_e = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_HC_TIMEOUTS:
		if (attr_ok(attr, MNL_TYPE_U64)) h->hc_t = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_HC_BAD_SEQ:
		if (attr_ok(attr, MNL_TYPE_U64)) h->hc_b = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_HC_ERN:
		if (attr_ok(attr, MNL_TYPE_U64)) h->hc_ern = mnl_attr_get_u64(attr);
		break;
	default:
		break;
	}
}

static void parse_health_attr_b(const struct nlattr *attr, struct health_accum *h)
{
	switch (mnl_attr_get_type(attr)) {
	case FDO_HEALTH_ATTR_EHASH_SYNC_TIMEOUTS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sync_to = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_EHASH_SYNC_RECOVERED:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sync_rec = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_EHASH_SYNC_WEDGED:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sync_wd = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_EHASH_INSERT_SYNC_TIMEOUTS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->ins_to = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_EHASH_POISON_CLEARS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->p_clr = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_FE_DISENGAGE_RETAINED:
		if (attr_ok(attr, MNL_TYPE_U32)) h->ret = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_QUARANTINED_FLOWS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->q_fl = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_QUARANTINED_CU:
		if (attr_ok(attr, MNL_TYPE_U32)) h->q_cu = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_QUARANTINED_MC:
		if (attr_ok(attr, MNL_TYPE_U32)) h->q_mc = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_BMAN_PROBED:
		if (attr_ok(attr, MNL_TYPE_U8)) h->bm_prb = mnl_attr_get_u8(attr);
		break;
	case FDO_HEALTH_ATTR_BMAN_DEPLETED_POOLS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->bm_dep = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_BMAN_RELEASE_TIMEOUTS:
		if (attr_ok(attr, MNL_TYPE_U64)) h->bm_to = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_BMAN_STEER_BPID:
		if (attr_ok(attr, MNL_TYPE_U8)) h->bm_sb = mnl_attr_get_u8(attr);
		break;
	case FDO_HEALTH_ATTR_BMAN_STEER_SEEDED:
		if (attr_ok(attr, MNL_TYPE_U32)) h->bm_seed = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_BMAN_FRAG_BPID:
		if (attr_ok(attr, MNL_TYPE_U8)) h->bm_fb = mnl_attr_get_u8(attr);
		break;
	case FDO_HEALTH_ATTR_QMAN_CONGESTED_CGRS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->qm_cgr = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_QMAN_ERN_TOTAL:
		if (attr_ok(attr, MNL_TYPE_U64)) h->qm_ern = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_IPSEC_SAS_TOTAL:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sa_tot = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_IPSEC_SAS_IN:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sa_in = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_IPSEC_SAS_OUT:
		if (attr_ok(attr, MNL_TYPE_U32)) h->sa_out = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_IPSEC_STEER_ERRORS:
		if (attr_ok(attr, MNL_TYPE_U64)) h->sa_err = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_IPSEC_IN_RELABELLED:
		if (attr_ok(attr, MNL_TYPE_U64)) h->sa_rel = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_IPSEC_OH_DISCARDS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->oh_disc = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_MC_GROUPS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->mc_grp = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_MC_HW_ROOTS:
		if (attr_ok(attr, MNL_TYPE_U32)) h->mc_hw = mnl_attr_get_u32(attr);
		break;
	case FDO_HEALTH_ATTR_TNL_OK:
		if (attr_ok(attr, MNL_TYPE_U64)) h->tnl_ok = mnl_attr_get_u64(attr);
		break;
	case FDO_HEALTH_ATTR_TNL_REJECTED:
		if (attr_ok(attr, MNL_TYPE_U64)) h->tnl_rej = mnl_attr_get_u64(attr);
		break;
	default:
		break;
	}
}

static int parse_health_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	struct health_accum h;
	const char *vstr = "unknown";

	memset(&h, 0, sizeof(h));
	mnl_attr_for_each_nested(attr, nest) {
		parse_health_attr_a(attr, &h);
		parse_health_attr_b(attr, &h);
	}

	if (h.verdict == 0) vstr = "OK";
	else if (h.verdict == 1) vstr = "DEGRADED";
	else if (h.verdict == 2) vstr = "FAULTED";

	if (g_json) {
		printf("{\"verdict\":\"%s\",\"verdict_code\":%u,\"reason_mask\":%u,"
		       "\"substrate\":{\"version\":%u,\"flags\":%u,\"ucode_tier\":%u,\"ucode_source\":%u},"
		       "\"fman\":{\"fpm_port_status\":%u,\"fpm_task_status\":%u,\"cc_engaged_count\":%u},"
		       "\"muram\":{\"total_bytes\":%u,\"free_bytes\":%u,\"largest_free_bytes\":%u},"
		       "\"hc_sync\":{\"inv0_faulted\":%u,\"sent\":%" PRIu64 ",\"confirmed\":%" PRIu64
		       ",\"err_frames\":%" PRIu64 ",\"timeouts\":%" PRIu64 ",\"bad_seq\":%" PRIu64
		       ",\"ern\":%" PRIu64 "},"
		       "\"ehash_sync\":{\"timeouts\":%u,\"recovered\":%u,\"wedged\":%u,"
		       "\"insert_timeouts\":%u,\"poison_clears\":%u,\"fe_retained\":%u,"
		       "\"quarantined_flows\":%u,\"quarantined_cu\":%u,\"quarantined_mc\":%u},"
		       "\"bman\":{\"probed\":%u,\"depleted_pools\":%u,\"release_timeouts\":%" PRIu64
		       ",\"steer_bpid\":%u,\"steer_seeded\":%u,\"frag_bpid\":%u},"
		       "\"qman\":{\"congested_cgrs\":%u,\"ern_total\":%" PRIu64 "},"
		       "\"ipsec\":{\"sas_total\":%u,\"sas_in\":%u,\"sas_out\":%u,"
		       "\"steer_errors\":%" PRIu64 ",\"in_relabelled\":%" PRIu64 ",\"oh_discards\":%u},"
		       "\"multicast\":{\"groups\":%u,\"hw_roots\":%u},"
		       "\"tunnels\":{\"ok\":%" PRIu64 ",\"rejected\":%" PRIu64 "}}",
		       vstr, h.verdict, h.reason,
		       h.sub_ver, h.sub_flags, h.tier, h.src,
		       h.fpm_ps, h.fpm_ts, h.cc_eng,
		       h.m_tot, h.m_free, h.m_lfree,
		       h.hc_flt, h.hc_s, h.hc_c, h.hc_e, h.hc_t, h.hc_b, h.hc_ern,
		       h.sync_to, h.sync_rec, h.sync_wd, h.ins_to, h.p_clr, h.ret,
		       h.q_fl, h.q_cu, h.q_mc,
		       h.bm_prb, h.bm_dep, h.bm_to, h.bm_sb, h.bm_seed, h.bm_fb,
		       h.qm_cgr, h.qm_ern,
		       h.sa_tot, h.sa_in, h.sa_out, h.sa_err, h.sa_rel, h.oh_disc,
		       h.mc_grp, h.mc_hw, h.tnl_ok, h.tnl_rej);
		json_obj_end();
		return MNL_CB_OK;
	}

	printf("verdict: %s (reason_mask=0x%08x)\n", vstr, h.reason);
	printf("substrate: v%u flags=0x%x ucode_tier=%u ucode_src=%u\n",
	       h.sub_ver, h.sub_flags, h.tier, h.src);
	printf("fman: fpm_ps=0x%08x fpm_ts=0x%08x cc_engaged=%u\n",
	       h.fpm_ps, h.fpm_ts, h.cc_eng);
	printf("muram: free=%u / %u (largest_free=%u)\n", h.m_free, h.m_tot, h.m_lfree);
	printf("hc_sync: faulted=%u sent=%" PRIu64 " conf=%" PRIu64
	       " err=%" PRIu64 " to=%" PRIu64 " bad_seq=%" PRIu64 " ern=%" PRIu64 "\n",
	       h.hc_flt, h.hc_s, h.hc_c, h.hc_e, h.hc_t, h.hc_b, h.hc_ern);
	printf("ehash_sync: to=%u rec=%u wedged=%u ins_to=%u poison_clr=%u retained=%u "
	       "quarantine=(flows=%u cu=%u mc=%u)\n",
	       h.sync_to, h.sync_rec, h.sync_wd, h.ins_to, h.p_clr, h.ret,
	       h.q_fl, h.q_cu, h.q_mc);
	printf("bman: probed=%u depleted=%u rel_to=%" PRIu64
	       " steer_bpid=%u(%u) frag_bpid=%u\n",
	       h.bm_prb, h.bm_dep, h.bm_to, h.bm_sb, h.bm_seed, h.bm_fb);
	printf("qman: congested_cgrs=%u ern_total=%" PRIu64 "\n", h.qm_cgr, h.qm_ern);
	printf("ipsec: sas=%u (in=%u out=%u) steer_err=%" PRIu64
	       " relabelled=%" PRIu64 " oh_discards=%u\n",
	       h.sa_tot, h.sa_in, h.sa_out, h.sa_err, h.sa_rel, h.oh_disc);
	printf("mc_tnl: mc_groups=%u mc_hw_roots=%u tnl_ok=%" PRIu64
	       " tnl_rej=%" PRIu64 "\n",
	       h.mc_grp, h.mc_hw, h.tnl_ok, h.tnl_rej);
	return MNL_CB_OK;
}

static int parse_hw_port_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	const char *ifname = "?";
	uint8_t pid = 0, eng = 0, fam = 0, ret = 0, rx_en = 0, is_oh = 0;
	uint32_t ifindex = 0, tnums = 0, rx_f = 0, rx_bad = 0, rx_disc = 0, rx_oob = 0;
	uint32_t tx_f = 0, tx_disc = 0, oh_disc = 0, fqid = 0, fq_f = 0, fq_b = 0;

	if (mnl_nlmsg_get_payload_len(nlh) < sizeof(*genl))
		return MNL_CB_ERROR;
	genl = mnl_nlmsg_get_payload(nlh);

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_HW_PORT_ATTR_PORT_ID:
			if (attr_ok(attr, MNL_TYPE_U8)) pid = mnl_attr_get_u8(attr);
			break;
		case FDO_HW_PORT_ATTR_IFINDEX:
			if (attr_ok(attr, MNL_TYPE_U32)) ifindex = mnl_attr_get_u32(attr);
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

	if (g_json) {
		json_item_sep();
		fputs("{\"ifname\":", stdout);
		json_put_str(ifname);
		printf(",\"ifindex\":%u,\"port_id\":%u,\"is_oh_port\":%u,"
		       "\"engaged\":%u,\"family_mask\":%u,\"fe_retained\":%u,"
		       "\"rx_enabled\":%u,\"total_tnums\":%u,"
		       "\"bmi_rx\":{\"frames\":%u,\"bad\":%u,\"discard\":%u,\"oob\":%u},"
		       "\"bmi_tx\":{\"frames\":%u,\"discard\":%u},"
		       "\"oh_discards\":%u,\"lfq_hw\":{\"fqid\":%u,\"frames\":%u,\"bytes\":%u}}",
		       ifindex, pid, is_oh, eng, fam, ret, rx_en, tnums,
		       rx_f, rx_bad, rx_disc, rx_oob, tx_f, tx_disc,
		       oh_disc, fqid, fq_f, fq_b);
		json_obj_end();
		return MNL_CB_OK;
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
	bool red_known = false;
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
			if (attr_ok(attr, MNL_TYPE_U8)) {
				red_off = mnl_attr_get_u8(attr);
				red_known = true;
			}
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

	if (g_json) {
		json_item_sep();
		printf("{\"kind\":\"%s\",\"ifname\":", kind == 1 ? "policer" : "ceetm");
		json_put_str(ifname);
		printf(",\"port_id\":%u,\"profile_id\":%u,\"active\":%u,"
		       "\"dscp_map_active\":%u", pid, prof, act, dscp);
		if (red_known)
			printf(",\"red_offloaded\":%u", red_off);
		printf(",\"green_packets\":%" PRIu64 ",\"yellow_packets\":%" PRIu64
		       ",\"red_packets\":%" PRIu64 ",\"red_drops\":%" PRIu64 "}",
		       g, y, r, rd);
		json_obj_end();
		return MNL_CB_OK;
	}

	if (kind == 1) {
		printf("policer %-12s profile=%u active=%u green=%" PRIu64
		       " yellow=%" PRIu64 " red=%" PRIu64 " drops=%" PRIu64 "\n",
		       ifname, prof, act, g, y, r, rd);
	} else {
		printf("ceetm   %-12s port=0x%02x active=%u dscp_map=%u red_offload=",
		       ifname, pid, act, dscp);
		if (red_known)
			printf("%u\n", red_off);
		else
			puts("unknown");
	}
	return MNL_CB_OK;
}

static int parse_qbman_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl;
	const char *label = "?";
	const char *kstr;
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

	kstr = kind == 1 ? "bman_pool" : (kind == 2 ? "qman_cgr" : "qman_fq");
	if (g_json) {
		json_item_sep();
		printf("{\"kind\":\"%s\",\"label\":", kstr);
		json_put_str(label);
		printf(",\"id\":%u,\"congested\":%u,\"state\":%u,"
		       "\"count\":%u,\"bytes\":%u,\"errors\":%" PRIu64 "}",
		       id, cong, state, cnt, bytes, errs);
		json_obj_end();
		return MNL_CB_OK;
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

	if (g_json) {
		json_item_sep();
		printf("{\"hw_sa_id\":%u,\"dir\":\"%s\",\"spi\":\"0x%08x\","
		       "\"family\":%u,\"dst\":",
		       hw_id, dir ? "out" : "in", spi, fam);
		json_put_str(dst_s);
		printf(",\"reqid\":%u,\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 "}",
		       reqid, pkts, bytes);
		json_obj_end();
		return MNL_CB_OK;
	}

	printf("sa_id=%u dir=%s spi=0x%08x dst=%s reqid=%u pkts=%" PRIu64 " bytes=%" PRIu64 "\n",
	       hw_id, dir ? "out" : "in", spi, dst_s, reqid, pkts, bytes);
	return MNL_CB_OK;
}

static const char *event_type_name(uint32_t t)
{
	switch (t) {
	case FDO_EVENT_READY:           return "READY";
	case FDO_EVENT_GOING_DOWN:      return "GOING_DOWN";
	case FDO_EVENT_FLOW_ADDED:      return "FLOW_ADDED";
	case FDO_EVENT_FLOW_REMOVED:    return "FLOW_REMOVED";
	case FDO_EVENT_FLOW_EVICTED:    return "FLOW_EVICTED";
	case FDO_EVENT_TABLE_FULL:      return "TABLE_FULL";
	case FDO_EVENT_UCODE_ERROR:     return "UCODE_ERROR";
	case FDO_EVENT_SA_ADDED:        return "SA_ADDED";
	case FDO_EVENT_SA_REMOVED:      return "SA_REMOVED";
	case FDO_EVENT_SA_EXPIRED:      return "SA_EXPIRED";
	case FDO_EVENT_PORT_ENGAGED:    return "PORT_ENGAGED";
	case FDO_EVENT_PORT_DISENGAGED: return "PORT_DISENGAGED";
	case FDO_EVENT_HEALTH_DEGRADED: return "HEALTH_DEGRADED";
	case FDO_EVENT_HEALTH_FAULTED:  return "HEALTH_FAULTED";
	default:                        return "UNKNOWN";
	}
}

static int parse_event_nest(const struct nlattr *nest)
{
	struct nlattr *a;
	uint32_t etype = 0, sa_id = 0, reason = 0;
	uint64_t ts_ns = 0, flow_id = 0;
	const char *msg = "";

	mnl_attr_for_each_nested(a, nest) {
		switch (mnl_attr_get_type(a)) {
		case FDO_EVENT_ATTR_TYPE:
			if (attr_ok(a, MNL_TYPE_U32)) etype = mnl_attr_get_u32(a);
			break;
		case FDO_EVENT_ATTR_TIMESTAMP_NS:
			if (attr_ok(a, MNL_TYPE_U64)) ts_ns = mnl_attr_get_u64(a);
			break;
		case FDO_EVENT_ATTR_FLOW_ID:
			if (attr_ok(a, MNL_TYPE_U64)) flow_id = mnl_attr_get_u64(a);
			break;
		case FDO_EVENT_ATTR_SA_ID:
			if (attr_ok(a, MNL_TYPE_U32)) sa_id = mnl_attr_get_u32(a);
			break;
		case FDO_EVENT_ATTR_REASON:
			if (attr_ok(a, MNL_TYPE_U32)) reason = mnl_attr_get_u32(a);
			break;
		case FDO_EVENT_ATTR_MESSAGE:
			if (attr_ok(a, MNL_TYPE_NUL_STRING)) msg = mnl_attr_get_str(a);
			break;
		default:
			break;
		}
	}

	if (g_json) {
		printf("{\"event\":\"%s\",\"type\":%u,\"timestamp_ns\":%" PRIu64
		       ",\"flow_id\":%" PRIu64 ",\"sa_id\":%u,\"reason\":%u,\"message\":",
		       event_type_name(etype), etype, ts_ns, flow_id, sa_id, reason);
		json_put_str(msg);
		fputs("}\n", stdout);
	} else {
		printf("[%" PRIu64 "] %-16s flow=0x%" PRIx64 " sa=0x%08x reason=0x%x %s\n",
		       ts_ns, event_type_name(etype), flow_id, sa_id, reason, msg);
	}
	fflush(stdout);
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
		case FDO_ATTR_EVENT:
			parse_event_nest(attr);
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
	unsigned int seq = (unsigned int)time(NULL) + g_seq_counter++;
	unsigned int portid = mnl_socket_get_portid(nl);
	bool is_dump = (extra_flags & NLM_F_DUMP) == NLM_F_DUMP;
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

	if (g_json && is_dump) {
		g_json_array_mode = true;
		g_json_first = true;
		putchar('[');
	}

	ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	while (ret > 0) {
		ret = mnl_cb_run(buf, (size_t)ret, seq, portid, reply_cb, NULL);
		if (ret <= 0)
			break;
		ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
	}

	if (g_json && is_dump) {
		putchar(']');
		if (!g_json_inline)
			putchar('\n');
		g_json_array_mode = false;
	}
	return ret < 0 ? -errno : 0;
}

static int run_summary(struct mnl_socket *nl)
{
	int rc = 0;

	if (g_json) {
		g_json_inline = true;
		fputs("{\"info\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_GET_INFO, NLM_F_ACK, false, 0, false, 0);
		fputs(",\"muram\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_GET_MURAM, NLM_F_ACK, false, 0, false, 0);
		fputs(",\"health\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_GET_HEALTH, NLM_F_ACK, false, 0, false, 0);
		fputs(",\"hw_ports\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_GET_HW_PORTS, NLM_F_DUMP, false, 0, false, 0);
		fputs(",\"qos\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_GET_QOS_STATS, NLM_F_DUMP, false, 0, false, 0);
		fputs(",\"qbman\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_GET_QBMAN_STATS, NLM_F_DUMP, false, 0, false, 0);
		fputs(",\"sas\":", stdout);
		rc |= send_cmd(nl, FDO_CMD_DUMP_SAS, NLM_F_DUMP, false, 0, false, 0);
		fputs("}\n", stdout);
		g_json_inline = false;
		return rc;
	}

	puts("=== info ===");
	rc |= send_cmd(nl, FDO_CMD_GET_INFO, NLM_F_ACK, false, 0, false, 0);
	puts("=== muram ===");
	rc |= send_cmd(nl, FDO_CMD_GET_MURAM, NLM_F_ACK, false, 0, false, 0);
	puts("=== health ===");
	rc |= send_cmd(nl, FDO_CMD_GET_HEALTH, NLM_F_ACK, false, 0, false, 0);
	puts("=== hw-ports ===");
	rc |= send_cmd(nl, FDO_CMD_GET_HW_PORTS, NLM_F_DUMP, false, 0, false, 0);
	puts("=== qos ===");
	rc |= send_cmd(nl, FDO_CMD_GET_QOS_STATS, NLM_F_DUMP, false, 0, false, 0);
	puts("=== qbman ===");
	rc |= send_cmd(nl, FDO_CMD_GET_QBMAN_STATS, NLM_F_DUMP, false, 0, false, 0);
	puts("=== sas ===");
	rc |= send_cmd(nl, FDO_CMD_DUMP_SAS, NLM_F_DUMP, false, 0, false, 0);
	return rc;
}

static int run_watch(struct mnl_socket *nl, uint32_t max_events)
{
	char buf[MNL_SOCKET_BUFFER_SIZE];
	struct sigaction sa;
	uint32_t seen = 0;

	if (!g_events_mcgrp_id) {
		fprintf(stderr, "fdo-ctl: multicast group '%s' not advertised by kernel\n",
			FDO_MCGRP_EVENTS_NAME);
		return -ENOENT;
	}
	if (mnl_socket_setsockopt(nl, NETLINK_ADD_MEMBERSHIP,
				  &g_events_mcgrp_id,
				  sizeof(g_events_mcgrp_id)) < 0)
		return -errno;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	while (!g_stop && (max_events == 0U || seen < max_events)) {
		ssize_t ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));

		if (ret < 0) {
			if (errno == EINTR)
				break;
			return -errno;
		}
		if (mnl_cb_run(buf, (size_t)ret, 0, 0, reply_cb, NULL) < 0)
			return -errno;
		seen++;
	}
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [--json] <command> [args]\n"
		"Options:\n"
		"  --json                        Emit machine-readable JSON (NDJSON for watch)\n"
		"Commands:\n"
		"  info                          Query FDO driver, ucode, capabilities & fallbacks\n"
		"  muram                         Query MURAM arena accounting\n"
		"  health                        Query unified FMan/HC/BMan/QMan/IPsec health\n"
		"  hw-ports                      Dump per-port FMan BMI, tnums, LFQ_HW, O/H\n"
		"  qos                           Dump FMPL policer and QMan CEETM telemetry\n"
		"  qbman                         Dump BMan pools, congested CGRs, and FDO FQs\n"
		"  flows                         Dump all hardware-offloaded flows\n"
		"  sas                           Dump all hardware-offloaded IPsec SAs\n"
		"  port-stats                    Dump per-interface HW vs CPU traffic split\n"
		"  summary                       One-shot snapshot (info+muram+health+hw-ports+qos+qbman+sas)\n"
		"  watch [--count N]             Stream live FDO_MCGRP_EVENTS multicast notifications\n"
		"  engage <port_id> [v4|v6|both] Engage FMan HW port (hex or decimal, 0..255)\n"
		"  disengage <port_id>           Disengage FMan HW port back to S0\n"
		"  flush-flows                   Flush all hardware-offloaded flows\n"
		"  flush-sas                     Flush all hardware-offloaded IPsec SAs\n",
		prog);
}

static int dispatch_cmd(struct mnl_socket *nl, const char *prog,
			int argc, char **argv)
{
	const char *cmd = argv[0];
	uint32_t tmp = 0;

	if (strcmp(cmd, "info") == 0)
		return send_cmd(nl, FDO_CMD_GET_INFO, NLM_F_ACK, false, 0, false, 0);
	if (strcmp(cmd, "muram") == 0)
		return send_cmd(nl, FDO_CMD_GET_MURAM, NLM_F_ACK, false, 0, false, 0);
	if (strcmp(cmd, "health") == 0)
		return send_cmd(nl, FDO_CMD_GET_HEALTH, NLM_F_ACK, false, 0, false, 0);
	if (strcmp(cmd, "hw-ports") == 0)
		return send_cmd(nl, FDO_CMD_GET_HW_PORTS, NLM_F_DUMP, false, 0, false, 0);
	if (strcmp(cmd, "qos") == 0)
		return send_cmd(nl, FDO_CMD_GET_QOS_STATS, NLM_F_DUMP, false, 0, false, 0);
	if (strcmp(cmd, "qbman") == 0)
		return send_cmd(nl, FDO_CMD_GET_QBMAN_STATS, NLM_F_DUMP, false, 0, false, 0);
	if (strcmp(cmd, "flows") == 0 || strcmp(cmd, "dump-flows") == 0)
		return send_cmd(nl, FDO_CMD_DUMP_FLOWS, NLM_F_DUMP, false, 0, false, 0);
	if (strcmp(cmd, "sas") == 0 || strcmp(cmd, "dump-sas") == 0)
		return send_cmd(nl, FDO_CMD_DUMP_SAS, NLM_F_DUMP, false, 0, false, 0);
	if (strcmp(cmd, "port-stats") == 0)
		return send_cmd(nl, FDO_CMD_GET_PORT_STATS, NLM_F_DUMP, false, 0, false, 0);
	if (strcmp(cmd, "summary") == 0)
		return run_summary(nl);
	if (strcmp(cmd, "flush-flows") == 0)
		return send_cmd(nl, FDO_CMD_FLUSH_FLOWS, NLM_F_ACK, false, 0, false, 0);
	if (strcmp(cmd, "flush-sas") == 0)
		return send_cmd(nl, FDO_CMD_FLUSH_SAS, NLM_F_ACK, false, 0, false, 0);

	if (strcmp(cmd, "watch") == 0) {
		uint32_t max_ev = 0;

		if (argc >= 3 && strcmp(argv[1], "--count") == 0) {
			if (!parse_u32_arg(argv[2], 1000000UL, &max_ev) || max_ev == 0U) {
				fprintf(stderr, "fdo-ctl: invalid --count '%s'\n", argv[2]);
				return -EINVAL;
			}
		} else if (argc != 1) {
			usage(prog);
			return -EINVAL;
		}
		return run_watch(nl, max_ev);
	}

	if (strcmp(cmd, "engage") == 0 && argc >= 2) {
		uint8_t fam = FDO_FAM_V4 | FDO_FAM_V6;

		if (!parse_u32_arg(argv[1], 0xffUL, &tmp)) {
			fprintf(stderr, "fdo-ctl: invalid port_id '%s' (expected 0..255)\n", argv[1]);
			return -EINVAL;
		}
		if (argc >= 3) {
			if (strcmp(argv[2], "v4") == 0)
				fam = FDO_FAM_V4;
			else if (strcmp(argv[2], "v6") == 0)
				fam = FDO_FAM_V6;
			else if (strcmp(argv[2], "both") != 0) {
				usage(prog);
				return -EINVAL;
			}
		}
		return send_cmd(nl, FDO_CMD_ENGAGE, NLM_F_ACK, true, (uint8_t)tmp, true, fam);
	}

	if (strcmp(cmd, "disengage") == 0 && argc >= 2) {
		if (!parse_u32_arg(argv[1], 0xffUL, &tmp)) {
			fprintf(stderr, "fdo-ctl: invalid port_id '%s' (expected 0..255)\n", argv[1]);
			return -EINVAL;
		}
		return send_cmd(nl, FDO_CMD_DISENGAGE, NLM_F_ACK, true, (uint8_t)tmp, false, 0);
	}

	usage(prog);
	return -EINVAL;
}

int main(int argc, char **argv)
{
	struct mnl_socket *nl;
	struct fdo_resolve_ctx rctx;
	int argi = 1;
	int rc;

	while (argi < argc && strcmp(argv[argi], "--json") == 0) {
		g_json = true;
		argi++;
	}

	if (argi >= argc || strcmp(argv[argi], "-h") == 0 ||
	    strcmp(argv[argi], "--help") == 0) {
		usage(argv[0]);
		return argi >= argc ? 2 : 0;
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

	rc = fdo_resolve_family(nl, &rctx);
	if (rc < 0) {
		fprintf(stderr, "fdo-ctl: GENL family '%s' not found (%s)\n",
			FDO_GENL_NAME, strerror(-rc));
		mnl_socket_close(nl);
		return 1;
	}
	g_family_id = rctx.family_id;
	g_events_mcgrp_id = rctx.events_mcgrp_id;

	rc = dispatch_cmd(nl, argv[0], argc - argi, &argv[argi]);
	if (rc < 0)
		fprintf(stderr, "fdo-ctl: command '%s' failed: %s\n",
			argv[argi], strerror(-rc));

	mnl_socket_close(nl);
	if (rc == -EINVAL)
		return 2;
	return rc < 0 ? 1 : 0;
}
