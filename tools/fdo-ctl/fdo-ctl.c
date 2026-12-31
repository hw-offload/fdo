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

static int resolve_family_cb(const struct nlmsghdr *nlh, void *data)
{
	struct nlattr *attr;
	struct genlmsghdr *genl = mnl_nlmsg_get_payload(nlh);
	uint16_t *fam = data;

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		if (mnl_attr_get_type(attr) == CTRL_ATTR_FAMILY_ID)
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
			ver = mnl_attr_get_str(attr);
			break;
		case FDO_INFO_ATTR_GENL_VERSION:
			genl_ver = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_UCODE_FAMILY:
			ufam = mnl_attr_get_u16(attr);
			break;
		case FDO_INFO_ATTR_UCODE_MAJOR:
			umaj = mnl_attr_get_u8(attr);
			break;
		case FDO_INFO_ATTR_UCODE_MINOR:
			umin = mnl_attr_get_u8(attr);
			break;
		case FDO_INFO_ATTR_UCODE_PATCH:
			upatch = mnl_attr_get_u16(attr);
			break;
		case FDO_INFO_ATTR_CAPABILITIES:
			caps = mnl_attr_get_u64(attr);
			break;
		case FDO_INFO_ATTR_NUM_FMAN:
			nfman = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_NUM_FLOWS:
			nflows = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_MAX_FLOWS:
			mflows = mnl_attr_get_u32(attr);
			break;
		case FDO_INFO_ATTR_POLICY_EPOCH:
			epoch = mnl_attr_get_u64(attr);
			break;
		case FDO_INFO_ATTR_REVOKE_STATE:
			rstate = mnl_attr_get_u8(attr);
			break;
		case FDO_INFO_ATTR_UNRESOLVED_FLOWS:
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
			total = mnl_attr_get_u32(attr);
			break;
		case FDO_MURAM_ATTR_FREE_BYTES:
			free_b = mnl_attr_get_u32(attr);
			break;
		case FDO_MURAM_ATTR_FLOW_TABLE_BYTES:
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

static int parse_flow_nest(const struct nlattr *nest)
{
	struct nlattr *attr;
	uint64_t id = 0, pkts = 0, bytes = 0;
	uint32_t iif = 0, oif = 0, hw_id = 0;
	uint16_t l3 = 0, sport = 0, dport = 0;
	uint8_t l4 = 0, offloaded = 0, port_id = 0, nat_flags = 0;
	char src_s[INET6_ADDRSTRLEN] = "-";
	char dst_s[INET6_ADDRSTRLEN] = "-";
	const void *src_raw = NULL, *dst_raw = NULL;
	size_t src_len = 0, dst_len = 0;

	mnl_attr_for_each_nested(attr, nest) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_FLOW_ATTR_ID:
			id = mnl_attr_get_u64(attr);
			break;
		case FDO_FLOW_ATTR_L3_PROTO:
			l3 = mnl_attr_get_u16(attr);
			break;
		case FDO_FLOW_ATTR_L4_PROTO:
			l4 = mnl_attr_get_u8(attr);
			break;
		case FDO_FLOW_ATTR_SRC_IP:
			src_raw = mnl_attr_get_payload(attr);
			src_len = mnl_attr_get_payload_len(attr);
			break;
		case FDO_FLOW_ATTR_DST_IP:
			dst_raw = mnl_attr_get_payload(attr);
			dst_len = mnl_attr_get_payload_len(attr);
			break;
		case FDO_FLOW_ATTR_SPORT:
			sport = ntohs(mnl_attr_get_u16(attr));
			break;
		case FDO_FLOW_ATTR_DPORT:
			dport = ntohs(mnl_attr_get_u16(attr));
			break;
		case FDO_FLOW_ATTR_IIF:
			iif = mnl_attr_get_u32(attr);
			break;
		case FDO_FLOW_ATTR_OIF:
			oif = mnl_attr_get_u32(attr);
			break;
		case FDO_FLOW_ATTR_PACKETS:
			pkts = mnl_attr_get_u64(attr);
			break;
		case FDO_FLOW_ATTR_BYTES:
			bytes = mnl_attr_get_u64(attr);
			break;
		case FDO_FLOW_ATTR_HW_FLOW_ID:
			hw_id = mnl_attr_get_u32(attr);
			break;
		case FDO_FLOW_ATTR_OFFLOADED:
			offloaded = mnl_attr_get_u8(attr);
			break;
		case FDO_FLOW_ATTR_PORT_ID:
			port_id = mnl_attr_get_u8(attr);
			break;
		case FDO_FLOW_ATTR_NAT_FLAGS:
			nat_flags = mnl_attr_get_u8(attr);
			break;
		default:
			break;
		}
	}

	if (src_raw)
		fmt_ip(src_raw, src_len, l3, src_s, sizeof(src_s));
	if (dst_raw)
		fmt_ip(dst_raw, dst_len, l3, dst_s, sizeof(dst_s));

	printf("id=0x%" PRIx64 " hw=%u off=%u port=0x%02x l3=0x%04x l4=%u "
	       "%s:%u -> %s:%u iif=%u oif=%u pkts=%" PRIu64 " bytes=%" PRIu64 " nat=0x%x\n",
	       id, hw_id, offloaded, port_id, l3, l4,
	       src_s, sport, dst_s, dport, iif, oif, pkts, bytes, nat_flags);
	return MNL_CB_OK;
}

static int parse_port_stats_msg(const struct nlmsghdr *nlh)
{
	struct nlattr *attr;
	struct genlmsghdr *genl = mnl_nlmsg_get_payload(nlh);
	const char *ifname = "?";
	uint32_t ifindex = 0;
	uint64_t hw_rx_p = 0, hw_rx_b = 0, hw_tx_p = 0, hw_tx_b = 0;
	uint64_t cpu_rx_p = 0, cpu_rx_b = 0, cpu_tx_p = 0, cpu_tx_b = 0;

	mnl_attr_for_each(attr, nlh, sizeof(*genl)) {
		switch (mnl_attr_get_type(attr)) {
		case FDO_PORT_STATS_ATTR_IFINDEX:
			ifindex = mnl_attr_get_u32(attr);
			break;
		case FDO_PORT_STATS_ATTR_IFNAME:
			ifname = mnl_attr_get_str(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_RX_PACKETS:
			hw_rx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_RX_BYTES:
			hw_rx_b = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_TX_PACKETS:
			hw_tx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_HW_TX_BYTES:
			hw_tx_b = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_RX_PACKETS:
			cpu_rx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_RX_BYTES:
			cpu_rx_b = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_TX_PACKETS:
			cpu_tx_p = mnl_attr_get_u64(attr);
			break;
		case FDO_PORT_STATS_ATTR_CPU_TX_BYTES:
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

static int reply_cb(const struct nlmsghdr *nlh, void *data)
{
	struct nlattr *attr;
	struct genlmsghdr *genl = mnl_nlmsg_get_payload(nlh);
	(void)data;

	if (genl->cmd == FDO_CMD_GET_PORT_STATS)
		return parse_port_stats_msg(nlh);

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
		"  flows                         Dump all hardware-offloaded flows\n"
		"  port-stats                    Dump per-interface HW vs CPU traffic split\n"
		"  engage <port_id> [v4|v6|both] Engage FMan HW port (hex or decimal)\n"
		"  disengage <port_id>           Disengage FMan HW port back to S0\n"
		"  flush-flows                   Flush all hardware-offloaded flows\n",
		prog);
}

int main(int argc, char **argv)
{
	struct mnl_socket *nl;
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
	} else if (strcmp(argv[1], "flows") == 0 || strcmp(argv[1], "dump-flows") == 0) {
		rc = send_cmd(nl, FDO_CMD_DUMP_FLOWS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "port-stats") == 0) {
		rc = send_cmd(nl, FDO_CMD_GET_PORT_STATS, NLM_F_DUMP, false, 0, false, 0);
	} else if (strcmp(argv[1], "flush-flows") == 0) {
		rc = send_cmd(nl, FDO_CMD_FLUSH_FLOWS, NLM_F_ACK, false, 0, false, 0);
	} else if (strcmp(argv[1], "engage") == 0 && argc >= 3) {
		unsigned long pid = strtoul(argv[2], NULL, 0);
		uint8_t fam = FDO_FAM_V4 | FDO_FAM_V6;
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
		rc = send_cmd(nl, FDO_CMD_ENGAGE, NLM_F_ACK, true, (uint8_t)pid,
			      true, fam);
	} else if (strcmp(argv[1], "disengage") == 0 && argc >= 3) {
		unsigned long pid = strtoul(argv[2], NULL, 0);
		rc = send_cmd(nl, FDO_CMD_DISENGAGE, NLM_F_ACK, true, (uint8_t)pid,
			      false, 0);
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
