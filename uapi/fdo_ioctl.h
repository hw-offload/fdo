/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Portable /dev/fdo ioctl mirror for FreeBSD (fallback alongside FreeBSD
 * NETLINK_GENERIC family "fdo"). Mirrors uapi/fdo.yaml commands.
 */
#ifndef FDO_UAPI_IOCTL_H
#define FDO_UAPI_IOCTL_H

#include <stdint.h>
#include "fdo_core/fdo_telemetry.h"

#ifdef __FreeBSD__
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif

#define FDO_IOCTL_MAGIC 'F'

struct fdo_ioctl_info {
	char     driver_version[32];
	uint32_t genl_version;
	uint16_t ucode_family;
	uint8_t  ucode_major;
	uint8_t  ucode_minor;
	uint8_t  ucode_tier;
	uint8_t  ucode_source;
	uint8_t  revoke_state;
	uint8_t  reserved0;
	uint64_t capabilities;
	uint32_t num_fman;
	uint32_t num_flows;
	uint32_t max_flows;
	uint32_t unresolved_flows;
	uint64_t policy_epoch;
};

struct fdo_ioctl_muram {
	uint32_t total_bytes;
	uint32_t reserved_bytes;
	uint32_t free_bytes;
	uint32_t largest_free_bytes;
	uint32_t flow_table_bytes;
};

struct fdo_ioctl_port_op {
	uint8_t  port_id;
	uint8_t  family_mask; /* FDO_FAM_V4 | FDO_FAM_V6 */
	uint16_t reserved0;
};

#define FDO_IOC_GET_INFO    _IOR(FDO_IOCTL_MAGIC, 1, struct fdo_ioctl_info)
#define FDO_IOC_GET_MURAM   _IOR(FDO_IOCTL_MAGIC, 2, struct fdo_ioctl_muram)
#define FDO_IOC_ENGAGE      _IOW(FDO_IOCTL_MAGIC, 3, struct fdo_ioctl_port_op)
#define FDO_IOC_DISENGAGE   _IOW(FDO_IOCTL_MAGIC, 4, struct fdo_ioctl_port_op)
#define FDO_IOC_FLUSH_FLOWS _IO(FDO_IOCTL_MAGIC,  5)
#define FDO_IOC_GET_HEALTH  _IOR(FDO_IOCTL_MAGIC, 6, struct fdo_health_snapshot)
#define FDO_IOC_GET_HW_PORT _IOWR(FDO_IOCTL_MAGIC, 7, struct fdo_hw_port_telemetry)
#define FDO_IOC_GET_QOS     _IOWR(FDO_IOCTL_MAGIC, 8, struct fdo_qos_telemetry)
#define FDO_IOC_GET_QBMAN   _IOWR(FDO_IOCTL_MAGIC, 9, struct fdo_qbman_telemetry)
#define FDO_IOC_FLUSH_SAS   _IO(FDO_IOCTL_MAGIC, 10)

#endif /* FDO_UAPI_IOCTL_H */
