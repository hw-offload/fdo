// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kbuild translation unit that compiles the freestanding fdo_core C99 sources
 * into fdo.ko without using ".." paths in Kbuild object targets.
 */
#include "../../core/src/common/fdo_crc64.c"
#include "../../core/src/common/fdo_qef.c"
#include "../../core/src/common/fdo_ucode_detect.c"
#include "../../core/src/common/fdo_muram_budget.c"
#include "../../core/src/common/fdo_keygen.c"
#include "../../core/src/common/fdo_hc_sync.c"
#include "../../core/src/common/fdo_plcr.c"
#include "../../core/src/common/fdo_cc_tree.c"
#include "../../core/src/common/fdo_soft_parser.c"
#include "../../core/src/common/fdo_core_init.c"
#include "../../core/src/common/fdo_telemetry.c"
#include "../../core/src/ucode_210/fdo_210_fe_emit.c"
#include "../../core/src/ucode_210/fdo_210_ehash_tbl.c"
#include "../../core/src/ucode_210/fdo_210_ipsec_oh.c"
#include "../../core/src/ucode_210/fdo_210_mc.c"
#include "../../core/src/ucode_210/fdo_210_backend.c"
#include "../../core/src/ucode_106/fdo_106_rx_assist.c"
#include "../../core/src/ucode_106/fdo_106_cc_acl.c"
#include "../../core/src/ucode_106/fdo_106_hm_cache.c"
#include "../../core/src/ucode_106/fdo_106_backend.c"
