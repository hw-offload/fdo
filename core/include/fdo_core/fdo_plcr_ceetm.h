/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_PLCR_CEETM_H
#define FDO_CORE_PLCR_CEETM_H

#include "fdo_types.h"
#include "fdo_hal.h"

/* Separate 16 KiB PRAM (256 x 64 B profiles; does not draw from 384 KiB MURAM) */
#define FDO_FMPL_MAX_PROFILES      256U
#define FDO_FMPL_BASE_OFF          0x000C0000U

/* General Configuration Register (FMPL_GCR) */
#define FDO_FMPL_GCR_OFF           (FDO_FMPL_BASE_OFF + 0x000U)
#define FDO_FMPL_GCR_EN            0x80000000U /* Policer master enable */
#define FDO_FMPL_GCR_STEN          0x40000000U /* Global colour stats enable (0xC0500002 with DEFNIA) */

/* Profile Action Register (FMPL_PAR) — indirect 16-word profile-window handshake */
#define FDO_FMPL_PAR_OFF           (FDO_FMPL_BASE_OFF + 0x08CU)
#define FDO_FMPL_PAR_GO            0x80000000U
#define FDO_FMPL_PAR_R             0x40000000U /* Read (clear = write) */
#define FDO_FMPL_PAR_PNUM_SHIFT    16U
#define FDO_FMPL_PAR_PWSEL_MASK    0x0000FFFFU /* All 16 profile words */
#define FDO_FMPL_PAR_PWSEL_PEMODE  0x00008000U /* Word 0: mode */
#define FDO_FMPL_PAR_PWSEL_PEGNIA  0x00004000U /* Word 1: green NIA */
#define FDO_FMPL_PAR_PWSEL_PEYNIA  0x00002000U /* Word 2: yellow NIA */
#define FDO_FMPL_PAR_PWSEL_PEGPC   0x00000010U /* Word 11: green pkt cnt */
#define FDO_FMPL_PAR_PWSEL_PEYPC   0x00000008U /* Word 12: yellow pkt cnt */
#define FDO_FMPL_PAR_PWSEL_PERPC   0x00000004U /* Word 13: red pkt cnt */
#define FDO_FMPL_PAR_POLL_COUNT    1000U

/* 16-word shared Profile Entry staging window (relative to FMan CCSR base) */
#define FDO_FMPL_PE_PEMODE_OFF     (FDO_FMPL_BASE_OFF + 0x090U)
#define FDO_FMPL_PE_PEGNIA_OFF     (FDO_FMPL_BASE_OFF + 0x094U)
#define FDO_FMPL_PE_PEYNIA_OFF     (FDO_FMPL_BASE_OFF + 0x098U)
#define FDO_FMPL_PE_PERNIA_OFF     (FDO_FMPL_BASE_OFF + 0x09CU)
#define FDO_FMPL_PE_PECIR_OFF      (FDO_FMPL_BASE_OFF + 0x0A0U)
#define FDO_FMPL_PE_PECBS_OFF      (FDO_FMPL_BASE_OFF + 0x0A4U)
#define FDO_FMPL_PE_PEPIR_EIR_OFF  (FDO_FMPL_BASE_OFF + 0x0A8U)
#define FDO_FMPL_PE_PEPBS_EBS_OFF  (FDO_FMPL_BASE_OFF + 0x0ACU)
#define FDO_FMPL_PE_PELTS_OFF      (FDO_FMPL_BASE_OFF + 0x0B0U)
#define FDO_FMPL_PE_PECTS_OFF      (FDO_FMPL_BASE_OFF + 0x0B4U)
#define FDO_FMPL_PE_PEPTS_ETS_OFF  (FDO_FMPL_BASE_OFF + 0x0B8U)
#define FDO_FMPL_PE_PEGPC_OFF      (FDO_FMPL_BASE_OFF + 0x0BCU)
#define FDO_FMPL_PE_PEYPC_OFF      (FDO_FMPL_BASE_OFF + 0x0C0U)
#define FDO_FMPL_PE_PERPC_OFF      (FDO_FMPL_BASE_OFF + 0x0C4U)
#define FDO_FMPL_PE_PERYPC_OFF     (FDO_FMPL_BASE_OFF + 0x0C8U)
#define FDO_FMPL_PE_PERRPC_OFF     (FDO_FMPL_BASE_OFF + 0x0CCU)

/* Per-port relative->absolute profile-mapping window (fmpl_pmr[0..62]) */
#define FDO_FMPL_PMR_BASE_OFF      (FDO_FMPL_BASE_OFF + 0x204U)
#define FDO_FMPL_PMR_V             0x80000000U
#define FDO_FMPL_PMR_BRN_SHIFT     16U

/* FMPL_PEMODE bitfields (RM §8.7) */
#define FDO_FMPL_PEMODE_PI          0x80000000U /* Profile initialised */
#define FDO_FMPL_PEMODE_CBLND       0x40000000U /* Colour-blind */
#define FDO_FMPL_PEMODE_ALG_RFC2698 0x10000000U /* MODE[ALG] = 01 */
#define FDO_FMPL_PEMODE_ALG_RFC4115 0x20000000U /* MODE[ALG] = 10 */
#define FDO_FMPL_PEMODE_PKT         0x00800000U /* Packet mode (clear = byte) */
#define FDO_FMPL_PEMODE_FLS_L2      0x00003000U /* Frame-length selection = L2 */
#define FDO_FMPL_PEMODE_FPP_SHIFT   16U

/* Policer Next-Invoked-Action (NIA) encodings */
#define FDO_FMPL_NIA_VALID          0x80000000U
#define FDO_FMPL_NIA_ENQUEUE        0x80500002U /* VALID | BMI | ENQ_FRAME */
#define FDO_FMPL_NIA_DISCARD        0x805000C1U /* VALID | BMI | DISCARD */

/* Rate math constants (mainline FMan TSU = 1 usec / 256 -> 39 tenth-ns) */
#define FDO_FMPL_TSU_TENTH_NANO     39ULL
#define FDO_FMPL_BYTE_DIV           80000000000ULL
#define FDO_FMPL_PKT_DIV            10000000000ULL
#define FDO_FMPL_MAX_BPS            100000000000ULL
#define FDO_FMPL_MAX_PKT_RATE       14880952ULL
#define FDO_FMPL_MAX_PKT_BURST      2048U

enum fdo_plcr_alg {
	FDO_PLCR_ALG_PASS_THROUGH = 0,
	FDO_PLCR_ALG_RFC2698      = 1,
	FDO_PLCR_ALG_RFC4115      = 2,
};

struct fdo_plcr_profile {
	uint16_t          profile_id;
	enum fdo_plcr_alg alg;
	bool              packet_mode; /* true = pps, false = bps */
	uint64_t          cir;
	uint64_t          pir;
	uint32_t          cbs;
	uint32_t          pbs;
};

/* Neutral hardware profile spec matching struct fman_pcd_plcr_hw_profile */
struct fdo_plcr_hw_spec {
	uint64_t cir_rate;    /* bps (byte mode) or pps (pkt_mode) */
	uint64_t pir_rate;    /* bps (byte mode) or pps (pkt_mode) */
	uint32_t cbs;         /* bytes (byte mode) or packets (pkt_mode) */
	uint32_t pbs;         /* bytes (byte mode) or packets (pkt_mode) */
	uint32_t next_nia;    /* 0 -> FDO_FMPL_NIA_ENQUEUE; else 24-bit NIA */
	bool     trtcm;
	bool     color_aware;
	bool     drop_yellow;
	bool     pkt_mode;
	bool     no_pmr;      /* true -> skip per-port FMPL_PMR mapping */
};

/* 16-word staged FMPL profile entry image in register order */
struct fdo_plcr_profile_regs {
	uint32_t pemode;
	uint32_t pegnia;
	uint32_t peynia;
	uint32_t pernia;
	uint32_t pecir;
	uint32_t pecbs;
	uint32_t pepir_eir;
	uint32_t pepbs_ebs;
	uint32_t pelts;
	uint32_t pects;
	uint32_t pepts_ets;
	uint32_t pegpc;
	uint32_t peypc;
	uint32_t perpc;
	uint32_t perypc;
	uint32_t perrpc;
};

FDO_STATIC_ASSERT(sizeof(struct fdo_plcr_profile_regs) == 64U, plcr_regs_64b);

/* Legacy / global helpers */
int fdo_plcr_enable_global(const struct fdo_hal_ops *hal);
int fdo_plcr_validate_profile(const struct fdo_plcr_profile *p);

/* Full silicon FMPL programming & readback engine */
uint32_t fdo_plcr_calc_fpp(uint32_t fpp_shift);
void fdo_plcr_calc_rates(uint64_t cir_rate, uint64_t pir_rate,
			 uint32_t cbs, uint32_t pbs, bool pkt_mode,
			 uint32_t *cir_out, uint32_t *cbs_out,
			 uint32_t *pir_out, uint32_t *pbs_out,
			 uint32_t *fpp_out);
int  fdo_plcr_validate_hw_spec(uint8_t port_id, const struct fdo_plcr_hw_spec *spec);
void fdo_plcr_build_profile_regs(const struct fdo_plcr_hw_spec *spec,
				 struct fdo_plcr_profile_regs *out);

int  fdo_plcr_hw_install(const struct fdo_hal_ops *hal, uint8_t port_id,
			 uint8_t profile_id, const struct fdo_plcr_hw_spec *spec);
int  fdo_plcr_hw_destroy(const struct fdo_hal_ops *hal, uint8_t port_id,
			 uint8_t profile_id, bool has_pmr);
int  fdo_plcr_hw_update_next_nia(const struct fdo_hal_ops *hal, uint8_t profile_id,
				 uint32_t next_nia, bool drop_yellow);
int  fdo_plcr_hw_read_nias(const struct fdo_hal_ops *hal, uint8_t profile_id,
			   uint32_t *pegnia, uint32_t *peynia);
int  fdo_plcr_hw_read_counters(const struct fdo_hal_ops *hal, uint8_t profile_id,
			       uint32_t *green, uint32_t *yellow, uint32_t *red);

#endif /* FDO_CORE_PLCR_CEETM_H */
