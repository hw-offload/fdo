/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Redirect the 21 kernel-shimmed fman_pcd_* symbols to internal fdo_pcd_impl_*
 * names inside fdo.ko so fdo.ko:
 *   1. Never collides with fman_pcd_shim.c's exported symbols in fsl_dpaa_fman.
 *   2. Calls its own out-of-tree PCD runtime directly with zero kernel imports.
 */
#ifndef FDO_KMOD_PCD_LOCAL_H
#define FDO_KMOD_PCD_LOCAL_H

#define fman_pcd_plcr_install           fdo_pcd_impl_plcr_install
#define fman_pcd_plcr_destroy           fdo_pcd_impl_plcr_destroy
#define fman_pcd_plcr_read_counters     fdo_pcd_impl_plcr_read_counters
#define fman_pcd_plcr_update_next_nia   fdo_pcd_impl_plcr_update_next_nia
#define fman_pcd_plcr_read_nias         fdo_pcd_impl_plcr_read_nias
#define fman_pcd_dscp_map_set           fdo_pcd_impl_dscp_map_set
#define fman_pcd_dscp_map_clear_all     fdo_pcd_impl_dscp_map_clear_all
#define fman_pcd_fe_engage              fdo_pcd_impl_fe_engage
#define fman_pcd_fe_ehash_keysize       fdo_pcd_impl_fe_ehash_keysize
#define fman_pcd_fe_flow_add            fdo_pcd_impl_fe_flow_add
#define fman_pcd_fe_flow_del_owner      fdo_pcd_impl_fe_flow_del_owner
#define fman_pcd_cc_static_install      fdo_pcd_impl_cc_static_install
#define fman_pcd_cc_static_get_base     fdo_pcd_impl_cc_static_get_base
#define fman_pcd_cc_static_destroy      fdo_pcd_impl_cc_static_destroy
#define fman_pcd_port_ensure_params_page fdo_pcd_impl_port_ensure_params_page
#define fman_pcd_kg_port_attach_oh_cc   fdo_pcd_impl_kg_port_attach_oh_cc
#define fman_pcd_kg_port_detach_oh_cc   fdo_pcd_impl_kg_port_detach_oh_cc
#define fman_pcd_kg_port_attach_cc      fdo_pcd_impl_kg_port_attach_cc
#define fman_pcd_kg_port_detach_cc      fdo_pcd_impl_kg_port_detach_cc
#define fman_pcd_hm_install             fdo_pcd_impl_hm_install
#define fman_pcd_hm_destroy             fdo_pcd_impl_hm_destroy

#endif /* FDO_KMOD_PCD_LOCAL_H */
