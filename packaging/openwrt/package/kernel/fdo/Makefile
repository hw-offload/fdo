# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=fdo
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define KernelPackage/fdo
  SECTION:=kernel
  CATEGORY:=Kernel modules
  SUBMENU:=Network Support
  TITLE:=FMan DPAA1 Hardware Offload (FDO)
  DEPENDS:=@TARGET_layerscape_armv8_64b +kmod-nf-flow
  FILES:=$(PKG_BUILD_DIR)/linux/kmod/fdo.ko
  AUTOLOAD:=$(call AutoProbe,fdo)
endef

define Package/fdo-ctl
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Pure-C99 Generic Netlink CLI for FDO (zero Python deps)
  DEPENDS:=+libmnl
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/linux/kmod" CONFIG_NET_FDO=m modules
	$(MAKE) -C "$(PKG_BUILD_DIR)/tools/fdo-ctl" \
		CC="$(TARGET_CC)" CFLAGS="$(TARGET_CFLAGS)" LDFLAGS="$(TARGET_LDFLAGS)"
endef

define Package/fdo-ctl/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/tools/fdo-ctl/fdo-ctl $(1)/usr/sbin/fdo-ctl
	$(INSTALL_BIN) ./files/95-fdo.hotplug $(1)/etc/hotplug.d/iface/95-fdo
endef

$(eval $(call KernelPackage,fdo))
$(eval $(call BuildPackage,fdo-ctl))
