"""Exercise the Linux multicast intake predicates with stubbed netdev state."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


SOURCE = Path(__file__).resolve().parents[1] / "linux/kmod/fdo_mc.c"


def function(source, name):
    match = re.search(rf"^static \w+ {name}\([^;{{]*\)\n\{{.*?^\}}",
                      source, re.MULTILINE | re.DOTALL)
    if not match:
        raise AssertionError(f"missing {name} in {SOURCE.name}")
    return match.group()


HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
#define U16_MAX UINT16_MAX
#define READ_ONCE(x) (x)
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))

enum { RT_TABLE_DEFAULT = 253, RT6_TABLE_DFLT = 254 };
enum { FDO_MC_IP4, FDO_MC_IP6 };
struct net_device { bool running, oper_up; unsigned int mtu; };
static struct net_device *by_index;
static int init_net;
#define netif_running(d) ((d)->running)
#define netif_oper_up(d) ((d)->oper_up)
#define dev_get_by_index_rcu(net, i) ((void)(net), (void)(i), by_index)
#include "intake.h"

int main(void)
{
	struct net_device dev = { true, true, 1500 };
	u16 mtu;

	assert(fdo_mc_dflt_table(FDO_MC_IP4, RT_TABLE_DEFAULT));
	assert(fdo_mc_dflt_table(FDO_MC_IP6, RT6_TABLE_DFLT));
	assert(!fdo_mc_dflt_table(FDO_MC_IP4, RT6_TABLE_DFLT));
	assert(!fdo_mc_dflt_table(FDO_MC_IP6, RT_TABLE_DEFAULT));

	by_index = &dev;
	assert(!fdo_mc_ifindex_down(1, &mtu) && mtu == 1500);
	/* NETDEV_DOWN arrives before linkwatch updates operstate. */
	dev.running = false;
	assert(fdo_mc_ifindex_down(1, &mtu));
	dev.running = true;
	dev.oper_up = false;
	assert(fdo_mc_ifindex_down(1, &mtu));
	by_index = NULL;
	assert(fdo_mc_ifindex_down(1, &mtu) && mtu == 0);
	return 0;
}
"""


def main():
    source = SOURCE.read_text()
    for name in ("fdo_mc_vif_event", "fdo_mc_mfc_event"):
        assert "fdo_mc_dflt_table(kind," in function(source, name), name
    for name in ("fdo_mc_nd_event", "fdo_mc_sd_event"):
        assert "!fdo_mc_dev_up(dev)" in function(source, name), name

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "intake.h").write_text("\n".join(function(source, name) for name in (
            "fdo_mc_dflt_table", "fdo_mc_dev_up", "fdo_mc_ifindex_down",
        )))
        (root / "test.c").write_text(HARNESS)
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run([*cc, "-std=c99", "-Wall", "-Wextra", "-Werror",
                        "test.c", "-o", "test"], cwd=root, check=True)
        subprocess.run(["./test"], cwd=root, check=True)
    print("PASS: test_mc_intake (IPv4/IPv6 default tables and admin-down ports)")


if __name__ == "__main__":
    main()
