// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt
#include <linux/cleanup.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/sizes.h>
#include "cdev.h"
#include "lib.h"

/*
 * Global upper bounds of the accounting system. Every resource context
 * (one per accounting key, i.e. per cgroup) claims up to these limits from
 * the global pool. They are snapshot at module init; adjust them via the
 * kernel command line (bus1.max_objects=, bus1.max_bytes=) to shrink the
 * limits for testing. Runtime writes to the sysfs parameters have no
 * effect on an already-created accounting system.
 */
static unsigned long b1_max_objects = SZ_1M;
static unsigned long b1_max_bytes = SZ_1G;
module_param_named(max_objects, b1_max_objects, ulong, 0444);
MODULE_PARM_DESC(max_objects, "maximum pinned objects per resource context (default 1M)");
module_param_named(max_bytes, b1_max_bytes, ulong, 0444);
MODULE_PARM_DESC(max_bytes, "maximum pinned message bytes per resource context (default 1GiB)");

static struct b1_cdev *b1_main_cdev;

static int __init b1_main_init(void)
{
	struct b1_acct *acct __free(b1_acct_unref) = NULL;
	const b1_acct_value_t maxima[] = {
		[B1_ACCT_SLOT_OBJECTS] = b1_max_objects,
		[B1_ACCT_SLOT_BYTES] = b1_max_bytes,
	};

	acct = b1_acct_new(&maxima);
	if (IS_ERR(acct))
		return PTR_ERR(acct);

	b1_main_cdev = b1_cdev_new(acct);
	if (IS_ERR(b1_main_cdev))
		return PTR_ERR(b1_main_cdev);

	return 0;
}

static void __exit b1_main_deinit(void)
{
	if (!IS_ERR_OR_NULL(b1_main_cdev))
		b1_main_cdev = b1_cdev_free(b1_main_cdev);
}

module_init(b1_main_init);
module_exit(b1_main_deinit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Capability-based IPC");
