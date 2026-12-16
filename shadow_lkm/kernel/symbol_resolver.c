// SPDX-License-Identifier: GPL-2.0-only
/*
 * Lightweight kallsyms resolver via a one-shot kprobe. On 5.10
 * kallsyms_lookup_name is not exported, but its address can be recovered by
 * registering a kprobe on a known symbol and reading the trampoline, or more
 * simply: kallsyms_on_each_symbol IS exported on this kernel.  We use the
 * on_each_symbol path, with a kprobe bootstrap as fallback.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/string.h>
#include <linux/kprobes.h>

#include "shadow.h"

struct sym_find {
    const char *name;
    unsigned long addr;
};

static int sym_cb(void *data, const char *name, struct module *mod,
                  unsigned long addr)
{
    struct sym_find *f = data;

    if (strcmp(name, f->name) == 0) {
        f->addr = addr;
        return 1;
    }
    return 0;
}

/* kallsyms_on_each_symbol is GPL-exported on GKI 5.10. */
unsigned long shadow_lookup_symbol(const char *name)
{
    struct sym_find f = { .name = name, .addr = 0 };

    if (!name || !name[0])
        return 0;
    kallsyms_on_each_symbol(sym_cb, &f);
    return f.addr;
}

/* Plain wrapper: kernel addresses only. */
unsigned long shadow_hk_resolve(const char *name)
{
    unsigned long a = shadow_lookup_symbol(name);

    return (a >= 0xffff000000000000UL) ? a : 0;
}
