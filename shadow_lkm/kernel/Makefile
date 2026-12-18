# shadow_lkm - read/execute separated shadow pages, standard LKM.
# Build against the same GKI DDK image that builds kernelsu.ko / susfs_guard_lkm.ko:
#   make -C $KDIR M=$PWD ARCH=arm64 CC=clang LLVM=1 LLVM_IAS=1 modules

obj-m += shadow_lkm.o

shadow_lkm-objs := shadow_main.o shadow_pgtable.o shadow_fault.o shadow_gup.o \
                   shadow_bp.o shadow_stub.o symbol_resolver.o shadow_watch.o \
                   shadow_mm.o shadow_sig.o

# kallrecon: kernel symbol reconstruction used by the CFI-safe resolver.
# Reuse SUSFS's device-proven copy verbatim.
shadow_lkm-objs += kallrecon/lib/core.o kallrecon/lib/access.o kallrecon/lib/discover.o \
                   kallrecon/lib/symbol.o kallrecon/lib/slide.o kallrecon/lib/fastboot.o \
                   kallrecon/lib/hint.o kallrecon/lib/variant.o kallrecon/lib/anchor.o

# HooKern inline engine (PAC-safe stub form), reused from the SUSFS LKM.
shadow_lkm-objs += HooKern/hk.o HooKern/hk_ksym.o HooKern/hk_patch.o \
                   HooKern/hk_flush.o HooKern/hk_inline.o

ccflags-y += -I$(src)/HooKern -std=gnu11
ccflags-y += -Wno-declaration-after-statement -Wno-unused-function \
             -Wno-unused-variable -Wno-strict-prototypes
# Trim the hook engine to the inline engine only, exactly as the SUSFS LKM.
ccflags-y += -DHK_NO_KPROBE -DHK_NO_KRETPROBE -DHK_NO_PTR -DHK_NO_SIGHOOK \
             -DHK_NO_REDIR -DHK_NO_BINDER -DHK_NO_LSM -DHK_NO_CFI

# HooKern calls resolved function pointers at run time; CFI cannot type-check
# those raw calls.  Keep its objects cfi-free, exactly as the SUSFS LKM does.
CFLAGS_hk.o := -fno-sanitize=cfi
CFLAGS_hk_ksym.o := -fno-sanitize=cfi
CFLAGS_hk_patch.o := -fno-sanitize=cfi
CFLAGS_hk_inline.o := -fno-sanitize=cfi

# shadow_bp.c calls user_{enable,disable}_single_step through kallsyms-resolved
# raw pointers.  On a CFI-enabled GKI kernel those indirect calls trigger
# __cfi_slowpath -> "CFI failure" panic, so keep this object cfi-free.  The BRK
# and step entry points themselves are installed as PAC-safe inline stubs, not
# passed as callbacks to register_user_*_hook().
CFLAGS_shadow_bp.o := -fno-sanitize=cfi
CFLAGS_symbol_resolver.o := -fno-sanitize=cfi

all:
	@if [ -z "$(KDIR)" ] || [ ! -f "$(KDIR)/Makefile" ]; then \
		echo "ERROR: KDIR must point at a prepared GKI DDK build tree"; exit 1; \
	fi
	$(MAKE) -C $(KDIR) M=$(CURDIR) ARCH=arm64 CC=clang LLVM=1 LLVM_IAS=1 modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
