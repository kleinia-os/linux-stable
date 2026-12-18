# SPDX-License-Identifier: GPL-2.0

ifdef CONFIG_CC_IS_CLANG
bus1_bindgen_c_flags = $(c_flags)
else
# bindgen parses the C headers with libclang, which rejects the GCC-only
# options that $(c_flags) carries for kernel builds: code-generation,
# hardening and diagnostic switches that only GCC implements. Filter them
# out, target the x86_64 Linux GNU triple and silence every remaining
# warning, because GCC's flag set is not meant for the clang front end. A
# newer GCC that adds another such option makes bindgen fail with
# "unknown argument"; that option then belongs in this list too.
bus1_bindgen_skip_c_flags := -mno-fp-ret-in-387 -mpreferred-stack-boundary=% \
	-mskip-rax-setup -mgeneral-regs-only -msign-return-address=% \
	-mindirect-branch=thunk-extern -mindirect-branch-register \
	-mfunction-return=thunk-extern -mrecord-mcount -mabi=lp64 \
	-mindirect-branch-cs-prefix -mstack-protector-guard% -mtraceback=no \
	-mno-pointers-to-nested-functions -mno-string \
	-mno-strict-align -mstrict-align -mdirect-extern-access \
	-mexplicit-relocs -mno-check-zero-division \
	-fconserve-stack -falign-jumps=% -falign-loops=% \
	-femit-struct-debug-baseonly -fno-ipa-cp-clone -fno-ipa-sra \
	-fno-partial-inlining -fplugin-arg-arm_ssp_per_task_plugin-% \
	-fno-reorder-blocks -fno-allow-store-data-races -fasan-shadow-offset=% \
	-fzero-call-used-regs=% -fno-stack-clash-protection \
	-fno-inline-functions-called-once -fsanitize=bounds-strict \
	-fstrict-flex-arrays=% -fmin-function-alignment=% \
	-fzero-init-padding-bits=% -mno-fdpic \
	-fdiagnostics-show-context -fdiagnostics-show-context=% \
	--param=% --param asan-% -fno-isolate-erroneous-paths-dereference

bus1_bindgen_c_flags = $(filter-out $(bus1_bindgen_skip_c_flags), $(c_flags)) \
	-w --target=x86_64-linux-gnu
endif

      cmd_bindgen = \
	$(BINDGEN) $< -o $@ \
		$(addprefix --allowlist-file=,$^) \
		--ctypes-prefix kernel::ffi \
		--no-debug '.*' \
		--no-layout-tests \
		--rust-target 1.68 \
		--use-core \
		-- \
		$(bus1_bindgen_c_flags) \
		-D__BINDGEN__ \
		-DMODULE \
		-fno-builtin

$(obj)/capi.rs: $(src)/lib.h $(srctree)/include/uapi/linux/bus1.h
	$(call cmd,bindgen)

$(obj)/lib.o: $(obj)/capi.rs
$(obj)/lib.o: export BUS1_CAPI_PATH=$(abspath $(obj)/capi.rs)

bus1-y :=		\
	cdev.o			\
	lib.o			\
	main.o

obj-$(CONFIG_BUS1) += bus1.o
