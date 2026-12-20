# SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)
#
# Makefile for the syn-rate-monitor assignment.
#
# The tutorial's common make rules (../common/common.mk) expect two lists:
#   XDP_TARGETS  -> C sources compiled to BPF ELF objects with clang
#   USER_TARGETS -> C sources compiled to normal userspace binaries with gcc
#
# Building produces:
#   xdp_prog_kern.o - BPF object loaded by syn_monitor into the kernel
#   syn_monitor     - userspace loader, map sampler, rate calculator, reporter
#
# `make` from this directory builds both; `make clean` removes them.

# BPF object: xdp_prog_kern.c -> xdp_prog_kern.o (SEC("xdp") function inside).
XDP_TARGETS  := xdp_prog_kern

# Userspace binary: syn_monitor.c -> syn_monitor.
USER_TARGETS := syn_monitor

# Shared tutorial helpers (common_user_bpf_xdp.c, common_params.c, headers).
COMMON_DIR := ../common

# Explicit header dependency: xdp_prog_kern.c includes parsing_helpers.h, so
# changing that header triggers a rebuild of the BPF object.
EXTRA_DEPS := $(COMMON_DIR)/parsing_helpers.h

# Link the common XDP loader/parameter helpers into syn_monitor. They supply
# load_bpf_and_xdp_attach(), do_unload(), check_map_fd_info(), config parsing,
# and the libbpf/libxdp object handling used by syn_monitor.c.
COMMON_OBJS := $(COMMON_DIR)/common_user_bpf_xdp.o

# Pull in the tutorial build rules: compiler/linker flags, libbpf/libxdp
# includes and libraries, BPF target, dependency rules and clean target.
include $(COMMON_DIR)/common.mk
