# SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)

XDP_TARGETS  := xdp_prog_kern
USER_TARGETS := syn_monitor

COMMON_DIR := ../common

EXTRA_DEPS := $(COMMON_DIR)/parsing_helpers.h
COMMON_OBJS := $(COMMON_DIR)/common_user_bpf_xdp.o

include $(COMMON_DIR)/common.mk
