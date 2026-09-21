# Native AF_XDP IDS: the kernel object only redirects frames to AF_XDP;
# all flow extraction and inference run as native C in xdpsock.
MODEL ?= flow
VALID_MODELS := dt rf mlp svm xgb flow

ifeq ($(filter $(MODEL),$(VALID_MODELS)),)
$(error MODEL must be one of: $(VALID_MODELS))
endif

USER_TARGETS := xdpsock
BPF_TARGETS := xdpsock_kern
USER_TARGETS_OBJS := native_ids.o

MODEL_CFLAG_dt := -DMODEL_DT
MODEL_CFLAG_rf := -DMODEL_RF
MODEL_CFLAG_mlp := -DMODEL_MLP
MODEL_CFLAG_svm := -DMODEL_SVM
MODEL_CFLAG_xgb := -DMODEL_XGB
MODEL_CFLAG_flow := -DMODEL_FLOW

CFLAGS += -O3 -g $(MODEL_CFLAG_$(MODEL))
LDLIBS += -lpthread -lm
LIB_DIR := ../afxdp/lib

include $(LIB_DIR)/common.mk

# The model is selected by CFLAGS, so rebuild this object on every invocation.
.PHONY: FORCE
native_ids.o: FORCE
