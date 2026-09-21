# SPDX-License-Identifier: BSD-3-Clause

CC ?= cc
PKGCONF ?= pkg-config
MODEL ?= flow

VALID_MODELS := dt rf mlp svm xgb flow
ifeq ($(filter $(MODEL),$(VALID_MODELS)),)
$(error MODEL must be one of: $(VALID_MODELS))
endif

MODEL_DEFINE_dt := MODEL_DT
MODEL_DEFINE_rf := MODEL_RF
MODEL_DEFINE_mlp := MODEL_MLP
MODEL_DEFINE_svm := MODEL_SVM
MODEL_DEFINE_xgb := MODEL_XGB
MODEL_DEFINE_flow := MODEL_FLOW
MODEL_DEFINE := $(MODEL_DEFINE_$(MODEL))

APP := l2fwd-native-$(MODEL)
OBJECTS := main.$(MODEL).o native_ids.$(MODEL).o

ifeq ($(shell $(PKGCONF) --exists libdpdk && echo yes),)
$(error no installation of DPDK found)
endif

CFLAGS += -O3 -Wall -Wextra -D$(MODEL_DEFINE) \
	$(shell $(PKGCONF) --cflags libdpdk)
LDLIBS += $(shell $(PKGCONF) --libs libdpdk)

.PHONY: all clean
all: $(APP)

$(APP): $(OBJECTS)
	$(CC) $(CFLAGS) $(LDFLAGS) -O2 -o $@ $^ $(LDLIBS)

main.$(MODEL).o: main.c native_ids.h
	$(CC) $(CFLAGS) -c -o $@ main.c

native_ids.$(MODEL).o: native_ids.c native_ids.h
	$(CC) $(CFLAGS) -c -o $@ native_ids.c

clean:
	rm -f l2fwd-native-* *.o
