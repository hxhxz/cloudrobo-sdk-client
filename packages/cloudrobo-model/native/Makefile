CC ?= gcc
AR ?= ar
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -Iinclude
LDFLAGS ?=
STATIC_FLAGS ?=

BUILD_DIR := build

.PHONY: all static clean

all: $(BUILD_DIR)/libdeviceid.a $(BUILD_DIR)/collect_deviceid $(BUILD_DIR)/deviceid-helper

static: STATIC_FLAGS := -static
static: all

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/deviceid.o: src/deviceid.c include/deviceid.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c src/deviceid.c -o $@

$(BUILD_DIR)/libdeviceid.a: $(BUILD_DIR)/deviceid.o
	$(AR) rcs $@ $<

$(BUILD_DIR)/collect_deviceid: src/collect_deviceid_main.c $(BUILD_DIR)/libdeviceid.a
	$(CC) $(CFLAGS) $(STATIC_FLAGS) src/collect_deviceid_main.c $(BUILD_DIR)/libdeviceid.a -o $@ $(LDFLAGS)

$(BUILD_DIR)/deviceid-helper: src/deviceid_helper_main.c $(BUILD_DIR)/libdeviceid.a
	$(CC) $(CFLAGS) $(STATIC_FLAGS) src/deviceid_helper_main.c $(BUILD_DIR)/libdeviceid.a -o $@ $(LDFLAGS)

clean:
	rm -rf $(BUILD_DIR)
