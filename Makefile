PS5_PAYLOAD_SDK ?=

TARGET  := ps4_ps5_disc_patch_1360.elf
SOURCES := src/ps4_ps5_disc_patch_1360.c
HEADERS := src/ps4_ps5_disc_patch_offsets.h

CFLAGS := -Wall -Wextra -O2

.PHONY: all clean

ifeq ($(PS5_PAYLOAD_SDK),)
$(error PS5_PAYLOAD_SDK is not set — set PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk)
endif

ifneq ($(wildcard $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk),)
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else ifneq ($(wildcard $(PS5_PAYLOAD_SDK)/make/toolchain.mk),)
include $(PS5_PAYLOAD_SDK)/make/toolchain.mk
else
$(error Toolchain not found in $(PS5_PAYLOAD_SDK))
endif

all: $(TARGET)

$(TARGET): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -o $@ $(SOURCES)

clean:
	rm -f $(TARGET)
