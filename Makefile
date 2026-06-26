CROSS_COMPILE ?= arm-none-eabi-
CC      := $(CROSS_COMPILE)gcc
OBJCOPY := $(CROSS_COMPILE)objcopy
OBJDUMP := $(CROSS_COMPILE)objdump
SIZE    := $(CROSS_COMPILE)size

BUILD_DIR := build
OBJ_DIR   := $(BUILD_DIR)/obj
SRC_DIR   := src

FW_VERSION ?= 0x01013718
FW_SPL     ?= 0x0000000f
BL_VERSION ?= 0x00130044
FW_TYPE    ?= 0x0000
HEADER_VERSION ?= 0x00
MEASUREMENT_OPTION ?= 0x01
EXTRA_CPPFLAGS ?=
DIAG_HANG_AFTER_UAPP_INIT ?= 0

C_SOURCES := $(sort $(wildcard $(SRC_DIR)/*.c))
C_OBJECTS := $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(C_SOURCES))
ASM_SOURCES := $(SRC_DIR)/startup_gnu.S $(SRC_DIR)/svc_stubs.S
ASM_OBJECTS := $(patsubst $(SRC_DIR)/%.S,$(OBJ_DIR)/%.o,$(ASM_SOURCES))

ARCH_FLAGS := -mcpu=cortex-a5 -mthumb -mthumb-interwork
CPPFLAGS   := -I$(SRC_DIR) -include $(SRC_DIR)/compiler_compat.h $(EXTRA_CPPFLAGS)
ifeq ($(DIAG_HANG_AFTER_UAPP_INIT),1)
CPPFLAGS += -DDIAG_HANG_AFTER_UAPP_INIT
endif
CFLAGS     := $(ARCH_FLAGS) -std=gnu11 -Os -g3 -ffreestanding \
              -fno-builtin -fdata-sections -ffunction-sections \
              -fno-short-enums \
              -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
              -Wall -Wextra \
              -Wno-attributes -Wno-unused-parameter -Wno-unused-function
ASMCPPFLAGS := -DPSP_SEV_UAPP_FW_VERSION=$(FW_VERSION) \
               -DPSP_SEV_UAPP_FW_SPL=$(FW_SPL) \
               -DPSP_SEV_UAPP_BL_VERSION=$(BL_VERSION) \
               -DPSP_SEV_UAPP_FW_TYPE=$(FW_TYPE) \
               -DPSP_SEV_UAPP_HEADER_VERSION=$(HEADER_VERSION) \
               -DPSP_SEV_UAPP_MEASUREMENT_OPTION=$(MEASUREMENT_OPTION)
LDFLAGS    := -Wl,-T,sev-snp.ld -Wl,-Map,$(BUILD_DIR)/sev-snp.map \
              -Wl,--gc-sections -Wl,--no-enum-size-warning

.PHONY: all objects clean FORCE

all: $(BUILD_DIR)/sev-snp.bin

objects: $(C_OBJECTS)

$(BUILD_DIR)/sev-snp.elf: $(C_OBJECTS) $(ASM_OBJECTS) sev-snp.ld
	$(CC) $(ARCH_FLAGS) -nostartfiles --specs=nosys.specs \
	      $(LDFLAGS) $(C_OBJECTS) $(ASM_OBJECTS) -o $@ -lc -lgcc
	$(SIZE) $@

$(BUILD_DIR)/sev-snp.bin: $(BUILD_DIR)/sev-snp.elf
	$(OBJCOPY) -O binary $< $@

$(OBJ_DIR)/startup_gnu.o: $(SRC_DIR)/startup_gnu.S FORCE
	@mkdir -p $(dir $@)
	$(CC) -mcpu=cortex-a5 -marm -fno-stack-protector $(ASMCPPFLAGS) -c $< -o $@

$(OBJ_DIR)/svc_stubs.o: $(SRC_DIR)/svc_stubs.S
	@mkdir -p $(dir $@)
	$(CC) $(ARCH_FLAGS) -c $< -o $@

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c $(SRC_DIR)/compiler_compat.h
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

clean:
	rm -rf $(OBJ_DIR) $(BUILD_DIR)/sev-snp.elf $(BUILD_DIR)/sev-snp.bin \
	       $(BUILD_DIR)/sev-snp.nm $(BUILD_DIR)/sev-snp.disasm \
	       $(BUILD_DIR)/current_disassembly_fresh.txt

-include $(C_OBJECTS:.o=.d)
