VIA_ENABLE = yes
COMMAND_ENABLE = yes

# RN42/RN43 Bluetooth module on UART1 (QMK driver for the HID reports, rn42_module.c for the module setup)
BLUETOOTH_ENABLE = yes
BLUETOOTH_DRIVER = rn42

# protected_macros.c: write only VIA macros on M0-M8 (M0 is used as password for Layer 7 where the read-only macros are activated).
SRC += null-st110r2.c led.c protected_macros.c pm_crypto.c rn42_module.c

# Vial: vial-qmk's via.c has no via_command_kb() hook, so protected_macros.c wraps the stock macro
# buffer functions at link time instead of patching the core.
ifeq ($(strip $(VIAL_ENABLE)), yes)
    LDFLAGS += -Wl,--wrap=dynamic_keymap_macro_get_count
    LDFLAGS += -Wl,--wrap=dynamic_keymap_macro_get_buffer_size
    LDFLAGS += -Wl,--wrap=dynamic_keymap_macro_get_buffer
    LDFLAGS += -Wl,--wrap=dynamic_keymap_macro_set_buffer
endif
