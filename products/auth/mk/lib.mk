# mk/lib.mk — DRY macro for single-source libraries
#
# Usage:
#   $(eval $(call simple_lib,name,extra_cflags,extra_deps))
#
# Generates a rule that compiles libs/<name>/src/<name>.c into
# build/obj/<name>.o and archives it into build/lib/lib<name>.a.

define simple_lib
$(BUILD)/lib/lib$(1).a: $(LIBS_DIR)/$(1)/src/$(1).c \
                        $(LIBS_DIR)/$(1)/include/$(1).h $(3)
	@mkdir -p $(BUILD)/lib $(BUILD)/obj
	$(CC) $$(CFLAGS) $$(RELEASE_CFLAGS) -MMD -MP -I$(LIBS_DIR)/$(1)/include $(2) -c $$< -o $(BUILD)/obj/$(1).o
	$(AR) rcs $$@ $(BUILD)/obj/$(1).o
endef
