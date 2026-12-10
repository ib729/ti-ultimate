CC      ?= cc
CFLAGS  ?= -O2 -g
WARN    := -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -Werror -Wno-unused-parameter
CFLAGS  += $(WARN) -Isrc -MMD -MP
LDFLAGS +=
LDLIBS  += -lz

BIN   := ti
SRCS  := $(shell find src -name '*.c' | sort)
OBJS  := $(SRCS:src/%.c=build/%.o)
DEPS  := $(OBJS:.o=.d)
TESTS := $(patsubst tests/%.c,build/tests/%,$(wildcard tests/test_*.c))

USB := $(shell printf '#include <libusb-1.0/libusb.h>\n' | $(CC) -E -x c - >/dev/null 2>&1 && echo 1 || echo 0)
ifeq ($(USB),1)
CFLAGS += -DTIU_HAVE_LIBUSB=1
LDLIBS += -lusb-1.0
else
# Without the headers the binary still builds and every file command still
# works, but the device commands cannot find a calculator. Say so here: the
# alternative is a user wondering why their CX II is invisible.
$(warning libusb-1.0 headers not found: building WITHOUT calculator support)
$(warning install libusb1-devel (Fedora) or libusb (Debian, Arch) and run "make re")
endif

all: $(BIN)

$(BIN): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

build/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

build/tests/%: tests/%.c $(filter-out build/cli/main.o,$(OBJS))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Itests -o $@ $< $(filter-out build/cli/main.o,$(OBJS)) $(LDLIBS)

test: $(TESTS)
	@sh tests/run.sh $(TESTS)

clean:
	rm -rf build $(BIN)

re: clean all

.PHONY: all test clean re
-include $(DEPS)
