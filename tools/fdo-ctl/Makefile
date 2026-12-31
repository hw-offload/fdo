CC ?= cc
CFLAGS ?= -std=c99 -O2 -Wall -Wextra -Werror
CPPFLAGS += -I../../uapi/include
LDLIBS += $(shell pkg-config --libs libmnl 2>/dev/null || echo -lmnl)
CFLAGS += $(shell pkg-config --cflags libmnl 2>/dev/null)

all: fdo-ctl

fdo-ctl: fdo-ctl.c ../../uapi/include/uapi/linux/fdo/fdo.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ fdo-ctl.c $(LDLIBS)

clean:
	rm -f fdo-ctl
