CC = cc
CFLAGS = -O2 -std=c11 -Wall -Wextra -Wpedantic
LDLIBS = -lcrypto

all: chat mitm

chat: chat.c protocol.c protocol.h benchmark.c benchmark.h
	$(CC) $(CFLAGS) -o chat chat.c protocol.c benchmark.c $(LDLIBS)

mitm: mitm.c protocol.c protocol.h
	$(CC) $(CFLAGS) -o mitm mitm.c protocol.c $(LDLIBS)

test: chat mitm
	python3 -m unittest discover -s tests -v

clean:
	rm -f chat mitm

.PHONY: all clean test
