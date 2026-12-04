CC = cc
CFLAGS = -O2 -std=c11 -Wall -Wextra -Wpedantic
LDLIBS = -lcrypto

chat: chat.c
	$(CC) $(CFLAGS) -o chat chat.c $(LDLIBS)

clean:
	rm -f chat

.PHONY: clean
