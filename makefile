CC      = gcc
CFLAGS  = -Wall -Wextra -g
TARGETS = smserver smclient

.PHONY: all clean

all: $(TARGETS)

smserver: smserver.c
	$(CC) $(CFLAGS) -o smserver smserver.c

smclient: smclient.c
	$(CC) $(CFLAGS) -o smclient smclient.c

clean:
	rm -f $(TARGETS)