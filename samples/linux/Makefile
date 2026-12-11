CC ?= gcc
CFLAGS ?= -O1 -Wall -Wextra

TARGETS = benign_util dropper_demo evasive_sleeper crasher_demo

.PHONY: all clean

all: $(TARGETS)

benign_util: benign_util.c
	$(CC) $(CFLAGS) -o $@ $<

dropper_demo: dropper_demo.c
	$(CC) $(CFLAGS) -o $@ $<

evasive_sleeper: evasive_sleeper.c
	$(CC) $(CFLAGS) -o $@ $<

crasher_demo: crasher_demo.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGETS)
