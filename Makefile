CC = gcc
CFLAGS = -Wall -Wextra -g -O0 -D_GNU_SOURCE $(shell pkg-config --cflags openssl)
LDFLAGS = $(shell pkg-config --libs openssl)

SRCS = main.c wg.c wg_crypto.c wg_key.c wg_tun.c buffer.c util.c
OBJS = $(SRCS:.c=.o)
TARGET = wgdev

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c wg.h buffer.h util.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)
