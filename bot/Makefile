CC=gcc
CFLAGS=-Os -s -static -pthread -Wall -Wextra -Wno-unused-parameter \
  -fno-asynchronous-unwind-tables -fvisibility=hidden -fstack-protector-strong
SRC=bot.c crypto.c
SO=-Os -s -shared -fPIC -fvisibility=hidden -Wall

all: bots so test
test:
	$(CC) -O2 -o /tmp/ct crypto.c crypto_test.c && /tmp/ct

bots:
	mkdir -p ../c2/payloads
	$(CC) $(CFLAGS) -DARCH_TAG=\"x86\"   -o ../c2/payloads/x86 $(SRC)
	$(CC) $(CFLAGS) -DARCH_TAG=\"x64\"   -o ../c2/payloads/x64 $(SRC)
	-arm-linux-gnueabi-gcc $(CFLAGS) -DARCH_TAG=\"arm\"   -o ../c2/payloads/arm $(SRC)
	-arm-linux-gnueabi-gcc $(CFLAGS) -march=armv7-a -DARCH_TAG=\"arm7\" -o ../c2/payloads/arm7 $(SRC)
	-aarch64-linux-gnu-gcc $(CFLAGS) -DARCH_TAG=\"aarch64\" -o ../c2/payloads/aarch64 $(SRC)
	-mips-linux-gnu-gcc $(CFLAGS) -DARCH_TAG=\"mips\"   -o ../c2/payloads/mips $(SRC)
	-mipsel-linux-gnu-gcc $(CFLAGS) -DARCH_TAG=\"mipsel\" -o ../c2/payloads/mipsel $(SRC)
	-mips64-linux-gnuabi64-gcc $(CFLAGS) -DARCH_TAG=\"mips64\" -o ../c2/payloads/mips64 $(SRC)

so:
	$(CC) $(SO) -o ../c2/payloads/persist.so persist.so.c

clean:
	rm -f ../c2/payloads/*
