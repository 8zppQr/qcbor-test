CC = gcc

CFLAGS = \
	-I./QCBOR/inc \
	-I./QCBOR/inc/qcbor \
	-I./t_cose/inc \
	-I./t_cose/src \
	-I./ctoken/inc \
	-I./t_cose/crypto_adapters \
	-DT_COSE_USE_OPENSSL_CRYPTO=1 \
	-Wall -O2

SRC = \
	main.c \
	QCBOR/src/*.c \
	t_cose/src/*.c \
	t_cose/crypto_adapters/t_cose_openssl_crypto.c \
	ctoken/src/*.c

OUT = eat_ctoken_test

all:
	$(CC) $(CFLAGS) $(SRC) -lm -lcrypto -o $(OUT)

clean:
	rm -f $(OUT)
