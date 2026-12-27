CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Werror -g
SRC = $(wildcard src/*.c)

pe_sentinel: $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC)

debug: $(SRC)
	$(CC) $(CFLAGS) -fsanitize=address,undefined -o pe_sentinel $(SRC)