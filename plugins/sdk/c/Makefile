CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude
AR ?= ar

LIB = libricoprobe.a
SRC = src/rico_probe.c
OBJ = $(SRC:.c=.o)

all: $(LIB)

$(OBJ): $(SRC)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJ)
	$(AR) rcs $@ $^

clean:
	rm -f $(OBJ) $(LIB)

.PHONY: all clean
