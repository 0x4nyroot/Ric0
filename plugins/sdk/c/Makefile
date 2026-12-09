CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude -I../../../runner/include/crypto
AR ?= ar

LIB = libricoprobe.a
SRC = src/rico_probe.c \
      src/v4/rico_http_codec.c \
      src/v4/rico_http_session.c \
      src/v4/rico_authz_matrix.c \
      src/v4/rico_asn1_ldap.c \
      src/v4/rico_krb5_wire.c \
      src/v4/rico_smb2_ntlm.c \
      src/v4/rico_tls_x509.c \
      src/v4/rico_cloud_k8s.c \
      src/v4/rico_doc_builder.c \
      src/v4/rico_dns_oast.c \
      src/v4/rico_tls13_static.c
OBJ = $(SRC:.c=.o)

all: $(LIB)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJ)
	$(AR) rcs $@ $^

clean:
	rm -f $(OBJ) $(LIB)

.PHONY: all clean
