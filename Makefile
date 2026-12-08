CC      ?= cc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -fstack-protector-strong -fPIE
CPPFLAGS += -Iinclude -Iinternal -Ibackend -Ibackend/slhdsa -Ibackend/id
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
LDLIBS  ?=

SLH_SRC := \
	backend/slhdsa/slh_dsa.c \
	backend/slhdsa/slh_sha2.c \
	backend/slhdsa/slh_shake.c \
	backend/slhdsa/slh_blake2b.c \
	backend/slhdsa/slh_skein.c \
	backend/slhdsa/sha2.c \
	backend/slhdsa/sha3.c \
	backend/slhdsa/blake2b.c \
	backend/slhdsa/skein.c \
	backend/slhdsa/randombytes.c

ID_SRC := \
	backend/id/zako.c \
	backend/id/comb.c \
	backend/id/blake2s.c \
	backend/id/wordlist.c

CORE_SRC := src/fip1.c backend/slh_kdf.c backend/secure_mem.c
SRCS := $(CORE_SRC) $(SLH_SRC) $(ID_SRC)
OBJS := $(SRCS:.c=.o)

all: libfip1.a

libfip1.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

tests/test_fip1: tests/test_fip1.c libfip1.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/test_fip1.c libfip1.a $(LDFLAGS) $(LDLIBS)

tests/gen_vectors: tests/gen_vectors.c libfip1.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/gen_vectors.c libfip1.a $(LDFLAGS) $(LDLIBS)

# The normative vector lives in the v1-core-spec submodule; regenerate into a
# temporary file and compare instead of writing over it.
check-vectors: tests/gen_vectors
	./tests/gen_vectors > .vectors-gen.json
	diff -u spec/core-spec/vectors/fip1-vectors.json .vectors-gen.json && echo "vectors: match v1-core-spec"
	rm -f .vectors-gen.json

embed:
	python3 tests/embed_vectors.py

tests/test_vectors: tests/test_vectors.c tests/fip1_vectors.h libfip1.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -I tests -o $@ tests/test_vectors.c libfip1.a $(LDFLAGS) $(LDLIBS)

test: tests/test_fip1 tests/test_vectors
	./tests/test_fip1
	./tests/test_vectors

sanitize:
	$(MAKE) clean
	$(MAKE) CFLAGS="-O1 -g -std=c11 -Wall -Wextra -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer" test
	$(MAKE) clean

clean:
	rm -f libfip1.a tests/test_fip1 tests/test_vectors tests/gen_vectors $(OBJS) .vectors-gen.json

.PHONY: all test check-vectors embed sanitize clean
