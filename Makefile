# Host build of the tests. The library itself is meant to be compiled into
# the application (see README.md, "Using it"); there is nothing to install.

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Werror -Isrc -Itest
SAN      = -fsanitize=address,undefined -fno-omit-frame-pointer

LIB_SRC  = src/se050_t1.c src/se050_apdu.c src/se050_aes.c src/se050_scp03.c
TEST_SRC = test/test_se050.c test/fake_se050.c

BUILD   ?= build

.PHONY: test test-plain test-sanitize clean

test: test-plain test-sanitize

test-plain: $(BUILD)/test_se050
	$(BUILD)/test_se050 > $(BUILD)/test_se050.log || { cat $(BUILD)/test_se050.log; exit 1; }
	@tail -n 1 $(BUILD)/test_se050.log

test-sanitize: $(BUILD)/test_se050_san
	$(BUILD)/test_se050_san > $(BUILD)/test_se050_san.log || { cat $(BUILD)/test_se050_san.log; exit 1; }
	@tail -n 1 $(BUILD)/test_se050_san.log

$(BUILD)/test_se050: $(LIB_SRC) $(TEST_SRC) src/*.h test/*.h | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(TEST_SRC) $(LIB_SRC)

$(BUILD)/test_se050_san: $(LIB_SRC) $(TEST_SRC) src/*.h test/*.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) -o $@ $(TEST_SRC) $(LIB_SRC)

$(BUILD):
	mkdir -p $@

clean:
	rm -rf $(BUILD)
