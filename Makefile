# Host build of the tests. The library itself is meant to be compiled into
# the application (see README.md, "Using it"); there is nothing to install.

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Werror -Isrc -Itest
SAN      = -fsanitize=address,undefined -fno-omit-frame-pointer

LIB_SRC  = src/se050_t1.c src/se050_apdu.c src/se050_aes.c src/se050_scp03.c
TEST_SRC = test/test_se050.c test/fake_se050.c

BUILD   ?= build

.PHONY: test test-plain test-sanitize test-no-scp03 linux test-linux clean

test: test-plain test-sanitize test-no-scp03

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

# The commands without Platform SCP03 (SE050_NO_SCP03): they must build and
# link with neither se050_scp03.c nor se050_aes.c.
test-no-scp03: | $(BUILD)
	$(CC) $(CFLAGS) -DSE050_NO_SCP03 -o $(BUILD)/no_scp03 test/no_scp03.c src/se050_t1.c src/se050_apdu.c
	$(BUILD)/no_scp03

# Linux only, and not part of "make test", which needs nothing but a C11
# compiler: the i2c-dev bus (port/linux) and the example that reads from a
# part with it, build/se050_info. test-linux runs the port, and then the
# example, against the model, with their ioctl calls redirected to it
# (test/fake_i2cdev.h).
LINUX_SRC = port/linux/i2c_bus_linux.c

linux: $(BUILD)/se050_info

$(BUILD)/se050_info: examples/linux_info/main.c $(LINUX_SRC) $(LIB_SRC) src/*.h port/linux/*.h | $(BUILD)
	$(CC) $(CFLAGS) -Iport/linux -DSE050_NO_SCP03 -o $@ examples/linux_info/main.c $(LINUX_SRC) src/se050_t1.c src/se050_apdu.c

LINUX_FAKE = test/fake_i2cdev.c test/fake_se050.c src/se050_aes.c
WRAP = -Wl,--wrap=ioctl

test-linux: $(BUILD)/test_linux $(BUILD)/se050_info $(BUILD)/se050_info_model
	$(BUILD)/test_linux > $(BUILD)/test_linux.log || { cat $(BUILD)/test_linux.log; exit 1; }
	@tail -n 1 $(BUILD)/test_linux.log
	@$(BUILD)/se050_info /dev/null 2> $(BUILD)/se050_info.log; s=$$?; cat $(BUILD)/se050_info.log; \
	  [ $$s -eq 2 ] || { echo "se050_info /dev/null: exit status $$s, expected 2"; exit 1; }
	$(BUILD)/se050_info_model -t /dev/null > $(BUILD)/se050_info_model.log || { cat $(BUILD)/se050_info_model.log; exit 1; }
	@FAKE_I2CDEV_SW=1 $(BUILD)/se050_info_model /dev/null > $(BUILD)/se050_info_sw.log; s=$$?; \
	  [ $$s -eq 1 ] && grep -q "CheckObjectExists: status word 6986" $(BUILD)/se050_info_sw.log && \
	  grep -q "^objects listed: 3" $(BUILD)/se050_info_sw.log || \
	  { cat $(BUILD)/se050_info_sw.log; echo "a refused object: exit status $$s, expected 1 and the rest listed"; exit 1; }
	@FAKE_I2CDEV_ABSENT=1 $(BUILD)/se050_info_model /dev/null > $(BUILD)/se050_info_absent.log; s=$$?; \
	  [ $$s -eq 1 ] && grep -q "^stopping" $(BUILD)/se050_info_absent.log || \
	  { cat $(BUILD)/se050_info_absent.log; echo "no chip: exit status $$s, expected 1 and a stop"; exit 1; }

$(BUILD)/test_linux: test/test_linux.c $(LINUX_FAKE) $(LINUX_SRC) $(LIB_SRC) src/*.h test/*.h port/linux/*.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) -Iport/linux $(WRAP) -o $@ test/test_linux.c test/fake_i2cdev.c test/fake_se050.c $(LINUX_SRC) $(LIB_SRC)

# The example as it is, with the model in the kernel's place.
$(BUILD)/se050_info_model: examples/linux_info/main.c $(LINUX_FAKE) $(LINUX_SRC) $(LIB_SRC) src/*.h test/*.h port/linux/*.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) -Iport/linux -DSE050_NO_SCP03 -DFAKE_I2CDEV_STANDALONE $(WRAP) -o $@ \
	  examples/linux_info/main.c $(LINUX_FAKE) $(LINUX_SRC) src/se050_t1.c src/se050_apdu.c

$(BUILD):
	mkdir -p $@

clean:
	rm -rf $(BUILD)
