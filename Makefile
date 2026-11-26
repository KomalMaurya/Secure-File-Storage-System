CXX := clang++
CXXFLAGS := -std=c++17 -Wall -Wextra -O2 -Iinclude

# OpenSSL configuration detection
OPENSSL_PREFIX ?= $(shell brew --prefix openssl 2>/dev/null || echo /opt/homebrew/opt/openssl)
ifneq ($(wildcard $(OPENSSL_PREFIX)/include),)
    CXXFLAGS += -I$(OPENSSL_PREFIX)/include
    LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

LDFLAGS += -lcrypto

SRC := src/crypto_utils.cpp src/metadata.cpp src/storage_vault.cpp src/cli.cpp
OBJ := $(SRC:.cpp=.o)
MAIN_OBJ := src/main.o
TEST_SRC := tests/test_suite.cpp
TEST_OBJ := tests/test_suite.o

TARGET := secure_storage
TEST_TARGET := run_tests

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJ) $(MAIN_OBJ)
	$(CXX) $(OBJ) $(MAIN_OBJ) -o $@ $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(TEST_TARGET): $(OBJ) $(TEST_OBJ)
	$(CXX) $(OBJ) $(TEST_OBJ) -o $@ $(LDFLAGS)

clean:
	rm -f $(OBJ) $(MAIN_OBJ) $(TEST_OBJ) $(TARGET) $(TEST_TARGET)
	rm -rf test_vault test_files retrieved_*
