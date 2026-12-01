# Windows x64, MSYS2 UCRT64 (MinGW-w64 GCC).
CC = gcc
PYTHON ?= python
VERSION := $(strip $(shell cat VERSION))
TARGET = far-asar.exe
SRC = src/far-asar.c
CFG = cfg/custom.ini
DIST_DIR = dist
BUNDLE = $(DIST_DIR)/far-asar-$(VERSION)-windows-x64.zip

JANSSON_CFLAGS ?=
JANSSON_LIBS ?= -l:libjansson.a
CFLAGS ?= -O2 -Wall -Wextra -std=c17
WIN_CFLAGS = -D_WIN32_WINNT=0x0601 -D__USE_MINGW_ANSI_STDIO=1 -DAPP_VERSION='"$(VERSION)"'
LDFLAGS ?= -static -s -municode

all: $(TARGET)

$(TARGET): $(SRC) src/win_compat.h VERSION Makefile
	$(CC) $(CFLAGS) $(WIN_CFLAGS) $(JANSSON_CFLAGS) -o $@ $(SRC) $(LDFLAGS) $(JANSSON_LIBS) -lbcrypt -lwinpthread

test: $(TARGET)
	$(PYTHON) tests/test_asar.py

bundle: $(BUNDLE)

$(BUNDLE): $(TARGET) $(CFG) README.md LICENSE VERSION Makefile
	mkdir -p $(DIST_DIR)
	$(PYTHON) -m zipfile -c "$@" $(TARGET) $(CFG) README.md LICENSE VERSION

bump-patch:
	@$(PYTHON) -c 'from pathlib import Path; p=Path("VERSION"); a,b,c=map(int,p.read_text().strip().split(".")); v=f"{a}.{b}.{c+1}"; p.write_text(v+"\n"); print(v)'

bump-minor:
	@$(PYTHON) -c 'from pathlib import Path; p=Path("VERSION"); a,b,c=map(int,p.read_text().strip().split(".")); v=f"{a}.{b+1}.0"; p.write_text(v+"\n"); print(v)'

bump-major:
	@$(PYTHON) -c 'from pathlib import Path; p=Path("VERSION"); a,b,c=map(int,p.read_text().strip().split(".")); v=f"{a+1}.0.0"; p.write_text(v+"\n"); print(v)'

clean:
	rm -rf $(TARGET) $(DIST_DIR)

.PHONY: all test bundle bump-patch bump-minor bump-major clean
