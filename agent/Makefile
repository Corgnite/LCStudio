# LCStudio.dylib — builds on Linux (Theos toolchain, arm64) or macOS (Xcode, arm64 + arm64e).
#   make            -> build/LCStudio.dylib
#   make test       -> native unit tests of the C core (host compiler)
#   make package    -> build/LCStudio-tweak.zip (drop-in folder for LiveContainer)
THEOS ?= $(HOME)/theos
UNAME := $(shell uname)
SRC := src/lcs_core.c src/lcs_native.c src/lcs_thunks.S src/LCSAgent.m src/LCSObjC.m src/LCSDeezAgent.m
OUT := build/LCStudio.dylib
VERSION := $(shell sed -n 's/.*LCS_AGENT_VERSION "\(.*\)"/\1/p' src/LCSAgent.h)

ifeq ($(UNAME),Darwin)
  CC := xcrun -sdk iphoneos clang
  ARCHFLAGS ?= -arch arm64 -arch arm64e
  SDKFLAGS :=
  LDID ?= true
else
  CC := $(THEOS)/toolchain/linux/iphone/bin/clang
  SDK ?= $(lastword $(sort $(wildcard $(THEOS)/sdks/iPhoneOS1[5-9]*.sdk)))
  ARCHFLAGS ?= -target arm64-apple-ios14.0
  SDKFLAGS := -isysroot $(SDK)
  LDID ?= $(THEOS)/toolchain/linux/iphone/bin/ldid
endif

CFLAGS := -O2 -g0 -fobjc-arc -fvisibility=hidden -miphoneos-version-min=14.0 -Wall -Wextra -Wno-unused-parameter \
          -Wno-missing-field-initializers -Wno-unused-function
LDFLAGS := -dynamiclib -install_name @rpath/LCStudio.dylib -framework Foundation -framework UIKit \
           -framework CoreGraphics -Wl,-dead_strip -current_version $(VERSION) -compatibility_version 1.0

all: $(OUT)

$(OUT): $(SRC) src/*.h
	@mkdir -p build
	$(CC) $(ARCHFLAGS) $(SDKFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC)
	$(LDID) -S $@
	@echo "built $@ ($(VERSION))"

src/lcs_thunks.S: tools/gen_thunks.py
	python3 tools/gen_thunks.py > $@

test:
	@mkdir -p build
	cc -O1 -g -Wall -Wextra -fsanitize=address,undefined -o build/core_cli tests/core_cli.c src/lcs_core.c
	cd .. && python3 -m unittest tests.test_agent_core -v

package: $(OUT)
	rm -rf build/pkg && mkdir -p build/pkg/LCStudio
	cp $(OUT) build/pkg/LCStudio/
	cp ../packaging/LCStudio.json build/pkg/LCStudio/
	cd build/pkg && zip -qr ../LCStudio-tweak-$(VERSION).zip LCStudio
	@echo "build/LCStudio-tweak-$(VERSION).zip"

clean:
	rm -rf build

.PHONY: all test package clean
