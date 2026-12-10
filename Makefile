SWIFTC    ?= xcrun swiftc
LIPO      ?= xcrun lipo
PREFIX    ?= /usr/local
BINDIR    ?= $(PREFIX)/bin
BIN       := lop
SRC       := lop.swift
PLIST     := Info.plist
BUILDDIR  := .build

PLISTFLAGS := -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker $(PLIST)

MACOS_MIN ?= 11.0

SWIFTFLAGS ?= -O
DEBUGFLAGS ?= -Onone -g

.PHONY: all build release debug universal run clean

all: release

build: release

release: $(PLIST)
	$(SWIFTC) $(SWIFTFLAGS) $(PLISTFLAGS) $(SRC) -o $(BIN)

debug: $(PLIST)
	$(SWIFTC) $(DEBUGFLAGS) $(PLISTFLAGS) $(SRC) -o $(BIN)

universal: $(PLIST)
	@mkdir -p $(BUILDDIR)
	$(SWIFTC) $(SWIFTFLAGS) $(PLISTFLAGS) -target arm64-apple-macos$(MACOS_MIN) $(SRC) -o $(BUILDDIR)/lop-arm64
	$(SWIFTC) $(SWIFTFLAGS) $(PLISTFLAGS) -target x86_64-apple-macos$(MACOS_MIN) $(SRC) -o $(BUILDDIR)/lop-x86_64
	$(LIPO) -create -output $(BIN) $(BUILDDIR)/lop-arm64 $(BUILDDIR)/lop-x86_64

run: release
	./$(BIN)

install: release
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 "$(BIN)" "$(DESTDIR)$(BINDIR)/lop"

install-universal: universal
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 "$(BIN)" "$(DESTDIR)$(BINDIR)/lop"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/lop"

clean:
	rm -rf $(BUILDDIR) $(BIN) target
	rm -rf *.dSYM *.o *.swiftmodule *.swiftdoc *.swiftsourceinfo .swiftpm
	find . -name .DS_Store -delete
