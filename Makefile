.PHONY: help build run check test audit test-desktop test-enforcement install uninstall deb rpm test-package

.DEFAULT_GOAL := help

# Static binaries: the packages work on any distribution, and the root helper loads no libraries.
TARGET := x86_64-unknown-linux-musl
RELEASE := target/$(TARGET)/release
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
PYTHON := /usr/bin/python3
APP := $(DESTDIR)/usr/lib/palladium
SHARE := $(DESTDIR)/usr/share

help:
	@echo "Targets:"
	@echo "  build             Release binaries (needs: rustup target add $(TARGET))"
	@echo "  run               Start the desktop from this checkout"
	@echo "  test              Rust unit and integration tests"
	@echo "  audit             Dependency advisories, licenses, and sources (needs cargo-deny and the network)"
	@echo "  check             Format, lint and test, without root or a virtual machine"
	@echo "  test-desktop      GTK tests (needs a display, or run under xvfb-run -a)"
	@echo "  test-enforcement  Every kind of rule against a real kernel in a virtual machine"
	@echo "  deb, rpm          Packages in target/packages"
	@echo "  test-package      Install, start and remove PACKAGE. Only in a disposable container"
	@echo "  install           Copy a finished build into DESTDIR (default /)"

build:
	cargo build --release --locked --target $(TARGET) -p palladiumctl -p palladium-helper

run:
	cargo build -p palladiumctl
	PALLADIUMCTL="$(CURDIR)/target/debug/palladiumctl" $(PYTHON) -m palladium

test:
	cargo test --workspace

check:
	cargo fmt --all
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	$(MAKE) --no-print-directory test

# The Security workflow runs the same checks; `deny.toml` holds the rules.
audit:
	@command -v cargo-deny >/dev/null || (echo "Install cargo-deny first: cargo install --locked cargo-deny" && false)
	cargo deny --all-features check

test-desktop:
	cargo build -p palladiumctl
	PALLADIUMCTL="$(CURDIR)/target/debug/palladiumctl" $(PYTHON) -m unittest discover -v -t . -s tests/desktop
	desktop-file-validate data/palladium.desktop

test-enforcement:
	scripts/tests/enforcement.sh $(KERNEL)

install:
	install -d -m 755 $(APP)/palladium
	install -m 644 palladium/*.py palladium/style.css $(APP)/palladium/
	install -m 755 $(RELEASE)/palladium-helper $(APP)/apply
	install -D -m 755 $(RELEASE)/palladiumctl $(DESTDIR)/usr/bin/palladiumctl
	install -D -m 755 bin/palladium $(DESTDIR)/usr/bin/palladium
	install -D -m 644 data/palladium.desktop $(SHARE)/applications/palladium.desktop
	install -D -m 644 data/io.github.atb00ker.palladium.policy $(SHARE)/polkit-1/actions/io.github.atb00ker.palladium.policy

uninstall:
	rm -rf $(APP)
	rm -f $(DESTDIR)/usr/bin/palladium $(DESTDIR)/usr/bin/palladiumctl
	rm -f $(SHARE)/applications/palladium.desktop $(SHARE)/polkit-1/actions/io.github.atb00ker.palladium.policy

deb: build
	packaging/deb.sh $(VERSION)

rpm: build
	packaging/rpm.sh $(VERSION)

test-package:
	scripts/tests/package.sh $(PACKAGE)
