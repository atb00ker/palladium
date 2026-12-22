.PHONY: help install-deps dev dev-web desktop-window web-dist build check test audit test-enforcement install uninstall deb rpm test-package

.DEFAULT_GOAL := help

# The root helper and `palladiumctl` are static, so the helper loads no libraries. The window uses
# the system's WebKitGTK.
TARGET := x86_64-unknown-linux-musl
RELEASE := target/$(TARGET)/release
DESKTOP := target/release/palladium
SIZES := 32x32 128x128
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
APP := $(DESTDIR)/usr/lib/palladium
SHARE := $(DESTDIR)/usr/share

help:
	@echo "Targets:"
	@echo "  install-deps      Install pnpm and Cargo dependencies"
	@echo "  dev               Run the desktop against the web dev server (:4000), with hot reload"
	@echo "  dev-web           Run the web dev server only"
	@echo "  build             Release binaries (needs: rustup target add $(TARGET))"
	@echo "  test              Rust and TypeScript tests"
	@echo "  audit             Dependency advisories, licenses, and sources (needs cargo-deny and the network)"
	@echo "  check             Format, lint, type-check, test and check boundaries, without root or a virtual machine"
	@echo "  test-enforcement  Every kind of rule against a real kernel in a virtual machine"
	@echo "  deb, rpm          Packages in target/packages"
	@echo "  test-package      Install, start and remove PACKAGE. Only in a disposable container"
	@echo "  install           Copy a finished build into DESTDIR (default /)"
	@echo "The desktop needs WebKitGTK (apps/dap/README.md)."

install-deps:
	pnpm install
	cargo fetch

dev:
	$(MAKE) --no-print-directory -j 2 dev-web desktop-window

dev-web:
	pnpm --filter @palladium/web dev

desktop-window:
	pnpm --filter @palladium/dap tauri dev

# Tauri embeds `apps/web/dist` at compile time, so the Rust targets need the folder to exist.
web-dist:
	mkdir -p apps/web/dist

build:
	pnpm --filter @palladium/web build
	cargo build --release --locked --target $(TARGET) -p palladiumctl -p palladium-helper
	cargo build --release --locked -p palladium-dap --features tauri/custom-protocol

test: web-dist
	cargo test --workspace
	pnpm test

check: web-dist
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	pnpm type-check
	$(MAKE) --no-print-directory test
	pnpm boundaries

# The Security workflow runs the same checks; `deny.toml` holds the rules.
audit:
	@command -v cargo-deny >/dev/null || (echo "Install cargo-deny first: cargo install --locked cargo-deny" && false)
	cargo deny --all-features check
	pnpm audit --prod

test-enforcement:
	scripts/tests/enforcement.sh $(KERNEL)

install:
	install -D -m 755 $(RELEASE)/palladium-helper $(APP)/apply
	install -D -m 755 $(RELEASE)/palladiumctl $(DESTDIR)/usr/bin/palladiumctl
	install -D -m 755 $(DESKTOP) $(DESTDIR)/usr/bin/palladium
	install -D -m 644 apps/dap/packaging/palladium.desktop $(SHARE)/applications/palladium.desktop
	install -D -m 644 apps/dap/icon.svg $(SHARE)/icons/hicolor/scalable/apps/palladium.svg
	for size in $(SIZES); do install -D -m 644 apps/dap/icons/$$size.png $(SHARE)/icons/hicolor/$$size/apps/palladium.png; done
	install -D -m 644 apps/dap/packaging/io.github.atb00ker.palladium.policy $(SHARE)/polkit-1/actions/io.github.atb00ker.palladium.policy

uninstall:
	rm -rf $(APP)
	rm -f $(DESTDIR)/usr/bin/palladium $(DESTDIR)/usr/bin/palladiumctl
	rm -f $(SHARE)/icons/hicolor/scalable/apps/palladium.svg
	for size in $(SIZES); do rm -f $(SHARE)/icons/hicolor/$$size/apps/palladium.png; done
	rm -f $(SHARE)/applications/palladium.desktop $(SHARE)/polkit-1/actions/io.github.atb00ker.palladium.policy

deb: build
	apps/dap/packaging/deb.sh $(VERSION)

rpm: build
	apps/dap/packaging/rpm.sh $(VERSION)

test-package:
	scripts/tests/package.sh $(PACKAGE)
