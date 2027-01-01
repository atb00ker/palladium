.PHONY: help install-deps licenses appimage-tools dev dev-web desktop-window web-dist build build-helper check test audit test-enforcement test-firewall install install-helper uninstall deb rpm appimage flatpak previous-packages test-package test-appimage test-flatpak

.DEFAULT_GOAL := help

# The root helper and `palladiumctl` are static, so the helper loads no libraries. The window uses
# the system's WebKitGTK.
TARGET := x86_64-unknown-linux-musl
RELEASE := target/$(TARGET)/release
DESKTOP := target/release/palladium
LICENSES := target/packages/THIRD-PARTY-LICENSES
SIZES := 32x32 128x128
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
APP := $(DESTDIR)/usr/lib/palladium
SHARE := $(DESTDIR)/usr/share
BPF_CLANG ?= clang
BPF_ARCH_INCLUDE ?= /usr/include/x86_64-linux-gnu
BPF_OBJECTS := $(RELEASE)/egress.o $(RELEASE)/dispatcher.o

help:
	@echo "Targets:"
	@echo "  install-deps      Install pnpm and Cargo dependencies"
	@echo "  dev               Run the desktop against the web dev server (:4000), with hot reload"
	@echo "  dev-web           Run the web dev server only"
	@echo "  build             Release binaries (needs Rust $(TARGET), Clang with BPF support and libbpf headers)"
	@echo "  test              Rust and TypeScript tests"
	@echo "  audit             Dependency advisories, licenses, and sources (needs cargo-deny and the network)"
	@echo "  check             Format, lint, type-check, test and check boundaries, without root or a virtual machine"
	@echo "  test-enforcement  Every kind of rule against a real kernel in a virtual machine"
	@echo "  deb, rpm          Packages in target/packages, each also as a helper without the window"
	@echo "  appimage          Portable window in target/packages. Build it on the oldest system to support"
	@echo "  flatpak           Sandboxed window in target/packages. Needs flatpak"
	@echo "  test-package      Install PACKAGE over its HELPER package and a PREVIOUS version, start and remove it. Only in a disposable container"
	@echo "  test-appimage     Start APPIMAGE with and without the HELPER package. Only in a disposable container"
	@echo "  test-flatpak      Install FLATPAK, then the HELPER package. Only in a disposable virtual machine"
	@echo "  install           Copy a finished build into DESTDIR (default /)"
	@echo "  install-helper    Copy only the root helper and palladiumctl, for the AppImage and the Flatpak"
	@echo "The desktop needs WebKitGTK (apps/dca/README.md)."

install-deps:
	pnpm install
	cargo fetch

dev:
	$(MAKE) --no-print-directory -j 2 dev-web desktop-window

dev-web:
	pnpm --filter @palladium/web dev

desktop-window:
	pnpm --filter @palladium/dca tauri dev

# Tauri embeds `apps/web/dist` at compile time, so the Rust targets need the folder to exist.
web-dist:
	mkdir -p apps/web/dist

build: build-helper
	pnpm --filter @palladium/web build
	cargo build --release --locked -p palladium-dca --features tauri/custom-protocol

build-helper: $(BPF_OBJECTS)
	cargo build --release --locked --target $(TARGET) -p palladiumctl -p palladium-helper -p palladium-host-service -p palladium-firewalld -p palladium-firewall-web -p palladium-inventory -p palladium-rootful

$(RELEASE)/%.o: packages/firewall-guard/%.c
	mkdir -p $(RELEASE)
	$(BPF_CLANG) -O2 -g -Wall -Werror -target bpfel -I$(BPF_ARCH_INCLUDE) -c $< -o $@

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

test-firewall:
	scripts/tests/firewall.sh $(RELEASE)/palladium-firewalld

install-helper:
	install -D -m 755 $(RELEASE)/palladium-helper $(APP)/apply
	install -D -m 755 $(RELEASE)/palladium-host-service $(APP)/host
	install -D -m 644 apps/dca/packaging/io.github.atb00ker.PalladiumHost.service $(SHARE)/dbus-1/services/io.github.atb00ker.PalladiumHost.service
	install -D -m 755 $(RELEASE)/palladiumctl $(DESTDIR)/usr/bin/palladiumctl
	install -D -m 644 apps/dca/packaging/io.github.atb00ker.palladium.policy $(SHARE)/polkit-1/actions/io.github.atb00ker.palladium.policy

	install -D -m 755 $(RELEASE)/palladium-firewalld $(DESTDIR)/usr/bin/palladium-firewalld
	install -D -m 644 apps/firewall/packaging/palladium-firewalld.service $(DESTDIR)/usr/lib/systemd/system/palladium-firewalld.service
	install -D -m 644 apps/firewall/packaging/palladium.conf $(DESTDIR)/usr/lib/sysusers.d/palladium.conf
	install -D -m 755 apps/firewall/packaging/after-install $(APP)/firewall-after-install
	install -D -m 755 apps/firewall/packaging/before-remove $(APP)/firewall-before-remove
	install -D -m 644 apps/firewall/NOTICE $(SHARE)/doc/palladium-firewall/NOTICE

	install -D -m 755 $(RELEASE)/palladium-firewall-web $(DESTDIR)/usr/bin/palladium-firewall-web
	install -D -m 644 apps/firewall-web/packaging/palladium-firewall-web.service $(DESTDIR)/usr/lib/systemd/system/palladium-firewall-web.service
	install -D -m 644 apps/firewall-web/packaging/palladium-web.conf $(DESTDIR)/usr/lib/sysusers.d/palladium-web.conf

	install -D -m 755 $(RELEASE)/palladium-inventory $(DESTDIR)/usr/bin/palladium-inventory
	install -D -m 644 apps/inventory/packaging/palladium-inventory.socket $(DESTDIR)/usr/lib/systemd/system/palladium-inventory.socket
	install -D -m 644 apps/inventory/packaging/palladium-inventory@.service $(DESTDIR)/usr/lib/systemd/system/palladium-inventory@.service
	install -D -m 755 $(RELEASE)/palladium-rootful $(APP)/palladium-rootful
	install -m 644 $(BPF_OBJECTS) $(APP)/

install: install-helper
	install -D -m 755 $(DESKTOP) $(DESTDIR)/usr/bin/palladium
	install -D -m 644 apps/dca/packaging/palladium.desktop $(SHARE)/applications/palladium.desktop
	install -D -m 644 apps/dca/icon.svg $(SHARE)/icons/hicolor/scalable/apps/palladium.svg
	for size in $(SIZES); do install -D -m 644 apps/dca/icons/$$size.png $(SHARE)/icons/hicolor/$$size/apps/palladium.png; done

uninstall:
	if [ -z "$(DESTDIR)" ] && [ -x "$(APP)/firewall-before-remove" ]; then "$(APP)/firewall-before-remove"; fi
	rm -rf $(APP)
	rm -f $(DESTDIR)/usr/bin/palladium $(DESTDIR)/usr/bin/palladiumctl $(DESTDIR)/usr/bin/palladium-firewalld $(DESTDIR)/usr/bin/palladium-firewall-web $(DESTDIR)/usr/bin/palladium-inventory
	rm -f $(DESTDIR)/usr/lib/systemd/system/palladium-firewalld.service $(DESTDIR)/usr/lib/sysusers.d/palladium.conf $(SHARE)/doc/palladium-firewall/NOTICE
	rm -f $(DESTDIR)/usr/lib/systemd/system/palladium-firewall-web.service $(DESTDIR)/usr/lib/sysusers.d/palladium-web.conf
	rm -f $(DESTDIR)/usr/lib/systemd/system/palladium-inventory.socket $(DESTDIR)/usr/lib/systemd/system/palladium-inventory@.service
	rm -f $(SHARE)/icons/hicolor/scalable/apps/palladium.svg
	for size in $(SIZES); do rm -f $(SHARE)/icons/hicolor/$$size/apps/palladium.png; done
	rm -f $(SHARE)/dbus-1/services/io.github.atb00ker.PalladiumHost.service
	rm -f $(SHARE)/applications/palladium.desktop $(SHARE)/polkit-1/actions/io.github.atb00ker.palladium.policy

# The licenses of what is built into the programs, for every package.
licenses:
	mkdir -p target/packages
	node scripts/licenses.mjs > $(LICENSES)

deb: build licenses
	apps/dca/packaging/deb.sh $(VERSION)

rpm: build licenses
	apps/dca/packaging/rpm.sh $(VERSION)

flatpak: build licenses
	apps/dca/packaging/flatpak.sh $(VERSION)

# Puts the tools Tauri would download into its folder, so it uses exactly these.
appimage-tools:
	apps/dca/packaging/appimage-tools.sh target/.tauri

# Bundles the WebKitGTK of this machine. The runtime is the program that the file starts with.
appimage: licenses appimage-tools
	pnpm --filter @palladium/web build
	LDAI_RUNTIME_FILE=$(CURDIR)/target/.tauri/runtime-x86_64 pnpm --filter @palladium/dca tauri build --bundles appimage --config packaging/appimage.json -- --locked
	@test "$$(find target/.tauri -type f | wc -l)" = 4 || (echo "Tauri added a tool without a checksum. Update apps/dca/packaging/appimage-tools.sh and empty target/.tauri." && false)
	cp target/release/bundle/appimage/Palladium_$(VERSION)_amd64.AppImage target/packages/palladium-$(VERSION)-x86_64.AppImage

# The same packages with an older version, for the upgrade test.
previous-packages: build licenses
	apps/dca/packaging/deb.sh 0.0.1
	apps/dca/packaging/rpm.sh 0.0.1
	mkdir -p target/packages/previous
	mv target/packages/palladium*[-_]0.0.1[-_]* target/packages/previous/

test-package:
	scripts/tests/package.sh $(PACKAGE) $(HELPER) $(PREVIOUS)

test-appimage:
	scripts/tests/appimage.sh $(APPIMAGE) $(HELPER)

test-flatpak:
	scripts/tests/flatpak.sh $(FLATPAK) $(HELPER)
