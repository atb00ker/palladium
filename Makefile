PYTHON ?= /usr/bin/python3
PREFIX = $(DESTDIR)/usr/local
APP = $(PREFIX)/lib/palladium
MODULES = $(wildcard palladium/*.py) palladium/style.css

.PHONY: test install uninstall

test:
	$(PYTHON) -m unittest discover -v
	desktop-file-validate data/palladium.desktop

install:
	install -d -m 755 $(PREFIX)/bin $(APP)/palladium $(PREFIX)/share/applications
	install -m 644 $(MODULES) $(APP)/palladium/
	install -m 755 bin/apply $(APP)/apply
	install -m 755 bin/palladium $(PREFIX)/bin/palladium
	install -m 644 data/palladium.desktop $(PREFIX)/share/applications/

uninstall:
	$(RM) $(PREFIX)/bin/palladium $(APP)/apply $(PREFIX)/share/applications/palladium.desktop
	$(RM) $(addprefix $(APP)/,$(MODULES))
