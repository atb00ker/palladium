module github.com/atb00ker/palladium/apps/apk

go 1.27.5

require (
	github.com/atb00ker/palladium/packages/firewall-android v0.0.0
	golang.org/x/sys v0.50.0
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/mobile v0.0.0-20240806205939-81131f6468ab // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.org/x/tools v0.51.0 // indirect
	gvisor.dev/gvisor v0.0.0-20261117040555-0303b2605d5e // indirect
)

replace github.com/atb00ker/palladium/packages/firewall-android => ../../packages/firewall-android

tool (
	golang.org/x/mobile/cmd/gobind
	golang.org/x/mobile/cmd/gomobile
)
