// SPDX-License-Identifier: MIT

package firewall

import (
	"encoding/binary"
	"io"
)

const maxHello = 24 << 10
const encryptedClientHello = 0xfe0d

// readHello extracts a visible TLS name and returns every byte read, ready for
// unmodified forwarding. Any malformed, opaque or privacy-protected name is unknown.
func readHello(source io.Reader) (string, []byte) {
	var handshake, prefix []byte
	for len(prefix) < maxHello {
		var header [5]byte
		n, err := io.ReadFull(source, header[:1])
		prefix = append(prefix, header[:n]...)
		if err != nil || header[0] != 22 {
			return "", prefix
		}
		n, err = io.ReadFull(source, header[1:])
		prefix = append(prefix, header[1:n+1]...)
		if err != nil || header[1] != 3 {
			return "", prefix
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if length == 0 || length > 16384 || length > maxHello-len(prefix) {
			return "", prefix
		}
		start := len(prefix)
		prefix = append(prefix, make([]byte, length)...)
		n, err = io.ReadFull(source, prefix[start:])
		prefix = prefix[:start+n]
		if err != nil {
			return "", prefix
		}
		handshake = append(handshake, prefix[start:]...)
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != 1 {
			return "", prefix
		}
		size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if size > maxHello-4 {
			return "", prefix
		}
		if len(handshake) >= size+4 {
			return clientName(handshake[4 : size+4]), prefix
		}
	}
	return "", prefix
}

func clientName(body []byte) string {
	if len(body) < 35 {
		return ""
	}
	body = body[34:]
	var session, suites, compression []byte
	session, body = takeVector(body, 1)
	suites, body = takeVector(body, 2)
	compression, body = takeVector(body, 1)
	extensions, rest := takeVector(body, 2)
	if session == nil || len(session) > 32 || len(suites) == 0 || len(suites)%2 != 0 ||
		len(compression) == 0 || extensions == nil || len(rest) != 0 {
		return ""
	}
	var name string
	seenName := false
	for len(extensions) >= 4 {
		kind := binary.BigEndian.Uint16(extensions)
		value, rest := takeVector(extensions[2:], 2)
		if value == nil || kind == encryptedClientHello {
			return ""
		}
		if kind == 0 {
			if seenName {
				return ""
			}
			seenName = true
			names, tail := takeVector(value, 2)
			if len(tail) != 0 || len(names) < 3 || names[0] != 0 {
				return ""
			}
			host, tail := takeVector(names[1:], 2)
			if len(tail) != 0 {
				return ""
			}
			name, _ = parseDomain(string(host))
			if name == "" {
				return ""
			}
		}
		extensions = rest
	}
	if len(extensions) != 0 {
		return ""
	}
	return name
}

func takeVector(input []byte, lengthBytes int) (value, remainder []byte) {
	if len(input) < lengthBytes {
		return nil, nil
	}
	length := int(input[0])
	if lengthBytes == 2 {
		length = int(binary.BigEndian.Uint16(input))
	}
	input = input[lengthBytes:]
	if length > len(input) {
		return nil, nil
	}
	return input[:length], input[length:]
}
