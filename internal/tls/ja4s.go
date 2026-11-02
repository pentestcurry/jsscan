package tls

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
)

// recordingConn keeps the bytes the server sends, up to limit. Only the first
// flight is plaintext; the ServerHello is in it, so no decryption is needed and
// no new request class is introduced.
type recordingConn struct {
	net.Conn
	mu    sync.Mutex
	buf   []byte
	limit int
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if room := c.limit - len(c.buf); room > 0 {
			if n < room {
				room = n
			}
			c.buf = append(c.buf, p[:room]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, len(c.buf))
	copy(out, c.buf)
	return out
}

type serverHello struct {
	version uint16
	cipher  uint16
	exts    []uint16
	alpn    string
}

// parseServerHello walks the TLS records of the first server flight and returns
// the ServerHello. A non-handshake record, a short record or a missing
// ServerHello is a miss, not an error: JA4S is simply unavailable then.
func parseServerHello(data []byte) (*serverHello, bool) {
	for len(data) >= 5 {
		typ := data[0]
		length := int(data[3])<<8 | int(data[4])
		if length < 0 || len(data) < 5+length {
			return nil, false
		}
		payload := data[5 : 5+length]
		if typ == 22 { // handshake
			for len(payload) >= 4 {
				ht := payload[0]
				hl := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
				if len(payload) < 4+hl {
					break
				}
				if ht == 2 {
					return parseServerHelloBody(payload[4 : 4+hl])
				}
				payload = payload[4+hl:]
			}
		}
		data = data[5+length:]
	}
	return nil, false
}

func parseServerHelloBody(b []byte) (*serverHello, bool) {
	if len(b) < 2+32+1 {
		return nil, false
	}
	version := uint16(b[0])<<8 | uint16(b[1])
	pos := 2 + 32
	sidLen := int(b[pos])
	pos++
	if sidLen > 32 || len(b) < pos+sidLen+3 {
		return nil, false
	}
	pos += sidLen
	cipher := uint16(b[pos])<<8 | uint16(b[pos+1])
	pos += 2
	pos++ // compression_method
	if len(b) < pos+2 {
		return &serverHello{version: version, cipher: cipher}, true
	}
	extLen := int(b[pos])<<8 | int(b[pos+1])
	pos += 2
	end := pos + extLen
	if end > len(b) {
		end = len(b)
	}
	var exts []uint16
	var alpn string
	for pos+4 <= end {
		et := uint16(b[pos])<<8 | uint16(b[pos+1])
		el := int(b[pos+2])<<8 | int(b[pos+3])
		pos += 4
		if el < 0 || pos+el > end {
			break
		}
		ed := b[pos : pos+el]
		pos += el
		exts = append(exts, et)
		switch et {
		case 0x002b: // supported_versions: the real TLS 1.3 version
			if len(ed) >= 2 {
				version = uint16(ed[0])<<8 | uint16(ed[1])
			}
		case 0x0010: // application_layer_protocol_negotiation
			if len(ed) >= 3 {
				n := int(ed[2])
				if n > 0 && len(ed) >= 3+n {
					alpn = string(ed[3 : 3+n])
				}
			}
		}
	}
	return &serverHello{version: version, cipher: cipher, exts: exts, alpn: alpn}, true
}

// ja4s implements the FoxIO JA4S string (research 25, §2.2): `t` + TLS version
// + a 2-digit count of ServerHello extensions + the chosen ALPN's first/last
// characters, then the chosen cipher in hex and the first 12 hex characters of
// SHA-256 over the extension types in order of appearance. FoxIO's spec is
// patent-pending (FoxIO License 1.1); this is an internal-use implementation,
// not a fork of their branding or code.
func ja4s(version, cipher uint16, exts []uint16, alpn string) string {
	v := map[uint16]string{
		0x0301: "10", 0x0302: "11", 0x0303: "12", 0x0304: "13",
	}[version]
	if v == "" {
		v = "00"
	}
	count := len(exts)
	if count > 99 {
		count = 99
	}
	alpnCode := "00"
	if alpn != "" {
		alpnCode = string(alpn[0]) + string(alpn[len(alpn)-1])
	}
	types := make([]string, len(exts))
	for i, e := range exts {
		types[i] = fmt.Sprintf("%04x", e)
	}
	h := sha256.Sum256([]byte(strings.Join(types, ",")))
	return fmt.Sprintf("t%s%02d%s_%04x_%s", v, count, alpnCode, cipher, hex.EncodeToString(h[:])[:12])
}

func ja4sFromCapture(data []byte) string {
	sh, ok := parseServerHello(data)
	if !ok {
		return ""
	}
	return ja4s(sh.version, sh.cipher, sh.exts, sh.alpn)
}
