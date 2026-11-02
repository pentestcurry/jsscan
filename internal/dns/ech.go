package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
)

// ECHFunc asks whether a host publishes an ECH config in its HTTPS RR. Nil
// keeps the live stage from making the DNS query (tests and offline runs).
type ECHFunc func(ctx context.Context, name string) (bool, error)

// ECHAdvertised queries DefaultDoHEndpoints for the host's HTTPS RR.
func ECHAdvertised(ctx context.Context, name string) (bool, error) {
	return ECHAdvertisedWith(ctx, name, DefaultDoHEndpoints)
}

// ECHAdvertisedWith reports whether the HTTPS RR (type 65) carries an `ech`
// SvcParam (key 5). A NXDOMAIN or a record without the parameter is a fact
// (false, nil); a transport/parse failure is an error, so a missing answer is
// never confused with "ECH is off".
func ECHAdvertisedWith(ctx context.Context, name string, endpoints []string) (bool, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(endpoints) == 0 {
		return false, errors.New("no name or DoH endpoint")
	}
	var lastErr error
	for _, ep := range endpoints {
		msg, err := dohMessage(ctx, ep, name, 65)
		if err != nil {
			lastErr = err
			continue
		}
		answers, rcode, err := parseDNSAnswers(msg)
		if err != nil {
			lastErr = err
			continue
		}
		if rcode == 3 {
			return false, nil // NXDOMAIN: no HTTPS RR
		}
		for _, a := range answers {
			if a.typ == 65 && httpsHasECH(a.rdata) {
				return true, nil
			}
		}
		return false, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DoH endpoint answered")
	}
	return false, lastErr
}

type dnsAnswer struct {
	typ   uint16
	rdata []byte
}

// parseDNSAnswers reads the header, skips the question section and returns the
// answers and the RCODE. Name compression is followed with a jump budget.
func parseDNSAnswers(msg []byte) ([]dnsAnswer, int, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("short DNS message")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	rcode := int(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := parseDNSName(msg, off)
		if err != nil {
			return nil, rcode, err
		}
		off = next + 4 // QTYPE + QCLASS
	}
	out := make([]dnsAnswer, 0, an)
	for i := 0; i < an; i++ {
		_, next, err := parseDNSName(msg, off)
		if err != nil {
			return nil, rcode, err
		}
		off = next
		if off+10 > len(msg) {
			return nil, rcode, errors.New("truncated RR header")
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		off += 8 // type(2) + class(2) + ttl(4)
		rdlen := int(binary.BigEndian.Uint16(msg[off : off+2]))
		off += 2
		if off+rdlen > len(msg) {
			return nil, rcode, errors.New("truncated RR data")
		}
		out = append(out, dnsAnswer{typ: typ, rdata: msg[off : off+rdlen]})
		off += rdlen
	}
	return out, rcode, nil
}

// parseDNSName reads a (possibly compressed) name and returns it and the offset
// after the name in the original position.
func parseDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	for jumps := 0; jumps < 32; {
		if off >= len(msg) {
			return "", 0, errors.New("name out of range")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if next < 0 {
				next = off
			}
			return strings.Join(labels, "."), next, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("truncated name pointer")
			}
			ptr := int(msg[off]&0x3F)<<8 | int(msg[off+1])
			if next < 0 {
				next = off + 2
			}
			off = ptr
			jumps++
			continue
		}
		if l > 63 || off+1+l > len(msg) {
			return "", 0, errors.New("invalid label")
		}
		labels = append(labels, string(msg[off+1:off+1+l]))
		off += 1 + l
	}
	return "", 0, errors.New("name compression loop")
}

// httpsHasECH parses an HTTPS RR's RDATA: priority, target name, then SvcParams
// (key, length, value). SvcParamKey 5 is `ech`.
func httpsHasECH(rdata []byte) bool {
	if len(rdata) < 3 {
		return false
	}
	off := 2 // priority
	for off < len(rdata) {
		l := int(rdata[off])
		off++
		if l == 0 {
			break
		}
		if l > 63 || off+l > len(rdata) {
			return false
		}
		off += l
	}
	for off+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[off : off+2])
		vl := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+vl > len(rdata) {
			return false
		}
		if key == 5 {
			return true
		}
		off += vl
	}
	return false
}
