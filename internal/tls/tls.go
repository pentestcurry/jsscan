package tls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type TLSInfo struct {
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	Valid         bool       `json:"valid"`
	Version       string     `json:"version"`
	CipherSuite   string     `json:"cipher_suite"`
	ServerName    string     `json:"server_name"`
	Certificates  []CertInfo `json:"certificates,omitempty"`
	JA3           string     `json:"ja3,omitempty"`  // client config fingerprint (NOT a JA3 wire fingerprint)
	JA3S          string     `json:"ja3s,omitempty"` // server-hello fingerprint (version+cipher only)
	ALPN          []string   `json:"alpn,omitempty"`
	OCSPStapling  bool       `json:"ocsp_stapling"`
	TLSTicket     bool       `json:"tls_ticket"`
	HandshakeTime int64      `json:"handshake_ms"`
	Error         string     `json:"error,omitempty"`
	CheckedAt     time.Time  `json:"checked_at"`
}

type CertInfo struct {
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	SerialNumber       string   `json:"serial_number"`
	NotBefore          string   `json:"not_before"`
	NotAfter           string   `json:"not_after"`
	DNSNames           []string `json:"dns_names"`
	IPAddresses        []string `json:"ip_addresses"`
	IsCA               bool     `json:"is_ca"`
	KeyUsage           []string `json:"key_usage"`
	ExtKeyUsage        []string `json:"ext_key_usage"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	PublicKeySize      int      `json:"public_key_size"`
	SHA256Fingerprint  string   `json:"sha256_fingerprint"`
	IsExpired          bool     `json:"is_expired"`
	IsExpiringSoon     bool     `json:"is_expiring_soon"`
	DaysUntilExpiry    int      `json:"days_until_expiry"`
}

type CTLogEntry struct {
	IssuerName   string   `json:"issuer_name"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	CommonName   string   `json:"common_name"`
	DNSNames     []string `json:"dns_names"`
	SerialNumber string   `json:"serial_number"`
	LogID        string   `json:"log_id"`
	EntryURL     string   `json:"entry_url"`
}

// Normalise replaces every nil slice with an empty one.
//
// A nil []string marshals as JSON null, and a reader that joins it crashes: the dashboard's
// TLS tab did exactly that on a scan carrying 117 certificates whose key usage was null.
// Certificates written by an older build still carry the null, so the fix belongs on the way
// out as well as on the way in — a reader must not have to know that Go's empty slice and its
// nil slice serialise differently.
func (t *TLSInfo) Normalise() {
	if t == nil {
		return
	}
	if t.ALPN == nil {
		t.ALPN = []string{}
	}
	for i := range t.Certificates {
		t.Certificates[i].normalise()
	}
}

func (c *CertInfo) normalise() {
	if c.DNSNames == nil {
		c.DNSNames = []string{}
	}
	if c.IPAddresses == nil {
		c.IPAddresses = []string{}
	}
	if c.KeyUsage == nil {
		c.KeyUsage = []string{}
	}
	if c.ExtKeyUsage == nil {
		c.ExtKeyUsage = []string{}
	}
}

func AnalyzeTLS(ctx context.Context, host string, port int) (*TLSInfo, error) {
	start := time.Now()
	addr := fmt.Sprintf("%s:%d", host, port)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return &TLSInfo{
			Host:      host,
			Port:      port,
			Valid:     false,
			Error:     fmt.Sprintf("dial failed: %v", err),
			CheckedAt: time.Now(),
		}, nil
	}
	defer conn.Close()

	tlsConfig := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
	}

	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return &TLSInfo{
			Host:      host,
			Port:      port,
			Valid:     false,
			Error:     fmt.Sprintf("handshake failed: %v", err),
			CheckedAt: time.Now(),
		}, nil
	}

	handshakeTime := time.Since(start).Milliseconds()
	state := tlsConn.ConnectionState()

	info := &TLSInfo{
		Host:          host,
		Port:          port,
		Valid:         true,
		Version:       tlsVersionString(state.Version),
		CipherSuite:   tls.CipherSuiteName(state.CipherSuite),
		ServerName:    state.ServerName,
		ALPN:          []string{state.NegotiatedProtocol},
		OCSPStapling:  len(state.OCSPResponse) > 0,
		TLSTicket:     state.TLSUnique != nil,
		HandshakeTime: handshakeTime,
		CheckedAt:     time.Now(),
	}

	for _, cert := range state.PeerCertificates {
		info.Certificates = append(info.Certificates, parseCert(cert))
	}

	info.JA3 = clientConfigFingerprint(tlsConfig)
	info.JA3S = serverHelloFingerprint(state)

	return info, nil
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%x)", v)
	}
}

func parseCert(cert *x509.Certificate) CertInfo {
	now := time.Now()
	daysUntilExpiry := int(cert.NotAfter.Sub(now).Hours() / 24)

	keyUsage := []string{}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature != 0 {
		keyUsage = append(keyUsage, "Digital Signature")
	}
	if cert.KeyUsage&x509.KeyUsageContentCommitment != 0 {
		keyUsage = append(keyUsage, "Content Commitment")
	}
	if cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
		keyUsage = append(keyUsage, "Key Encipherment")
	}
	if cert.KeyUsage&x509.KeyUsageDataEncipherment != 0 {
		keyUsage = append(keyUsage, "Data Encipherment")
	}
	if cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
		keyUsage = append(keyUsage, "Key Agreement")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		keyUsage = append(keyUsage, "Cert Sign")
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign != 0 {
		keyUsage = append(keyUsage, "CRL Sign")
	}

	extKeyUsage := []string{}
	for _, u := range cert.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			extKeyUsage = append(extKeyUsage, "Server Auth")
		case x509.ExtKeyUsageClientAuth:
			extKeyUsage = append(extKeyUsage, "Client Auth")
		case x509.ExtKeyUsageCodeSigning:
			extKeyUsage = append(extKeyUsage, "Code Signing")
		case x509.ExtKeyUsageEmailProtection:
			extKeyUsage = append(extKeyUsage, "Email Protection")
		case x509.ExtKeyUsageTimeStamping:
			extKeyUsage = append(extKeyUsage, "Time Stamping")
		case x509.ExtKeyUsageOCSPSigning:
			extKeyUsage = append(extKeyUsage, "OCSP Signing")
		default:
			extKeyUsage = append(extKeyUsage, fmt.Sprintf("Unknown (%d)", u))
		}
	}

	ips := []string{}
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}

	sha256sum := sha256.Sum256(cert.Raw)
	fingerprint := hex.EncodeToString(sha256sum[:])

	pubKeyAlgo := cert.PublicKeyAlgorithm.String()
	pubKeySize := 0
	switch k := cert.PublicKey.(type) {
	case interface{ Size() int }:
		pubKeySize = k.Size()
	}

	return CertInfo{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		SerialNumber:       cert.SerialNumber.String(),
		NotBefore:          cert.NotBefore.Format(time.RFC3339),
		NotAfter:           cert.NotAfter.Format(time.RFC3339),
		DNSNames:           cert.DNSNames,
		IPAddresses:        ips,
		IsCA:               cert.IsCA,
		KeyUsage:           keyUsage,
		ExtKeyUsage:        extKeyUsage,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: pubKeyAlgo,
		PublicKeySize:      pubKeySize,
		SHA256Fingerprint:  fingerprint,
		IsExpired:          cert.NotAfter.Before(now),
		IsExpiringSoon:     daysUntilExpiry <= 30 && !cert.NotAfter.Before(now),
		DaysUntilExpiry:    daysUntilExpiry,
	}
}

// clientConfigFingerprint hashes the TLS configuration jsscan itself offers, not
// anything captured from the wire. It is a SHA-256 over MaxVersion plus our static
// cipher/extension/group lists, so it is constant per binary: two jsscan builds
// always agree, and the value can never be compared against another client's JA3.
// Research 25 (research/2026-10-23/25-tls-ja4.md) proved the old "JA3" name wrong;
// the field keeps the ja3 JSON key for stored-row compatibility, and a wire-derived
// JA4S would need a recording net.Conn — deferred, not half-built here.
func clientConfigFingerprint(config *tls.Config) string {
	cipherSuites := []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	}

	// Extension numbers per the IANA TLS extensions registry; 0x0016, 0x0017, 0x0018
	// and 0x0023 were mislabelled before (they are encrypt_then_mac,
	// extended_master_secret, signed_certificate_timestamp and session_ticket).
	extensions := []uint16{
		0x0000, // server_name
		0x000a, // supported_groups
		0x000b, // ec_point_formats
		0x000d, // signature_algorithms
		0x0010, // application_layer_protocol_negotiation
		0x0016, // encrypt_then_mac
		0x0017, // extended_master_secret
		0x0018, // signed_certificate_timestamp
		0x0023, // session_ticket
	}

	groups := []uint16{
		0x001d, // X25519
		0x0017, // P-256
		0x0018, // P-384
		0x0019, // P-521
	}

	var parts []string
	parts = append(parts, fmt.Sprintf("%d", config.MaxVersion))
	parts = append(parts, joinUint16(cipherSuites))
	parts = append(parts, joinUint16(extensions))
	parts = append(parts, joinUint16(groups))
	parts = append(parts, "0")

	data := strings.Join(parts, ",")
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// serverHelloFingerprint hashes the negotiated version and cipher suite. It is not
// a JA3S either (that is MD5 over the full ServerHello parameter list); it is a
// short identity of what the server picked for this handshake.
func serverHelloFingerprint(state tls.ConnectionState) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("%d", state.Version))
	parts = append(parts, fmt.Sprintf("%d", state.CipherSuite))
	parts = append(parts, "0")
	parts = append(parts, "0")

	data := strings.Join(parts, ",")
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

func joinUint16(arr []uint16) string {
	parts := make([]string, len(arr))
	for i, v := range arr {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, "-")
}

func QueryCTLogs(ctx context.Context, domain string) ([]CTLogEntry, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "jsscan/1.0")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var entries []struct {
		IssuerName   string `json:"issuer_name"`
		NotBefore    string `json:"not_before"`
		NotAfter     string `json:"not_after"`
		CommonName   string `json:"common_name"`
		NameValue    string `json:"name_value"`
		SerialNumber string `json:"serial_number"`
		ID           int    `json:"id"`
		EntryURL     string `json:"entry_url"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}

	var results []CTLogEntry
	seen := make(map[string]bool)
	for _, e := range entries {
		key := e.SerialNumber + "|" + e.CommonName
		if seen[key] {
			continue
		}
		seen[key] = true

		dnsNames := []string{}
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimSpace(name)
			if name != "" && name != e.CommonName {
				dnsNames = append(dnsNames, name)
			}
		}

		results = append(results, CTLogEntry{
			IssuerName:   e.IssuerName,
			NotBefore:    e.NotBefore,
			NotAfter:     e.NotAfter,
			CommonName:   e.CommonName,
			DNSNames:     dnsNames,
			SerialNumber: e.SerialNumber,
			LogID:        fmt.Sprintf("%d", e.ID),
			EntryURL:     e.EntryURL,
		})
	}

	return results, nil
}

func AnalyzeTLSWithCT(ctx context.Context, host string, port int) (*TLSInfo, []CTLogEntry, error) {
	tlsInfo, err := AnalyzeTLS(ctx, host, port)
	if err != nil {
		return nil, nil, err
	}

	var ctEntries []CTLogEntry
	if len(tlsInfo.Certificates) > 0 {
		domain := tlsInfo.Certificates[0].DNSNames[0]
		if domain != "" {
			ctEntries, _ = QueryCTLogs(ctx, domain)
		}
	}

	return tlsInfo, ctEntries, nil
}
