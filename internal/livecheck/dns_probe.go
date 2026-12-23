package livecheck

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"github.com/lustresense/secopt/internal/model"
)

func probeDNS(ctx context.Context, domain, dnsServer string, metas map[string]model.RuleMeta) []model.Finding {
	var out []model.Finding

	resolver := net.DefaultResolver
	if dnsServer != "" {
		serverAddr := dnsServer
		if !strings.Contains(serverAddr, ":") {
			serverAddr = net.JoinHostPort(dnsServer, "53")
		}
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, "udp", serverAddr)
			},
		}
	}

	// LIVE-DNS-001: SPF
	if txts, err := resolver.LookupTXT(ctx, domain); err == nil {
		hasSPF := false
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				hasSPF = true
				break
			}
		}
		if !hasSPF {
			out = append(out, liveFinding(metas["LIVE-DNS-001"], domain, "no v=spf1 TXT record"))
		}
	}

	// LIVE-DNS-002: DMARC
	dmarcHost := "_dmarc." + domain
	if txts, err := resolver.LookupTXT(ctx, dmarcHost); err == nil {
		ok := false
		for _, t := range txts {
			tl := strings.ToLower(t)
			if strings.Contains(tl, "v=dmarc1") && (strings.Contains(tl, "p=quarantine") || strings.Contains(tl, "p=reject")) {
				ok = true
				break
			}
		}
		if !ok {
			out = append(out, liveFinding(metas["LIVE-DNS-002"], dmarcHost, "missing/weak DMARC policy"))
		}
	} else {
		out = append(out, liveFinding(metas["LIVE-DNS-002"], dmarcHost, "no _dmarc TXT record"))
	}

	// LIVE-DNS-003: CAA via pure Go stdlib UDP wire query (type 257).
	if caas := lookupCAARecords(domain, dnsServer); len(caas) > 0 {
		if finding := EvaluateCAARecords(domain, caas, metas["LIVE-DNS-003"]); finding != nil {
			out = append(out, *finding)
		}
	}
	return out
}

// EvaluateCAARecords checks CAA values against Blueprint Pitfall #10.
func EvaluateCAARecords(domain string, caas []string, meta model.RuleMeta) *model.Finding {
	joined := strings.ToLower(strings.Join(caas, " "))
	hasDigiCert := strings.Contains(joined, "digicert.com")
	hasUniversal := strings.Contains(joined, "letsencrypt.org") ||
		strings.Contains(joined, "pki.goog") ||
		strings.Contains(joined, "ssl.com") ||
		strings.Contains(joined, "sectigo.com")
	if hasDigiCert && !hasUniversal {
		f := liveFinding(meta, domain, strings.Join(caas, "; "))
		return &f
	}
	return nil
}

// lookupCAARecords sends a minimal DNS wire query for RR type 257 (CAA).
func lookupCAARecords(domain, dnsServer string) []string {
	server := dnsServer
	if server == "" {
		server = "1.1.1.1:53"
	} else if !strings.Contains(server, ":") {
		server = net.JoinHostPort(server, "53")
	}
	query := buildDNSQuery(domain, 257)
	if len(query) == 0 {
		return nil
	}
	conn, err := net.DialTimeout("udp", server, 4*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return nil
	}
	return parseDNSCAAResponse(buf[:n])
}

func buildDNSQuery(domain string, qtype uint16) []byte {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil
	}
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x5EC0)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	pkt = append(pkt, hdr...)
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	pkt = append(pkt, tail...)
	return pkt
}

func parseDNSCAAResponse(pkt []byte) []string {
	if len(pkt) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		off = skipDNSName(pkt, off)
		if off < 0 || off+4 > len(pkt) {
			return nil
		}
		off += 4
	}
	var out []string
	for i := 0; i < anCount; i++ {
		off = skipDNSName(pkt, off)
		if off < 0 || off+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			break
		}
		if rtype == 257 && rdlen > 2 {
			// CAA wire format: flags (1) + taglen (1) + tag + value
			tagLen := int(pkt[off+1])
			if 2+tagLen <= rdlen {
				tag := string(pkt[off+2 : off+2+tagLen])
				val := string(pkt[off+2+tagLen : off+rdlen])
				out = append(out, tag+" "+val)
			}
		}
		off += rdlen
	}
	return out
}

func skipDNSName(pkt []byte, off int) int {
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			return off + 1
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(pkt) {
				return -1
			}
			return off + 2
		}
		off += 1 + l
	}
	return -1
}
