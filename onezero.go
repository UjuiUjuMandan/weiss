package weiss

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

type OneZeroReq struct {
	name string
}

type OneZeroRes struct {
	Answer []Answer
}

type Question struct {
	Name string `json:"name"`
	Type int    `json:"type"`
}

type Answer struct {
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

var (
	PIXIV_API_IP = "210.140.139.155"

	defaultDohServers = []string{
		"https://77.88.8.1/dns-query", // https://dns.yandex.com
		"https://77.88.8.8/dns-query",
		"https://130.59.31.248/dns-query", // https://portal.switch.ch/pub/public-dns
		"https://130.59.31.251/dns-query",
	}

	dohClient = &http.Client{
		Timeout: 5 * time.Second,
	}
)

func buildDNSQuery(name string) []byte {
	buf := []byte{
		0x00, 0x01, // ID
		0x01, 0x00, // Flags: QR=0 RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT=0
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x00, // ARCOUNT=0
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00, // root label
		0x00, 0x01, // QTYPE=A
		0x00, 0x01) // QCLASS=IN
	return buf
}

// compression pointer
func skipDNSName(data []byte, offset int) (int, error) {
	for {
		if offset >= len(data) {
			return 0, fmt.Errorf("truncated DNS name")
		}
		b := data[offset]
		if b == 0 {
			return offset + 1, nil
		}
		if b&0xC0 == 0xC0 {
			return offset + 2, nil
		}
		offset += 1 + int(b)
	}
}

func parseDNSResponse(data []byte) (*OneZeroRes, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("DNS response too short: %d bytes", len(data))
	}
	qdcount := int(binary.BigEndian.Uint16(data[4:6]))
	ancount := int(binary.BigEndian.Uint16(data[6:8]))

	offset := 12
	for i := 0; i < qdcount; i++ {
		var err error
		offset, err = skipDNSName(data, offset)
		if err != nil {
			return nil, err
		}
		offset += 4 // QTYPE + QCLASS
	}

	res := &OneZeroRes{}
	for i := 0; i < ancount; i++ {
		var err error
		offset, err = skipDNSName(data, offset)
		if err != nil {
			return nil, err
		}
		if offset+10 > len(data) {
			return nil, fmt.Errorf("truncated DNS answer record")
		}
		rtype := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		ttl := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		rdlen := int(binary.BigEndian.Uint16(data[offset+8 : offset+10]))
		offset += 10
		if offset+rdlen > len(data) {
			return nil, fmt.Errorf("truncated RDATA")
		}
		if rtype == 1 && rdlen == 4 {
			ip := fmt.Sprintf("%d.%d.%d.%d",
				data[offset], data[offset+1], data[offset+2], data[offset+3])
			res.Answer = append(res.Answer, Answer{Type: 1, TTL: ttl, Data: ip})
		}
		offset += rdlen
	}
	return res, nil
}

func fetchDoH(serverURL, name string) (*OneZeroRes, error) {
	query := buildDNSQuery(name)
	req, err := http.NewRequest("POST", serverURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return parseDNSResponse(body)
}

func fetchUDP(name string) (*OneZeroRes, error) {
	query := buildDNSQuery(name + ".cdn.cloudflare.net")

	conn, err := net.DialTimeout("udp", "1.1.1.1:53", 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return parseDNSResponse(buf[:n])
}

func filterCloudflareIPs(res *OneZeroRes) *OneZeroRes {
	for i := range res.Answer {
		ip := res.Answer[i].Data
		if strings.HasPrefix(ip, "104.") || strings.HasPrefix(ip, "172.") {
			res.Answer[i].Data = PIXIV_API_IP
		}
	}
	return res
}

func (oneZeroReq *OneZeroReq) fetch(primaryDoh string) (*OneZeroRes, error) {
	queryName := oneZeroReq.name
	if strings.HasSuffix(queryName, ".pixiv.net") {
		queryName = "pixiv.net"
	}

	log.Printf("DoH lookup: %s", queryName)

	servers := make([]string, 0, len(defaultDohServers)+1)
	if primaryDoh != "" {
		servers = append(servers, primaryDoh)
	}
	servers = append(servers, defaultDohServers...)

	for _, srv := range servers {
		res, err := fetchDoH(srv, queryName)
		if err != nil {
			log.Printf("DoH %s error: %v", srv, err)
			continue
		}
		res = filterCloudflareIPs(res)
		if len(res.Answer) > 0 {
			return res, err
		}
	}

	log.Printf("UDP lookup: %s", queryName)
	if res, err := fetchUDP(queryName); err == nil {
		res = filterCloudflareIPs(res)
		if len(res.Answer) > 0 {
			return res, err
		}
	}

	return &OneZeroRes{Answer: []Answer{{Data: PIXIV_API_IP, TTL: 50, Type: 1}}}, nil
}

func (oneZeroReq *OneZeroReq) PrePare(doh string) (*string, error) {
	res, err := oneZeroReq.fetch(doh)
	if err != nil {
		return nil, err
	}
	for _, item := range res.Answer {
		if item.Type != 1 {
			continue
		}
		conn, err := net.Dial("tcp", item.Data+":443")
		if err != nil {
			continue
		}
		OneZeroCache.Data[oneZeroReq.name] = item.Data
		conn.Close()
		return &item.Data, nil
		break
	}
	return nil, err
}
