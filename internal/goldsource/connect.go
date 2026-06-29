package goldsource

import (
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

type Connector struct {
	serverAddr string
	port       int
	conn       *net.UDPConn
}

func NewConnector(addr string, port int) *Connector {
	return &Connector{
		serverAddr: addr,
		port:       port,
	}
}

func (c *Connector) Run(ticket []byte, playerName string) {
	for {
		if err := c.connect(ticket, playerName); err != nil {
			log.Printf("connect failed: %v, retrying in 10s...", err)
			time.Sleep(10 * time.Second)
			continue
		}

		log.Printf("connected, monitoring player status every 30s...")
		for {
			time.Sleep(30 * time.Second)
			online, err := c.checkPlayer(playerName)
			if err != nil {
				log.Printf("check player failed: %v, reconnecting...", err)
				break
			}
			if !online {
				log.Printf("player '%s' no longer in server, reconnecting...", playerName)
				break
			}
		}

		c.Close()
		time.Sleep(5 * time.Second)
	}
}

func (c *Connector) connect(ticket []byte, playerName string) error {
	addr := fmt.Sprintf("%s:%d", c.serverAddr, c.port)
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", addr, err)
	}

	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	c.conn = conn
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	log.Printf("requesting challenge from %s...", addr)
	challenge, err := doChallenge(conn)
	if err != nil {
		conn.Close()
		return fmt.Errorf("challenge: %w", err)
	}
	log.Printf("challenge received: %s", challenge)

	log.Printf("sending connect packet...")
	response, err := doConnect(conn, challenge, ticket, playerName)
	if err != nil {
		conn.Close()
		return fmt.Errorf("connect: %w", err)
	}
	log.Printf("server response: %s", response)

	conn.SetReadDeadline(time.Time{})
	return nil
}

func doChallenge(conn *net.UDPConn) (string, error) {
	req := []byte("\xff\xff\xff\xffgetchallenge steam\n")
	if _, err := conn.Write(req); err != nil {
		return "", fmt.Errorf("send challenge: %w", err)
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		return "", fmt.Errorf("recv challenge: %w", err)
	}

	data := buf[:n]
	if len(data) < 5 || data[0] != 0xff || data[1] != 0xff || data[2] != 0xff || data[3] != 0xff {
		return "", fmt.Errorf("bad challenge header: %x", data[:4])
	}
	if data[4] != 'A' {
		return "", fmt.Errorf("expected challenge response, got %c", data[4])
	}

	parts := strings.Fields(string(data[5:]))
	if len(parts) < 2 {
		return "", fmt.Errorf("malformed challenge: %s", string(data[5:]))
	}
	return parts[1], nil
}

func doConnect(conn *net.UDPConn, challenge string, ticket []byte, playerName string) (string, error) {
	protinfo := fmt.Sprintf("\\prot\\3\\unique\\-1\\raw\\steam\\cdkey\\%s", ticketHash(ticket))
	userinfo := fmt.Sprintf("\\name\\%s\\rate\\100000\\cl_updaterate\\102", playerName)

	connectStr := fmt.Sprintf("\xff\xff\xff\xffconnect 48 %s \"%s\" \"%s\"\n", challenge, protinfo, userinfo)
	packet := append([]byte(connectStr), ticket...)

	if _, err := conn.Write(packet); err != nil {
		return "", fmt.Errorf("send connect: %w", err)
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return "", fmt.Errorf("recv connect response: %w", err)
	}

	data := buf[:n]
	if len(data) < 5 {
		return "", fmt.Errorf("short response: %d bytes", len(data))
	}
	if data[0] != 0xff || data[1] != 0xff || data[2] != 0xff || data[3] != 0xff {
		return "", fmt.Errorf("bad response header: %x", data[:4])
	}

	switch data[4] {
	case 'B':
		return string(data[5:]), nil
	case '9':
		msg := ""
		if len(data) > 5 {
			msg = string(data[5:])
		}
		return "", fmt.Errorf("connection rejected: %s", msg)
	case 'L':
		return "", fmt.Errorf("redirect to: %s", string(data[5:]))
	default:
		return "", fmt.Errorf("unexpected response: %c", data[4])
	}
}

func ticketHash(ticket []byte) string {
	if len(ticket) == 0 {
		return "00000000000000000000000000000000"
	}
	h := 0
	for _, b := range ticket {
		h = h*31 + int(b)
	}
	return fmt.Sprintf("%08x%08x%08x%08x", h, h^0xFFFFFFFF, h<<1, h>>1)[:32]
}

func (c *Connector) queryPlayers() ([]string, error) {
	addr := fmt.Sprintf("%s:%d", c.serverAddr, c.port)
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	// Send A2S_PLAYER with challenge = -1
	req := []byte{0xff, 0xff, 0xff, 0xff, 'U', 0xff, 0xff, 0xff, 0xff}
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("send player query: %w", err)
	}

	buf := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("recv player response: %w", err)
	}
	data := buf[:n]

	if n >= 5 && data[4] == 'A' {
		challenge := data[5:9]
		if len(challenge) < 4 {
			return nil, fmt.Errorf("short challenge: %x", challenge)
		}
		req2 := []byte{0xff, 0xff, 0xff, 0xff, 'U'}
		req2 = append(req2, challenge...)
		if _, err := conn.Write(req2); err != nil {
			return nil, fmt.Errorf("send retry: %w", err)
		}
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err = conn.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("recv retry: %w", err)
		}
		data = buf[:n]
	}

	if n < 6 || data[4] != 'D' {
		return nil, fmt.Errorf("bad response: type=%c n=%d first=%x", data[4], n, data[:min(n, 16)])
	}

	count := int(data[5])
	pos := 6
	var players []string

	for i := 0; i < count; i++ {
		if pos >= n {
			break
		}
		if pos < n {
			pos++ // skip index byte
		}

		end := pos
		for end < n && data[end] != 0 {
			end++
		}
		if end < n {
			name := string(data[pos:end])
			players = append(players, name)
			pos = end + 1
			pos += 8 // skip score + duration
		}
	}

	return players, nil
}

func (c *Connector) checkPlayer(name string) (bool, error) {
	players, err := c.queryPlayers()
	if err != nil {
		return false, err
	}
	for _, p := range players {
		if strings.EqualFold(p, name) {
			return true, nil
		}
	}
	return false, nil
}

func (c *Connector) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
