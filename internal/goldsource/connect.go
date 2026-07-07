package goldsource

import (
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

type Connector struct {
	serverAddr string
	port       int
	conn       *net.UDPConn
	netChan    *netChan
}

type ServerInfo struct {
	Challenge  string
	SteamID    uint64
	Secure     bool
	IP         string
	Port       int
}

func NewConnector(addr string, port int) *Connector {
	return &Connector{
		serverAddr: addr,
		port:       port,
	}
}

func (c *Connector) GetServerInfo() (*ServerInfo, error) {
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

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	log.Printf("requesting challenge from %s...", addr)
	challenge, steamID, err := doChallenge(conn)
	if err != nil {
		return nil, fmt.Errorf("challenge: %w", err)
	}
	log.Printf("challenge=%s serverSteamID=%d", challenge, steamID)

	return &ServerInfo{
		Challenge: challenge,
		SteamID:   steamID,
		IP:        c.serverAddr,
		Port:      c.port,
	}, nil
}

func (c *Connector) Connect(ticket []byte, serverInfo *ServerInfo, playerName string) error {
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

	log.Printf("sending connect packet...")
	response, err := doConnect(conn, serverInfo.Challenge, ticket, playerName)
	if err != nil {
		conn.Close()
		return fmt.Errorf("connect: %w", err)
	}
	log.Printf("server response: %s", response)

	nc := newNetChan(conn, udpAddr)
	c.netChan = nc
	go nc.Run()

	return nil
}

func (c *Connector) Run(ticket []byte, playerName string) {
	for {
		serverInfo, err := c.GetServerInfo()
		if err != nil {
			log.Printf("get server info failed: %v, retrying in 5s...", err)
			time.Sleep(5 * time.Second)
			continue
		}

		if err := c.Connect(ticket, serverInfo, playerName); err != nil {
			log.Printf("connect failed: %v, retrying in 5s...", err)
			time.Sleep(5 * time.Second)
			continue
		}

		log.Printf("connected, waiting for keep-alive to end...")
		<-c.netChan.ended
		log.Printf("keep-alive ended, reconnecting in 2s...")
		time.Sleep(2 * time.Second)
	}
}

func (c *Connector) Close() error {
	if c.netChan != nil {
		c.netChan.Close()
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func doChallenge(conn *net.UDPConn) (challenge string, serverSteamID uint64, err error) {
	req := []byte("\xff\xff\xff\xffgetchallenge steam\n")
	if _, err := conn.Write(req); err != nil {
		return "", 0, fmt.Errorf("send challenge: %w", err)
	}

	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		return "", 0, fmt.Errorf("recv challenge: %w", err)
	}

	data := buf[:n]
	if len(data) < 5 || data[0] != 0xff || data[1] != 0xff || data[2] != 0xff || data[3] != 0xff {
		return "", 0, fmt.Errorf("bad challenge header: %x", data[:4])
	}
	if data[4] != 'A' {
		return "", 0, fmt.Errorf("expected challenge response, got %c", data[4])
	}

	// Format: A00000000 <challenge> 3 <steamid> <secure>\n
	parts := strings.Fields(string(data[5:]))
	if len(parts) < 4 {
		return "", 0, fmt.Errorf("malformed challenge: %s", string(data[5:]))
	}
	challenge = parts[1]
	steamID, parseErr := strconv.ParseUint(parts[3], 10, 64)
	if parseErr != nil {
		return "", 0, fmt.Errorf("parse server steamid: %w", parseErr)
	}
	return challenge, steamID, nil
}

func doConnect(conn *net.UDPConn, challenge string, ticket []byte, playerName string) (string, error) {
	cdkey := "f1e37b614b34b9b151c508578884c4ba"
	protinfo := fmt.Sprintf("\\prot\\3\\unique\\-1\\raw\\steam\\cdkey\\%s", cdkey)
	userinfo := fmt.Sprintf("\\_cl_autowepswitch\\1\\bottomcolor\\6\\cl_dlmax\\1024\\cl_lc\\1\\cl_lw\\1\\cl_updaterate\\101\\model\\gordon\\name\\%s\\topcolor\\30\\boost\\1\\_vgui_menus\\0\\_ah\\0\\lang\\cn\\rate\\50000", playerName)

	connectStr := fmt.Sprintf("\xff\xff\xff\xffconnect 48 %s \"%s\" \"%s\"\n", challenge, protinfo, userinfo)
	packet := append([]byte(connectStr), ticket...)

	log.Printf("connect packet (%d bytes):\n%x", len(packet), packet)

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

func (c *Connector) QueryPlayers() ([]string, error) {
	addr := fmt.Sprintf("%s:%d", c.serverAddr, c.port)
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", addr, err)
	}

	queryConn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer queryConn.Close()
	queryConn.SetReadDeadline(time.Now().Add(3 * time.Second))

	req := []byte{0xff, 0xff, 0xff, 0xff, 'U', 0xff, 0xff, 0xff, 0xff}
	if _, err := queryConn.Write(req); err != nil {
		return nil, fmt.Errorf("send player query: %w", err)
	}

	buf := make([]byte, 4096)
	n, err := queryConn.Read(buf)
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
		queryConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := queryConn.Write(req2); err != nil {
			return nil, fmt.Errorf("send retry: %w", err)
		}
		n, err = queryConn.Read(buf)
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
		idx := data[pos]
		pos++

		end := pos
		for end < n && data[end] != 0 {
			end++
		}
		if end >= n {
			break
		}
		name := string(data[pos:end])
		players = append(players, name)
		pos = end + 1

		if pos+4 > n {
			break
		}
		score := int32(binary.LittleEndian.Uint32(data[pos:]))
		pos += 4

		if pos+4 > n {
			break
		}
		duration := math.Float32frombits(binary.LittleEndian.Uint32(data[pos:]))
		pos += 4

		auth := ""
		if pos < n && data[pos] != 0 {
			end := pos
			for end < n && data[end] != 0 {
				end++
			}
			auth = string(data[pos:end])
			pos = end + 1
		}
		log.Printf("player[%d]: name=%s score=%d duration=%.2f auth=%q", idx, name, score, duration, auth)
	}

	return players, nil
}

func (c *Connector) CheckPlayer(name string) (bool, error) {
	players, err := c.QueryPlayers()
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
