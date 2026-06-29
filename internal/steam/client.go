package steam

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Transport interface {
	sendProtobuf(msgType int32, header, body []byte) error
	sendServiceCall(apiInterface, apiMethod string, apiVersion int, body []byte) ([]byte, error)
	sendMessageWithJob(msgType int32, header []byte, body []byte) ([]byte, error)
	SetMessageHandler(handler func(msgType int32, body []byte))
	SetDisconnectHandler(handler func())
	close()
}

type Client struct {
	transport          Transport
	username           string
	password           string
	twoFactor          string
	authCode           string
	cmConfigPath       string
	refreshToken       string
	accessToken        string
	tokenPath          string
	steamID            uint64
	sessionID          int32
	publicIP           uint32
	heartbeatInterval  int32

	gcTokens       []string
	tokenMu        sync.Mutex
	ownershipTicket []byte
	connectTimes   int
	cmConnectTime  time.Time
	authTicket     []byte

	logonCh   chan error
}

func NewClient(username, password, twoFactor, authCode, cmConfigPath string) *Client {
	return &Client{
		username:     username,
		password:     password,
		twoFactor:    twoFactor,
		authCode:     authCode,
		cmConfigPath: cmConfigPath,
		logonCh:      make(chan error, 1),
	}
}

func (c *Client) Connect() error {
	return c.ConnectWebSocket()
}

func (c *Client) ConnectWebSocket() error {
	addrs := getWSList(c.cmConfigPath)
	log.Printf("fetched %d WebSocket CM addresses", len(addrs))
	for i := 0; i < 3; i++ {
		addr := pickRandom(addrs)
		t := newWSTransport()
		if err := t.connect(addr); err != nil {
			log.Printf("connect to %s failed: %v, retrying...", addr, err)
			continue
		}
		c.transport = t
		c.transport.SetMessageHandler(c.handleMessage)
		c.cmConnectTime = time.Now()
		return nil
	}
	return fmt.Errorf("failed to connect to any CM server")
}

func (c *Client) ConnectTCP() error {
	// Get TCP CM addresses from config or API fallback
	var addrs []string
	if c.cmConfigPath != "" {
		addrs = readCMConfig(c.cmConfigPath)
	}
	if len(addrs) == 0 {
		a, err := fetchTCPList()
		if err == nil && len(a) > 0 {
			addrs = a
		}
	}
	if len(addrs) == 0 {
		addrs = []string{
			"155.133.252.40:27017",
			"162.254.196.84:27017",
			"155.133.226.74:27017",
		}
	}

	log.Printf("fetched %d TCP CM addresses", len(addrs))
	for i := 0; i < 3; i++ {
		addr := pickRandom(addrs)
		t := newTCPTransport()
		host, port := splitHostPort(addr)
		if err := t.connect(host, port); err != nil {
			log.Printf("tcp connect to %s failed: %v, retrying...", addr, err)
			continue
		}
		c.transport = t
		t.SetMessageHandler(c.handleMessage)
		c.cmConnectTime = time.Now()
		return nil
	}
	return fmt.Errorf("failed to connect to any CM server")
}

func (c *Client) handleMessage(msgType int32, body []byte) {
	switch msgType {
	case k_EMsgClientLogOnResponse:
		c.handleLogOnResponse(body)
	case k_EMsgClientGameConnectTokens:
		c.handleGameConnectTokens(body)
	case k_EMsgClientLoggedOff:
		log.Printf("logged off by steam")
	case k_EMsgClientAccountInfo:
	case k_EMsgClientNewLoginKey:
	case k_EMsgClientAuthListAck:
		log.Printf("auth list acknowledged by steam")
	case k_EMsgClientTicketAuthComplete:
		log.Printf("auth ticket has been authenticated")
	case 5501: // ClientServersAvailable
	case 5456: // ClientEmailAddrInfo
	case 767:  // ClientFriendsList
	case 5587: // ClientPlayerNicknameList
	case 780:  // ClientLicenseList
	case 5528: // ClientWalletInfoUpdate
	case 9600: // unknown
	case 5553: // unknown
	case 5430: // ClientIsLimitedAccount
	case 146:  // ServiceMethod
	default:
	}
}

func (c *Client) handleLogOnResponse(data []byte) {
	r := &protoReader{data: data}
	var eresult int32
	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 1:
			eresult = r.int32_()
		case 3:
			c.heartbeatInterval = r.int32_()
		case 6:
			_ = r.varint()
		case 8:
			c.sessionID = r.int32_()
		case 9:
			c.publicIP = r.uint32_()
		default:
			r.skipField(wt)
		}
	}
	if eresult == 1 {
		c.logonCh <- nil
	} else {
		c.logonCh <- fmt.Errorf("logon failed: eresult=%d", eresult)
	}
}

func (c *Client) handleGameConnectTokens(data []byte) {
	r := &protoReader{data: data}
	count := 0
	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 1:
			token := r.string_()
			c.tokenMu.Lock()
			c.gcTokens = append(c.gcTokens, token)
			c.tokenMu.Unlock()
			count++
		case 2:
			_ = r.int32_()
		default:
			r.skipField(wt)
		}
	}
	log.Printf("received %d game connect tokens (total: %d)", count, len(c.gcTokens))
}

func (c *Client) Logon() error {
	if c.refreshToken != "" {
		return c.loginWithToken()
	}

	// ClientHello must be sent before any service calls
	if err := c.sendClientHello(); err != nil {
		return fmt.Errorf("send client hello: %w", err)
	}

	log.Printf("getting RSA key for account %s...", c.username)
	rsaResp, err := c.getPasswordRSAPublicKey()
	if err != nil {
		return fmt.Errorf("get rsa key: %w", err)
	}

	encPass, err := encryptPassword(c.password, rsaResp.publicKeyMod, rsaResp.publicKeyExp)
	if err != nil {
		return fmt.Errorf("encrypt password: %w", err)
	}

	log.Printf("beginning auth session...")
	sessionResp, err := c.beginAuthSessionViaCredentials(encPass, rsaResp.timestamp)
	if err != nil {
		return fmt.Errorf("begin auth session: %w", err)
	}

	c.steamID = sessionResp.steamID
	log.Printf("auth session started, steamid=%d, need confirmations=%v", c.steamID, sessionResp.allowedConfirmations)

	if len(sessionResp.allowedConfirmations) > 0 {
		for _, conf := range sessionResp.allowedConfirmations {
			switch conf.confirmationType {
			case 2:
				code := c.authCode
				if code == "" {
					fmt.Fprintf(os.Stderr, "email auth code required (check %s): ", conf.message)
					code = readLine()
				}
				if err := c.submitSteamGuardCode(sessionResp.clientID, code, 2); err != nil {
					return fmt.Errorf("submit email code: %w", err)
				}
			case 3:
				code := c.twoFactor
				if code == "" {
					fmt.Print("2FA code required (enter from authenticator app): ")
					code = readLine()
				}
				if err := c.submitSteamGuardCode(sessionResp.clientID, code, 3); err != nil {
					return fmt.Errorf("submit 2FA code: %w", err)
				}
			case 4:
				log.Printf("please approve the login in your Steam mobile app")
			case 5:
				log.Printf("please check your email and approve the login")
			}
		}
	}

	if err := c.pollForResult(sessionResp.clientID, sessionResp.requestID, sessionResp.interval); err != nil {
		return err
	}

	// Save token before switching to game connection
	if c.tokenPath != "" {
		c.SaveToken(c.tokenPath)
	}

	// Close auth connection, open fresh for game session
	c.transport.close()
	c.transport = nil
	return c.loginWithToken()
}

func (c *Client) SetTokenPath(path string) {
	c.tokenPath = path
}

func (c *Client) sendClientHello() error {
	h := &protoWriter{}
	h.fixed64(1, 0)
	body := &protoWriter{}
	body.uint32(1, 65580)
	return c.transport.sendProtobuf(k_EMsgClientHello, h.buf, body.buf)
}

func (c *Client) loginWithToken() error {
	if c.refreshToken == "" {
		return fmt.Errorf("no refresh token available")
	}

	// Create fresh TCP connection if needed
	if c.transport == nil {
		log.Printf("establishing new TCP connection for game session...")
		t := newTCPTransport()
		tcpAddrs := hardcodedTCPFallback
		if len(tcpAddrs) == 0 {
			return fmt.Errorf("no TCP CM addresses")
		}
		host, port := splitHostPort(tcpAddrs[0])
		if err := t.connect(host, port); err != nil {
			return fmt.Errorf("tcp connect: %w", err)
		}
		t.SetMessageHandler(c.handleMessage)
		c.transport = t
	}

	log.Printf("logging on with access token...")

	if err := c.sendClientHello(); err != nil {
		return fmt.Errorf("send client hello: %w", err)
	}

	time.Sleep(100 * time.Millisecond)

	h := &protoWriter{}
	h.fixed64(1, c.steamID)
	h.int32(2, 0)
	h.fixed64(3, ^uint64(0))
	h.fixed64(4, ^uint64(0))

	body := &protoWriter{}
	body.uint32(1, 65580)
	body.bool(102, true)
	body.string_(108, c.refreshToken)
	mid := machineID(c.username)
	if len(mid) > 0 {
		body.bytes(30, mid)
	}

	if err := c.transport.sendProtobuf(k_EMsgClientLogon, h.buf, body.buf); err != nil {
		return fmt.Errorf("send logon: %w", err)
	}

	if err := <-c.logonCh; err != nil {
		c.transport.close()
		c.transport = nil
		return fmt.Errorf("logon response: %w", err)
	}

	log.Printf("session established, sessionID=%d", c.sessionID)
	go c.heartbeat()
	return nil
}

func (c *Client) SetGamePlayed(appID uint32) error {
	h := &protoWriter{}
	h.int32(2, c.sessionID)
	h.fixed64(1, c.steamID)

	sub := &protoWriter{}
	sub.fixed64(1, uint64(appID))

	body := &protoWriter{}
	body.bytes(1, sub.buf)

	return c.transport.sendProtobuf(k_EMsgClientGamesPlayed, h.buf, body.buf)
}

func (c *Client) GetAuthTicket(appID uint32) ([]byte, error) {
	if len(c.gcTokens) == 0 {
		log.Printf("waiting for GC tokens...")
		for i := 0; i < 30; i++ {
			time.Sleep(time.Second)
			c.tokenMu.Lock()
			hasTokens := len(c.gcTokens) > 0
			c.tokenMu.Unlock()
			if hasTokens {
				break
			}
		}
		if len(c.gcTokens) == 0 {
			return nil, fmt.Errorf("no GC tokens available")
		}
	}

	if len(c.ownershipTicket) == 0 {
		log.Printf("requesting ownership ticket for app %d...", appID)
		var ticket []byte
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			ticket, err = c.requestOwnershipTicket(appID)
			if err == nil {
				break
			}
			log.Printf("request ownership ticket attempt %d failed: %v", attempt+1, err)
			if attempt < 2 {
				time.Sleep(2 * time.Second)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("request ownership ticket: %w", err)
		}
		c.ownershipTicket = ticket
	}

	ticket := c.buildAuthSessionTicket(appID)
	if ticket == nil {
		return nil, fmt.Errorf("build auth session ticket failed")
	}

	log.Printf("sending auth list to steam...")
	if err := c.sendAuthList(appID, ticket); err != nil {
		return nil, fmt.Errorf("send auth list: %w", err)
	}

	c.authTicket = ticket
	log.Printf("auth ticket ready, size=%d bytes", len(ticket))
	return ticket, nil
}

func (c *Client) requestOwnershipTicket(appID uint32) ([]byte, error) {
	h := &protoWriter{}
	h.int32(2, c.sessionID)
	h.fixed64(1, c.steamID)

	body := &protoWriter{}
	body.uint32(1, appID)

	resp, err := c.transport.sendMessageWithJob(k_EMsgClientGetAppOwnershipTicket, h.buf, body.buf)
	if err != nil {
		return nil, err
	}

	r := &protoReader{data: resp}
	var ticketData []byte
	var eresult int32
	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 1:
			eresult = r.int32_()
		case 2:
			ticketData = []byte(r.string_())
		default:
			r.skipField(wt)
		}
	}
	if len(ticketData) == 0 {
		return nil, fmt.Errorf("empty ownership ticket (eresult=%d)", eresult)
	}
	log.Printf("ownership ticket received: %d bytes", len(ticketData))
	return ticketData, nil
}

func (c *Client) buildAuthSessionTicket(appID uint32) []byte {
	c.tokenMu.Lock()
	if len(c.gcTokens) == 0 {
		c.tokenMu.Unlock()
		return nil
	}
	token := c.gcTokens[0]
	c.gcTokens = c.gcTokens[1:]
	c.tokenMu.Unlock()

	c.connectTimes++

	buf := &protoWriter{}
	buf.uint32(0, uint32(len(token)))
	buf.buf = append(buf.buf, token...)
	buf.uint32(0, 24)
	buf.uint32(0, 1)
	buf.uint32(0, 2)
	buf.uint32(0, c.publicIP)
	buf.uint32(0, 0)

	elapsed := time.Since(c.cmConnectTime).Milliseconds()
	ts := int64(token[0]) + elapsed
	buf.uint64(0, uint64(ts))
	buf.uint32(0, uint32(c.connectTimes))
	buf.uint32(0, uint32(len(c.ownershipTicket)))
	buf.buf = append(buf.buf, c.ownershipTicket...)

	return buf.buf
}

func (c *Client) sendAuthList(appID uint32, ticket []byte) error {
	h := &protoWriter{}
	h.int32(2, c.sessionID)
	h.fixed64(1, c.steamID)

	body := &protoWriter{}
	body.uint32(1, appID)

	c.tokenMu.Lock()
	body.int32(2, int32(len(c.gcTokens)))
	c.tokenMu.Unlock()

	ticketPart := ticket
	if len(ticketPart) > 52 {
		ticketPart = ticketPart[:52]
	}
	crc := crc32.ChecksumIEEE(ticketPart)

	sub := &protoWriter{}
	sub.uint32(1, 0)
	sub.fixed64(2, 0)
	sub.fixed64(3, uint64(appID))
	sub.uint32(4, uint32(c.sessionID*10+5))
	sub.uint32(5, crc)
	sub.bytes(6, ticketPart)

	body.bytes(3, sub.buf)

	return c.transport.sendProtobuf(k_EMsgClientAuthList, h.buf, body.buf)
}

type rsaKeyResponse struct {
	publicKeyMod string
	publicKeyExp string
	timestamp    string
}

func (c *Client) getPasswordRSAPublicKey() (*rsaKeyResponse, error) {
	body := &protoWriter{}
	body.string_(1, c.username)

	resp, err := c.transport.sendServiceCall("Authentication", "GetPasswordRSAPublicKey", 1, body.buf)
	if err != nil {
		return nil, err
	}

	r := &protoReader{data: resp}
	var result rsaKeyResponse
	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 1:
			result.publicKeyMod = r.string_()
		case 2:
			result.publicKeyExp = r.string_()
		case 3:
			if wt == 0 {
				t := r.varint()
				result.timestamp = fmt.Sprintf("%d", t)
			} else {
				result.timestamp = r.string_()
			}
		default:
			r.skipField(wt)
		}
	}
	log.Printf("rsa key: mod_len=%d exp=%s", len(result.publicKeyMod), result.publicKeyExp)
	return &result, nil
}

type sessionResponse struct {
	clientID             uint64
	requestID            []byte
	interval             float32
	allowedConfirmations []confirmation
	steamID              uint64
}

type confirmation struct {
	confirmationType int32
	message          string
}

func (c *Client) beginAuthSessionViaCredentials(encryptedPassword, timestamp string) (*sessionResponse, error) {
	body := &protoWriter{}
	body.string_(2, c.username)
	body.string_(3, encryptedPassword)
	body.uint64(4, mustParseUint64(timestamp))
	body.bool(5, true)
	body.uint32(6, 1)
	body.uint32(7, 2)
	body.string_(8, "Unknown")

	device := &protoWriter{}
	device.string_(1, "GoIdler")
	device.uint32(2, 1)
	device.int32(3, 51)
	device.uint32(4, 1)

	body.bytes(9, device.buf)

	resp, err := c.transport.sendServiceCall("Authentication", "BeginAuthSessionViaCredentials", 1, body.buf)
	if err != nil {
		return nil, err
	}

	r := &protoReader{data: resp}
	var result sessionResponse
	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 1:
			result.clientID = r.varint()
		case 2:
			result.requestID = []byte(r.string_())
		case 3:
			result.interval = float32(r.varint()) / 1000
			if result.interval < 0.5 {
				result.interval = 1.0
			}
		case 4:
			sub := r.string_()
			subR := &protoReader{data: []byte(sub)}
			for subR.remaining() > 0 {
				f, wt2, ok2 := subR.readField()
				if !ok2 {
					break
				}
				switch f {
				case 1:
					ct := subR.int32_()
					var msg string
					if subR.remaining() > 0 {
						f2, wt3, ok3 := subR.readField()
						if ok3 && f2 == 2 && wt3 == 2 {
							msg = subR.string_()
						}
					}
					result.allowedConfirmations = append(result.allowedConfirmations, confirmation{confirmationType: ct, message: msg})
				case 2:
					_ = subR.string_()
				default:
					subR.skipField(wt2)
				}
			}
		case 5:
			result.steamID = r.varint()
		case 6:
			_ = r.string_()
		default:
			r.skipField(wt)
		}
	}
	return &result, nil
}

func (c *Client) submitSteamGuardCode(clientID uint64, code string, codeType int32) error {
	body := &protoWriter{}
	body.uint64(1, clientID)
	body.fixed64(2, c.steamID)
	body.string_(3, code)
	body.int32(4, codeType)

	_, err := c.transport.sendServiceCall("Authentication", "UpdateAuthSessionWithSteamGuardCode", 1, body.buf)
	return err
}

func (c *Client) pollForResult(clientID uint64, requestID []byte, interval float32) error {
	for i := 0; i < 300; i++ {
		time.Sleep(time.Duration(interval * float32(time.Second)))

		body := &protoWriter{}
		body.uint64(1, clientID)
		body.bytes(2, requestID)

		resp, err := c.transport.sendServiceCall("Authentication", "PollAuthSessionStatus", 1, body.buf)
		if err != nil {
			return fmt.Errorf("poll: %w", err)
		}

		r := &protoReader{data: resp}
		var refreshToken, accessToken, accountName, newGuard string
		var hadRemoteInteraction bool
		for r.remaining() > 0 {
			field, wt, ok := r.readField()
			if !ok {
				break
			}
			switch field {
			case 1:
				_ = r.varint()
			case 2:
				_ = r.string_()
			case 3:
				refreshToken = r.string_()
			case 4:
				accessToken = r.string_()
			case 5:
				hadRemoteInteraction = r.varint() == 1
			case 6:
				accountName = r.string_()
			case 7:
				newGuard = r.string_()
			default:
				r.skipField(wt)
			}
		}

		if refreshToken != "" {
			c.refreshToken = refreshToken
			c.accessToken = accessToken
			log.Printf("login successful! account: %s", accountName)
			if newGuard != "" {
				log.Printf("new steam guard machine token received")
			}
			return nil
		}

		if hadRemoteInteraction {
			log.Printf("remote interaction detected (check your phone/email)...")
		}
	}

	return fmt.Errorf("login timed out after %d polls", 300)
}

func encryptPassword(password, modHex, expStr string) (string, error) {
	if len(modHex) >= 2 && modHex[:2] == "00" {
		modHex = modHex[2:]
	}
	modBytes, err := hex.DecodeString(modHex)
	if err != nil {
		return "", fmt.Errorf("decode modulus hex: %w", err)
	}

	var exp int
	if e, err := strconv.ParseInt(expStr, 16, 0); err != nil {
		return "", fmt.Errorf("parse exponent hex: %s: %w", expStr, err)
	} else {
		exp = int(e)
	}

	pubKey := &rsa.PublicKey{
		N: new(big.Int).SetBytes(modBytes),
		E: exp,
	}

	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pubKey, []byte(password))
	if err != nil {
		return "", fmt.Errorf("rsa encrypt: %w", err)
	}

	return base64.StdEncoding.EncodeToString(encrypted), nil
}

func mustParseUint64(s string) uint64 {
	var v uint64
	fmt.Sscanf(s, "%d", &v)
	return v
}

var stdinReader = bufio.NewReader(os.Stdin)

func readLine() string {
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimSpace(line)
}

func machineID(accountName string) []byte {
	h := sha1.New()
	h.Write([]byte(accountName))
	h.Write([]byte("BB3"))
	bb3 := h.Sum(nil)
	h.Reset()

	h.Write([]byte(accountName))
	h.Write([]byte("FF2"))
	ff2 := h.Sum(nil)
	h.Reset()

	h.Write([]byte(accountName))
	h.Write([]byte("3B3"))
	threeB3 := h.Sum(nil)

	// Simple binary KV format
	id := append([]byte{0x00}, bb3...)
	id = append(id, []byte("FF2")...)
	id = append(id, ff2...)
	id = append(id, []byte("3B3")...)
	id = append(id, threeB3...)
	return id
}

func (c *Client) RefreshToken() string {
	return c.refreshToken
}

func (c *Client) SteamID() uint64 {
	return c.steamID
}

func (c *Client) SessionID() int32 {
	return c.sessionID
}

type tokenData struct {
	RefreshToken string `json:"refresh_token"`
	AccessToken  string `json:"access_token,omitempty"`
	SteamID      uint64 `json:"steam_id"`
	Username     string `json:"username"`
}

func (c *Client) SaveToken(path string) error {
	if c.refreshToken == "" {
		return fmt.Errorf("no refresh token to save")
	}
	data := tokenData{
		RefreshToken: c.refreshToken,
		AccessToken:  c.accessToken,
		SteamID:      c.steamID,
		Username:     c.username,
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal token: %w", err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		return fmt.Errorf("write token file: %w", err)
	}
	log.Printf("token saved to %s (steamid=%d)", path, c.steamID)
	return nil
}

func (c *Client) LoadToken(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read token file: %w", err)
	}
	var data tokenData
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("unmarshal token: %w", err)
	}
	if data.RefreshToken == "" {
		return fmt.Errorf("token file has no refresh_token")
	}
	c.refreshToken = data.RefreshToken
	c.accessToken = data.AccessToken
	c.steamID = data.SteamID
	c.username = data.Username
	return nil
}

func (c *Client) Close() error {
	if c.transport != nil {
		c.transport.close()
	}
	return nil
}

func (c *Client) heartbeat() {
	interval := time.Duration(c.heartbeatInterval) * time.Second
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		h := &protoWriter{}
		h.int32(2, c.sessionID)
		h.fixed64(1, c.steamID)
		body := &protoWriter{}
		if err := c.transport.sendProtobuf(k_EMsgClientHeartBeat, h.buf, body.buf); err != nil {
			log.Printf("heartbeat error: %v", err)
			return
		}
	}
}
