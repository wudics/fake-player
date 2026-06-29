package steam

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type cmListResponse struct {
	Response struct {
		Result               int      `json:"result"`
		ServerlistWebsockets []string `json:"serverlist_websockets"`
		Serverlist           []string `json:"serverlist"`
	} `json:"response"`
}

var hardcodedWSFallback = []string{
	"cmp1-hkg1.steamserver.net:27024",
	"cmp2-hkg1.steamserver.net:27024",
}

var hardcodedTCPFallback = []string{
	"155.133.252.40:27017",
	"162.254.196.84:27017",
	"155.133.226.74:27017",
}

func httpClientWithProxy() *http.Client {
	p := proxyFromEnv()
	if p == nil {
		return http.DefaultClient
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) {
				return p, nil
			},
		},
	}
}

func fetchList() (*cmListResponse, error) {
	client := httpClientWithProxy()
	u := "https://api.steampowered.com/ISteamDirectory/GetCMList/v1/?format=json&cellid=0"
	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	var data cmListResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	if data.Response.Result != 1 {
		return nil, fmt.Errorf("api result: %d", data.Response.Result)
	}
	return &data, nil
}

func fetchWSList() ([]string, error) {
	data, err := fetchList()
	if err != nil {
		return nil, err
	}
	if len(data.Response.ServerlistWebsockets) == 0 {
		return nil, fmt.Errorf("empty websocket list")
	}
	return data.Response.ServerlistWebsockets, nil
}

func fetchTCPList() ([]string, error) {
	data, err := fetchList()
	if err != nil {
		return nil, err
	}
	if len(data.Response.Serverlist) == 0 {
		return nil, fmt.Errorf("empty tcp list")
	}
	return data.Response.Serverlist, nil
}

func readCMConfig(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var addrs []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		addrs = append(addrs, line)
	}
	if len(addrs) > 0 {
		log.Printf("loaded %d CM addresses from %s", len(addrs), path)
	}
	return addrs
}

func getWSList(cfgPath string) []string {
	if cfgPath != "" {
		addrs := readCMConfig(cfgPath)
		if len(addrs) > 0 {
			return addrs
		}
	}
	addrs, err := fetchWSList()
	if err == nil {
		return addrs
	}
	log.Printf("fetch ws cm list: %v, using fallback", err)
	return hardcodedWSFallback
}

func pickRandom(addrs []string) string {
	limit := 5
	if len(addrs) < limit {
		limit = len(addrs)
	}
	return addrs[rand.Intn(limit)]
}

func splitHostPort(addr string) (string, int) {
	parts := strings.Split(addr, ":")
	if len(parts) != 2 {
		return addr, 27017
	}
	port, _ := strconv.Atoi(parts[1])
	if port == 0 {
		port = 27017
	}
	return parts[0], port
}
