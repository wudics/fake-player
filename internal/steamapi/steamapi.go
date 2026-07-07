package steamapi

/*
#include <stdint.h>
#include <stdlib.h>

int steamapi_init(void);
void steamapi_shutdown(void);
int steamapi_is_steam_running(void);
uint64_t steamapi_get_steamid(void);
int steamapi_is_logged_on(void);
void steamapi_run_callbacks(void);
int steamapi_initiate_game_connection(
    unsigned char **out_blob, int *out_len,
    uint64_t steamIDGameServer,
    const char *ip_str, unsigned short port,
    int bSecure, int nAppAppID
);
void steamapi_free_blob(unsigned char *blob);
*/
import "C"

import (
	"fmt"
	"log"
	"time"
	"unsafe"
)

type SteamAPI struct {
	inited bool
}

func New() *SteamAPI {
	return &SteamAPI{}
}

func (s *SteamAPI) Init() error {
	if !s.IsSteamRunning() {
		return fmt.Errorf("Steam client is not running (start Steam first)")
	}
	r := C.steamapi_init()
	if r == 0 {
		return fmt.Errorf("SteamAPI init failed")
	}
	s.inited = true

	// Run callbacks and wait for login
	for i := 0; i < 1200; i++ {
		C.steamapi_run_callbacks()
		if C.steamapi_is_logged_on() != 0 {
			steamID := uint64(C.steamapi_get_steamid())
			log.Printf("steam logged on, steamid=%d", steamID)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for Steam login")
}

func (s *SteamAPI) IsSteamRunning() bool {
	return C.steamapi_is_steam_running() != 0
}

func (s *SteamAPI) SteamID() uint64 {
	if !s.inited {
		return 0
	}
	return uint64(C.steamapi_get_steamid())
}

func (s *SteamAPI) InitiateGameConnection(serverSteamID uint64, serverIP string, serverPort uint16, bSecure bool, appID int) ([]byte, error) {
	if !s.inited {
		return nil, fmt.Errorf("SteamAPI not initialized")
	}

	secure := 0
	if bSecure {
		secure = 1
	}

	var blob *C.uchar
	var blobLen C.int

	ipCStr := C.CString(serverIP)
	defer C.free(unsafe.Pointer(ipCStr))

	// Pump callbacks a few times before calling
	C.steamapi_run_callbacks()

	r := C.steamapi_initiate_game_connection(
		&blob, &blobLen,
		C.ulong(serverSteamID),
		ipCStr, C.ushort(serverPort),
		C.int(secure), C.int(appID),
	)

	if r != 0 {
		return nil, fmt.Errorf("InitiateGameConnection failed (code=%d)", r)
	}

	result := C.GoBytes(unsafe.Pointer(blob), blobLen)
	C.steamapi_free_blob(blob)
	return result, nil
}

func (s *SteamAPI) RunCallbacks() {
	if !s.inited {
		return
	}
	C.steamapi_run_callbacks()
}

func (s *SteamAPI) Shutdown() {
	if s.inited {
		C.steamapi_shutdown()
		s.inited = false
	}
}
