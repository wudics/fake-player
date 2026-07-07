#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Steam flat API functions (declared manually, no SDK needed)
extern int SteamAPI_InitFlat(void);
extern int SteamAPI_InitSafe(void);
extern void SteamAPI_Shutdown(void);
extern int SteamAPI_IsSteamRunning(void);
extern uint32_t SteamAPI_GetHSteamUser(void);
extern uint32_t SteamAPI_GetHSteamPipe(void);
extern void SteamAPI_RunCallbacks(void);
extern int SteamAPI_ISteamUser_BLoggedOn(uint32_t hSteamUser);
extern uint64_t SteamAPI_ISteamUser_GetSteamID(uint32_t hSteamUser);
extern int SteamAPI_ISteamUser_InitiateGameConnection_DEPRECATED(
    uint32_t hSteamUser, void *pAuthBlob, int cbMaxAuthBlob,
    uint64_t steamIDGameServer, uint32_t unIPServer, uint16_t usPortServer,
    int bSecure, void *pvSteam2GetEncryptionKey, int cbMaxSteam2EncryptionKey,
    int nAppAppID
);

int steamapi_init(void) {
    if (!SteamAPI_IsSteamRunning()) {
        return 0;
    }
    return SteamAPI_InitSafe();
}

void steamapi_shutdown(void) {
    SteamAPI_Shutdown();
}

int steamapi_is_steam_running(void) {
    return SteamAPI_IsSteamRunning();
}

uint64_t steamapi_get_steamid(void) {
    uint32_t hUser = SteamAPI_GetHSteamUser();
    if (hUser == 0) return 0;
    return SteamAPI_ISteamUser_GetSteamID(hUser);
}

uint32_t steamapi_get_huser(void) {
    return SteamAPI_GetHSteamUser();
}

int steamapi_is_logged_on(void) {
    uint32_t hUser = SteamAPI_GetHSteamUser();
    if (hUser == 0) return 0;
    return SteamAPI_ISteamUser_BLoggedOn(hUser);
}

void steamapi_run_callbacks(void) {
    SteamAPI_RunCallbacks();
}

int steamapi_initiate_game_connection(
    unsigned char **out_blob, int *out_len,
    uint64_t steamIDGameServer,
    const char *ip_str, unsigned short port,
    int bSecure, int nAppAppID
) {
    uint32_t ip_parts[4];
    sscanf(ip_str, "%u.%u.%u.%u", &ip_parts[0], &ip_parts[1], &ip_parts[2], &ip_parts[3]);
    uint32_t unIPServer = (ip_parts[0] << 24) | (ip_parts[1] << 16) | (ip_parts[2] << 8) | ip_parts[3];

    uint32_t hUser = SteamAPI_GetHSteamUser();
    if (hUser == 0) return -2;

    unsigned char buffer[1024];
    memset(buffer, 0, sizeof(buffer));

    int result = SteamAPI_ISteamUser_InitiateGameConnection_DEPRECATED(
        hUser, buffer, sizeof(buffer),
        steamIDGameServer, unIPServer, port,
        bSecure, NULL, 0, nAppAppID
    );

    if (result <= 0) return -3;

    *out_blob = (unsigned char *)malloc(result);
    if (*out_blob == NULL) return -4;

    memcpy(*out_blob, buffer, result);
    *out_len = result;

    return 0;
}

void steamapi_free_blob(unsigned char *blob) {
    free(blob);
}
