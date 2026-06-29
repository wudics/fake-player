package steam

const (
	k_EMsgMulti                              = 1
	k_EMsgServiceMethodCallFromClientNonAuthed = 9804
	k_EMsgClientHello                         = 9805
	k_EMsgClientLogon                         = 5514
	k_EMsgClientLogOnResponse                 = 751
	k_EMsgClientLoggedOff                     = 757
	k_EMsgClientAccountInfo                   = 768
	k_EMsgClientGameConnectTokens             = 779
	k_EMsgClientNewLoginKey                   = 5463
	k_EMsgClientNewLoginKeyAccepted           = 5464
	k_EMsgClientUpdateMachineAuth             = 5537
	k_EMsgClientUpdateMachineAuthResponse     = 5538
	k_EMsgClientAuthList                      = 5432
	k_EMsgClientAuthListAck                   = 5575
	k_EMsgClientTicketAuthComplete            = 5604
	k_EMsgClientGamesPlayed                   = 742
	k_EMsgClientHeartBeat                     = 703
	k_EMsgClientGetAppOwnershipTicket         = 857
	k_EMsgClientGetAppOwnershipTicketResponse = 858
)

const PROTO_MASK = 0x80000000
