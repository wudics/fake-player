"""
CS 1.6 Server Information Query Tool

Uses the A2S_INFO and A2S_PLAYER protocols over UDP to query Counter-Strike 1.6
(GoldSrc engine) game servers and display their information.
Reference: https://developer.valvesoftware.com/wiki/Server_queries
"""

import argparse
import socket
import struct
import sys

A2S_INFO_REQUEST = b"\xff\xff\xff\xffTSource Engine Query\x00"
A2S_PLAYER_CHALLENGE = b"\xff\xff\xff\xff\x55\xff\xff\xff\xff"
BUFFER_SIZE = 4096
TIMEOUT = 5


def recv_null_terminated_string(data: bytes, offset: int) -> tuple[str, int]:
    """Read a null-terminated string from data starting at offset."""
    end = data.index(b"\x00", offset)
    raw = data[offset:end]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return text, end + 1


def udp_query(ip: str, port: int, request: bytes) -> bytes:
    """Send a UDP query and return the raw response."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    try:
        sock.sendto(request, (ip, port))
        data, _ = sock.recvfrom(BUFFER_SIZE)
        return data
    finally:
        sock.close()


def parse_players(data: bytes) -> list[dict]:
    """Parse A2S_PLAYER response.

    Format: header(0xFF 0xFF 0xFF 0xFF) | type('D') | count(byte) |
            for each: index(byte) | name(string) | score(long) | duration(float)
    """
    if len(data) < 6 or data[:4] != b"\xff\xff\xff\xff" or data[4:5] != b"D":
        raise ValueError("Invalid A2S_PLAYER response")

    count = data[5]
    offset = 6
    players = []

    for _ in range(count):
        index = data[offset]
        offset += 1
        name, offset = recv_null_terminated_string(data, offset)
        score = struct.unpack_from("<l", data, offset)[0]
        offset += 4
        duration = struct.unpack_from("<f", data, offset)[0]
        offset += 4
        players.append({
            "index": index,
            "name": name,
            "score": score,
            "duration": duration,
        })

    return players


def query_players(ip: str, port: int) -> list[dict]:
    """Query server for player list with automatic challenge handling."""
    data = udp_query(ip, port, A2S_PLAYER_CHALLENGE)

    if len(data) >= 5 and data[:4] == b"\xff\xff\xff\xff" and data[4:5] == b"A":
        challenge = data[5:9]
        request = b"\xff\xff\xff\xff\x55" + challenge
        data = udp_query(ip, port, request)

    return parse_players(data)


def parse_server_info(data: bytes) -> dict:
    """Parse A2S_INFO response for CS 1.6 (GoldSrc) servers."""
    if len(data) < 5:
        raise ValueError("Response too short")

    if data[:4] != b"\xff\xff\xff\xff":
        raise ValueError("Invalid response header (not 0xFF 0xFF 0xFF 0xFF)")

    response_type = data[4:5]
    if response_type not in (b"I", b"m"):
        raise ValueError(
            f"Invalid response type byte: expected 'I' or 'm', got {data[4]:#x}"
        )

    is_obsolete_goldsrc = response_type == b"m"
    offset = 5

    if is_obsolete_goldsrc:
        # Obsolete GoldSrc (type 'm'):
        # Address(string) | Name(string) | Map(string) | Folder(string) |
        # Game(string) | Players(byte) | Max(byte) | Protocol(byte) |
        # ServerType(byte) | Environment(byte) | Visibility(byte) | Mod(byte) |
        # [if Mod=1: Link, Download, NULL, Version, Size, Type, DLL] |
        # VAC(byte) | Bots(byte)
        strings = []
        while len(strings) < 5 and offset < len(data) and data[offset] != 0x00:
            s, offset = recv_null_terminated_string(data, offset)
            strings.append(s)

        server_name = strings[1] if len(strings) > 1 else strings[0]
        map_name = strings[2] if len(strings) > 2 else ""
        game_dir = strings[3] if len(strings) > 3 else ""
        game_desc = strings[4] if len(strings) > 4 else ""

        num_players = data[offset]; offset += 1
        max_players = data[offset]; offset += 1
        proto = data[offset]; offset += 1
        server_type = chr(data[offset]); offset += 1
        environment = chr(data[offset]); offset += 1
        visibility = data[offset]; offset += 1
        mod = data[offset]; offset += 1

        if mod == 1:
            link, offset = recv_null_terminated_string(data, offset)
            dl_link, offset = recv_null_terminated_string(data, offset)
            offset += 1  # null byte
            offset += 4  # version (long)
            offset += 4  # size (long)
            offset += 1  # type (byte)
            offset += 1  # dll (byte)

        vac = data[offset]; offset += 1
        bots = data[offset] if offset < len(data) else 0
        protocol_version = "N/A"
    else:
        # Modern Source format (type 'I'):
        # Protocol(byte) | Name(string) | Map(string) | Folder(string) |
        # Game(string) | AppID(short) | Players(byte) | Max(byte) |
        # Bots(byte) | ServerType(byte) | Environment(byte) |
        # Visibility(byte) | VAC(byte) | [optional EDF fields]
        protocol_version = str(data[offset])
        offset += 1

        server_name, offset = recv_null_terminated_string(data, offset)
        map_name, offset = recv_null_terminated_string(data, offset)
        game_dir, offset = recv_null_terminated_string(data, offset)
        game_desc, offset = recv_null_terminated_string(data, offset)

        app_id = struct.unpack_from("<H", data, offset)[0]
        offset += 2

        num_players = data[offset]; offset += 1
        max_players = data[offset]; offset += 1
        bots = data[offset]; offset += 1
        server_type = chr(data[offset]); offset += 1
        environment = chr(data[offset]); offset += 1
        visibility = data[offset]; offset += 1
        vac = data[offset]; offset += 1

    server_type_map = {
        "d": "专有服务器(Dedicated)", "D": "专有服务器(Dedicated)",
        "l": "非专有(Non-Dedicated)", "L": "非专有(Non-Dedicated)",
        "p": "SourceTV/HLTV", "P": "SourceTV/HLTV",
        "\x00": "未知",
    }
    env_map = {
        "w": "Windows", "W": "Windows",
        "l": "Linux", "L": "Linux",
        "m": "Mac", "M": "Mac", "o": "Mac", "O": "Mac",
        "\x00": "未知",
    }
    vis_map = {0: "公开(Public)", 1: "私人(Private)"}
    vac_map = {0: "未启用", 1: "已启用"}

    return {
        "protocol_version": protocol_version,
        "server_name": server_name,
        "map_name": map_name,
        "game_dir": game_dir,
        "game_desc": game_desc,
        "num_players": num_players,
        "max_players": max_players,
        "bots": bots,
        "server_type": server_type_map.get(server_type, server_type),
        "environment": env_map.get(environment, environment),
        "visibility": vis_map.get(visibility, str(visibility)),
        "vac": vac_map.get(vac, str(vac)),
    }


def query_server(ip: str, port: int) -> dict:
    """Send A2S_INFO query to server and return parsed response."""
    try:
        data = udp_query(ip, port, A2S_INFO_REQUEST)
        return parse_server_info(data)
    except socket.timeout:
        raise TimeoutError(f"\u8bf7\u6c42\u8d85\u65f6\uff08{TIMEOUT} \u79d2\uff09\uff1a\u670d\u52a1\u5668 {ip}:{port} \u672a\u54cd\u5e94\u3002")
    except OSError as e:
        raise ConnectionError(f"\u8fde\u63a5\u9519\u8bef\uff1a{ip}:{port} \u2014\u2014 {e}")


def display_info(info: dict, players: list[dict] | None = None) -> None:
    """Print parsed server info in a clean Chinese format."""
    print("=" * 48)
    print("  CS 1.6 \u670d\u52a1\u5668\u4fe1\u606f")
    print("=" * 48)
    print(f"  \u670d\u52a1\u5668\u540d\u79f0:      {info['server_name']}")
    print(f"  \u6e38\u620f:            {info['game_desc']} ({info['game_dir']})")
    print(f"  \u5730\u56fe:            {info['map_name']}")
    print(f"  \u73a9\u5bb6:            {info['num_players']} / {info['max_players']}", end="")
    if info['bots']:
        print(f" (Bot: {info['bots']})", end="")
    print()
    print(f"  \u670d\u52a1\u5668\u7c7b\u578b:      {info['server_type']}")
    print(f"  \u8fd0\u884c\u73af\u5883:        {info['environment']}")
    print(f"  \u53ef\u89c1\u6027:          {info['visibility']}")
    print(f"  VAC \u53cd\u4f5c\u5f0a:      {info['vac']}")
    print("-" * 48)

    if players is not None:
        print(f"  \u73a9\u5bb6\u5217\u8868 ({len(players)} \u4eba):")
        print(f"  {'#':>3} {'\u73a9\u5bb6\u540d\u79f0':<24} {'\u5206\u6570':>6} {'\u5728\u7ebf\u65f6\u957f':>10}")
        print("  " + "-" * 46)
        for p in players:
            hours = int(p['duration'] // 3600)
            mins = int((p['duration'] % 3600) // 60)
            secs = int(p['duration'] % 60)
            time_str = f"{hours:02d}:{mins:02d}:{secs:02d}"
            print(f"  {p['index']:>3} {p['name']:<24} {p['score']:>6} {time_str:>10}")
        print("-" * 48)


def main() -> None:
    """Parse arguments, query server, and display results."""
    parser = argparse.ArgumentParser(
        description="\u67e5\u8be2 CS 1.6 \u670d\u52a1\u5668\u4fe1\u606f\uff08A2S_INFO / A2S_PLAYER \u534f\u8bae\uff09"
    )
    parser.add_argument("ip", help="\u670d\u52a1\u5668 IP \u5730\u5740")
    parser.add_argument("port", type=int, help="\u670d\u52a1\u5668\u7aef\u53e3\u53f7")
    parser.add_argument("--players", "-p", action="store_true", help="\u67e5\u8be2\u73a9\u5bb6\u5217\u8868")
    args = parser.parse_args()

    try:
        info = query_server(args.ip, args.port)
        players = None
        if args.players:
            players = query_players(args.ip, args.port)
        display_info(info, players)
    except (ValueError, TimeoutError, ConnectionError) as e:
        print(f"\u9519\u8bef\uff1a{e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()