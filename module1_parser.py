import struct
import socket
import re
import urllib.parse

def parse_ipv4_header(raw_data):
    """
    Parses IPv4 Header using struct.unpack (Zero-Copy / Low overhead)
    Standard IPv4 header size: 20 bytes (minimum)
    """
    if len(raw_data) < 20:
        return None

    ip_header = struct.unpack('!BBHHHBBH4s4s', raw_data[:20])
    version_ihl = ip_header[0]

    if (version_ihl >> 4) != 4:
        return None

    ihl = (version_ihl & 0xF) * 4
    if ihl < 20 or len(raw_data) < ihl:
        return None

    flags_frag = ip_header[4]
    frag_offset = flags_frag & 0x1FFF
    protocol = ip_header[6]
    src_ip = socket.inet_ntoa(ip_header[8])
    dst_ip = socket.inet_ntoa(ip_header[9])

    return {
        "ihl": ihl,
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "frag_offset": frag_offset,
        "payload": raw_data[ihl:]
    }
def parse_tcp_header(raw_data):
    """
    Parses TCP Header using struct.unpack
    Standard TCP header size: 20 bytes (minimum)
    """
    if len(raw_data) < 20:
        return None
    
    # '!HHIIBBHHH' formats the first 20 bytes of TCP header
    tcp_header = struct.unpack('!HHIIBBHHH', raw_data[:20])
    src_port = tcp_header[0]
    dst_port = tcp_header[1]
    seq = tcp_header[2]
    ack = tcp_header[3]
    offset_reserved = tcp_header[4]
    tcp_offset = (offset_reserved >> 4) * 4 # Offset in bytes
    flags = tcp_header[5]

    # TCP Flag decoding
    flag_syn = bool(flags & 0x02)
    flag_ack = bool(flags & 0x10)
    flag_rst = bool(flags & 0x04)
    flag_fin = bool(flags & 0x01)

    payload = raw_data[tcp_offset:]

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "syn": flag_syn,
        "ack_flag": flag_ack,
        "rst": flag_rst,
        "fin": flag_fin,
        "payload": payload
    }

def normalize_payload(raw_bytes):
    """
    Decodes raw application-layer bytes into a canonical string for signature
    inspection: repeated URL-decoding (defeats %2527 double-encoding), '+' as
    space, SQL inline comments removed, whitespace collapsed.
    """
    if not raw_bytes:
        return ""

    text = raw_bytes.decode('utf-8', errors='ignore')

    # Decode up to 3 times, stop as soon as the text stops changing
    for _ in range(3):
        decoded = urllib.parse.unquote_plus(text)
        if decoded == text:
            break
        text = decoded

    # Turn SQL inline comments into a space (UNION/**/SELECT -> UNION SELECT)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)

    # Collapse any run of whitespace (tabs, newlines from %09/%0a) to one space
    return re.sub(r"\s+", " ", text)