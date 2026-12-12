# packet_schema.py
from dataclasses import dataclass, field
from typing import Optional, Dict

@dataclass
class ParsedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    tcp_flags: Dict[str, bool] = field(default_factory=dict)
    payload: bytes = b""