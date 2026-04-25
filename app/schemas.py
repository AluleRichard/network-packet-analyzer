from pydantic import BaseModel
from datetime import datetime
from typing import Optional

class PacketSchema (BaseModel):
    id: int 
    timestamp: datetime 
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: Optional[str] = None
    src_port: Optional[str] = None
    dst_port: Optional[str] = None
    length: int = 0
    summary: Optional[str] = None
    raw_size: int = 0

    class Config:
        from_attributes = True 