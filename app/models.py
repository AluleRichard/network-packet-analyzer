from sqlalchemy import Column, String, Float, Integer, DateTime, BigInteger
from datetime import datetime, timezone
from app.database import Base

class CapturedPackets (Base):
    __tablename__ = "captured_packets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    src_ip = Column(String, nullable=True)
    dst_ip = Column(String, nullable=True)
    protocol = Column(String, nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    length = Column(Integer, default=0)
    summary = Column(String, nullable=True)
    raw_size = Column(BigInteger, default=0)   # bytes