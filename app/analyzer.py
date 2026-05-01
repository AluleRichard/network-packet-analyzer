from sqlalchemy import Session
from sqlalchemy import func, desc
from app.models import CapturedPackets
from collections import defaultdict
from datetime import datetime, timedelta, timezone

def get_traffic_stats (db: Session, minutes: int = 5):
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)

    #Total packets and bytes
    total = db.query(
        func.count(CapturedPackets.id).lable("count"),
        func.sum(CapturedPackets.raw_size).label("bytes")
    ).filter(CapturedPackets.timestamp >= cutoff).first()

    #Top protocols
    protocols = db.query(
        CapturedPackets.protocol,
        func.count(CapturedPackets.id).label("count")
    ).filter(CapturedPackets.timestamp >= cutoff)\
    .group_by(CapturedPackets.protocol)\
    .order_by(desc("count")).limit(8).all()

    #Top source IPs
    src_IP = db.query(
        CapturedPackets.src_ip,
        func.count(CapturedPackets.id).label("count") 
    ).filter(CapturedPackets.timestamp >= cutoff)\
    .group_by(CapturedPackets.src_ip)\
    .order_by(desc("count")).limit(10).all()

    return {
        "total_packets": total.count if total else 0,
        "total_bytes": int(total.bytes) if total and total.bytes else 0,
        "protocols": [
            {"name": p.protocol or "other",
             "count": p.count} for p in protocols
        ],
        "top_src_ips": [
            {"ip": ip.src_ip or "Unknown",
             "count": ip.count} for ip in src_IP
        ]
    }

def get_recent_packets(db:Session, limit: int=50):
    packets = db.query(CapturedPackets)\
                 .order_by(CapturedPackets.timestamp.desc())\
                 .limit(limit).all()
    return packets
