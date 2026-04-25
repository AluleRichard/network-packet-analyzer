from scapy.all import sniff, IP, TCP, UDP, ICMP,DNS
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models import CapturedPackets
import threading

capture_thread = None
is_capturing = False

def packet_callback(packet, db:Session):
    try:
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            length = len(packet)
            protocol = "Other"
            src_port = None
            dst_port = None
            summary = packet.summary()

            if TCP in packet: #nested if
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif UDP in packet:
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif ICMP in packet: # In this case both src and dst ports remain null
                protocol = "ICMP"
            elif DNS in packet:
                protocol = "DNS"

            # saving to database
            pkt = CapturedPackets(
                timestamp=datetime.now(timezone.utc),
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=protocol,
                src_port=src_port,
                dst_port=dst_port,
                length=length,
                summary=summary[:500], #truncating
                raw_size=length
            )
            db.add(pkt)
            db.commit()

            #console update
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {protocol} | {src_ip} → {dst_ip} | Len: {length}")
    except Exception as e:
        pass #silently ignores malformed packets 

def start_capture(db_session_factory, interface=None, count=0, filter_str=None):
    global capture_thread, is_capturing
    
    if is_capturing:
        print("Capture already running!")
        return
    is_capturing = True
    print(f"Starting Packet capture... (Interface: {interface or 'default'})")

    def capture_worker():
        nonlocal db_session_factory
        db = db_session_factory()
        try:
            sniff(
                iface=interface,
                prn=lambda pkt: packet_callback(pkt,db),
                store=False,
                count=count if count >0 else 0,
                filter=filter_str
            )
        except Exception as e:
            print(f"Capture error: [e]")
        finally:
            db.close()
            global is_capturing
            is_capturing = False

    capture_thread = threading.Thread(target=capture_worker, daemon=True)
    capture_thread.start()