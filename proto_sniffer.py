#!/usr/bin/env python3
"""
Private Protocol Sniffer & Parser

Protocol Header Layout (7 bytes):
  Offset  Size  Field
  0       4     Magic Number   (4 bytes)
  4       2     Payload Length  (2 bytes, big-endian)
  6       1     Type            (1 byte)

Usage:
  # Live capture (requires root/admin)
  python proto_sniffer.py live -i eth0 --magic 0xDEADBEEF

  # Parse from hex dump file
  python proto_sniffer.py parse -f capture.hex

  # Parse from binary file
  python proto_sniffer.py parse -f capture.bin --raw

  # Pipe binary data via stdin
  cat capture.bin | python proto_sniffer.py parse --raw

  # Filter by type (e.g. heartbeat 0x05)
  python proto_sniffer.py parse -f capture.hex --type 0x05

  # Simulate TCP fragmentation (chunk-size in bytes)
  python proto_sniffer.py parse -f capture.bin --raw --chunk-size 3

  # Generate a test hex file for demo
  python proto_sniffer.py generate -o test.hex
"""

import argparse
import json
import struct
import sys
import socket
import sqlite3
import threading
import time
import math
from datetime import datetime, timezone

PROTOCOL_HEADER_SIZE = 7
MAGIC_SIZE = 4
LENGTH_SIZE = 2
TYPE_SIZE = 1

DEFAULT_MAGIC = b'\xDE\xAD\xBE\xEF'
MAX_PAYLOAD_SIZE = 65535

TYPE_NAMES = {
    0x01: "HANDSHAKE_REQ",
    0x02: "HANDSHAKE_RSP",
    0x03: "DATA_PUSH",
    0x04: "DATA_ACK",
    0x05: "HEARTBEAT",
    0x06: "HEARTBEAT_ACK",
    0x07: "DISCONNECT",
    0xFF: "ERROR",
}


def type_name(t):
    return TYPE_NAMES.get(t, f"UNKNOWN_0x{t:02X}")


def parse_packet(data, offset=0, magic=DEFAULT_MAGIC):
    """
    Parse one complete protocol packet from `data` at `offset`.
    Returns (parsed_dict, bytes_consumed) or (None, 0) if not enough data / magic mismatch.
    Caller must ensure the buffer contains a full frame before calling this.
    """
    remaining = len(data) - offset
    if remaining < PROTOCOL_HEADER_SIZE:
        return None, 0

    pkt_magic = data[offset:offset + MAGIC_SIZE]
    if pkt_magic != magic:
        return None, 0

    payload_len = struct.unpack_from('!H', data, offset + MAGIC_SIZE)[0]
    pkt_type = data[offset + MAGIC_SIZE + LENGTH_SIZE]

    total_len = PROTOCOL_HEADER_SIZE + payload_len
    if remaining < total_len:
        return None, 0

    payload = data[offset + PROTOCOL_HEADER_SIZE:offset + total_len]

    parsed = {
        "magic": pkt_magic.hex().upper(),
        "header": {
            "payload_length": payload_len,
            "type_raw": pkt_type,
            "type_name": type_name(pkt_type),
        },
        "payload": {
            "hex": payload.hex(),
            "size": len(payload),
        },
        "total_bytes": total_len,
    }

    try:
        text = payload.decode('utf-8')
        parsed["payload"]["text"] = text
    except (UnicodeDecodeError, ValueError):
        pass

    return parsed, total_len


class StreamParser:
    """
    Stateful streaming protocol parser that correctly handles TCP
    half-packets (半包) and sticky-packets (粘包) via an internal
    buffer and a 3-state machine.

    State machine:
        SCAN    → scanning buffer for magic number alignment
        HEADER  → magic aligned, waiting for full 7-byte header
        PAYLOAD → header complete, waiting for remaining payload bytes

    Transition diagram:
        SCAN ──found magic──→ HEADER ──header full──→ PAYLOAD
          ↑                      │                       │
          │                  magic skip                  │
          │                      │                       │
          └──────────────────────┘                       │
          ↑                                              │
          └────────────── packet complete ───────────────┘
    """

    SCAN = 0
    HEADER = 1
    PAYLOAD = 2

    _STATE_NAMES = {0: "SCAN", 1: "HEADER", 2: "PAYLOAD"}

    def __init__(self, magic=DEFAULT_MAGIC, type_filter=None, max_payload=MAX_PAYLOAD_SIZE):
        self.magic = magic
        self.type_filter = type_filter
        self.max_payload = max_payload
        self.buffer = bytearray()
        self.state = self.SCAN
        self._expected_payload_len = 0
        self._stats = {
            "packets_parsed": 0,
            "packets_emitted": 0,
            "packets_filtered": 0,
            "bytes_discarded": 0,
            "invalid_frames": 0,
        }

    @property
    def stats(self):
        return dict(self._stats)

    def feed(self, data):
        """
        Feed raw bytes into the parser. Yields parsed packet dicts
        as complete frames are assembled. Handles:
          - Sticky packets: multiple frames in one feed → multiple yields
          - Half packets: incomplete frame → buffered, no yield until complete
          - Magic spanning recv boundaries: prefix kept across feeds
        """
        self.buffer.extend(data)
        yield from self._process()

    def flush(self):
        """
        Signal end-of-stream. Yields any remaining parseable packets
        and a diagnostic dict if incomplete data remains in the buffer.
        """
        yield from self._process()

        if self.buffer:
            buf_hex = bytes(self.buffer[:64]).hex()
            if len(self.buffer) > 64:
                buf_hex += "..."
            yield {
                "_incomplete": True,
                "state": self._STATE_NAMES.get(self.state, "?"),
                "buffer_size": len(self.buffer),
                "expected_payload_len": self._expected_payload_len if self.state == self.PAYLOAD else 0,
                "buffer_hex": buf_hex,
                "note": (
                    f"Stream ended in {self._STATE_NAMES.get(self.state, '?')} state "
                    f"with {len(self.buffer)} bytes of incomplete frame data"
                ),
            }

    def _process(self):
        """
        Core parsing loop. Extracts as many complete packets as possible
        from the current buffer. Incomplete data stays in the buffer for
        the next feed() call.
        """
        while True:
            if self.state == self.SCAN:
                yield from self._scan()

            elif self.state == self.HEADER:
                if len(self.buffer) < PROTOCOL_HEADER_SIZE:
                    break

                payload_len = struct.unpack_from('!H', self.buffer, MAGIC_SIZE)[0]

                if payload_len > self.max_payload:
                    self._stats["invalid_frames"] += 1
                    yield {
                        "_invalid": True,
                        "reason": (
                            f"Payload length {payload_len} exceeds max "
                            f"{self.max_payload}, skipping false magic"
                        ),
                        "header_hex": bytes(self.buffer[:PROTOCOL_HEADER_SIZE]).hex(),
                    }
                    self._stats["bytes_discarded"] += MAGIC_SIZE
                    self.buffer = self.buffer[MAGIC_SIZE:]
                    self.state = self.SCAN
                    continue

                self._expected_payload_len = payload_len
                self.state = self.PAYLOAD

            elif self.state == self.PAYLOAD:
                total_len = PROTOCOL_HEADER_SIZE + self._expected_payload_len

                if len(self.buffer) < total_len:
                    break

                pkt_data = bytes(self.buffer[:total_len])
                parsed, _ = parse_packet(pkt_data, 0, self.magic)

                self.buffer = self.buffer[total_len:]
                self.state = self.SCAN

                if parsed is not None:
                    self._stats["packets_parsed"] += 1
                    if self.type_filter is None or parsed["header"]["type_raw"] == self.type_filter:
                        self._stats["packets_emitted"] += 1
                        yield parsed
                    else:
                        self._stats["packets_filtered"] += 1

    def _scan(self):
        """
        SCAN state handler. Search for the magic number in the buffer.
        If found, trim leading garbage and transition to HEADER.
        If not found, keep last (len(magic)-1) bytes as potential
        magic prefix and discard the rest.
        """
        idx = self.buffer.find(self.magic)

        if idx == -1:
            keep = len(self.magic) - 1
            if len(self.buffer) > keep:
                discarded = len(self.buffer) - keep
                self._stats["bytes_discarded"] += discarded
                if discarded > 0:
                    yield {
                        "_discarded": True,
                        "bytes": discarded,
                        "note": (
                            f"No magic found, discarded {discarded} bytes, "
                            f"keeping last {keep} as potential magic prefix"
                        ),
                    }
                self.buffer = self.buffer[-keep:]
            return False

        if idx > 0:
            self._stats["bytes_discarded"] += idx
            yield {
                "_discarded": True,
                "bytes": idx,
                "note": f"Skipped {idx} unrecognized bytes before next magic alignment",
            }
            self.buffer = self.buffer[idx:]

        self.state = self.HEADER
        return True


class PacketStore:
    """
    SQLite persistent storage for parsed packets.
    Uses parameterized queries to prevent SQL injection.

    Schema:
      packets(id INTEGER PRIMARY KEY,
              captured_at TEXT,
              type_raw INTEGER,
              type_name TEXT,
              payload_length INTEGER,
              payload_hex TEXT,
              payload_text TEXT,
              total_bytes INTEGER,
              magic TEXT,
              raw_json TEXT)

      Indexes: idx_packets_captured_at, idx_packets_type
    """

    def __init__(self, db_path):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()

    def _init_schema(self):
        with self._lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    captured_at TEXT NOT NULL,
                    type_raw INTEGER NOT NULL,
                    type_name TEXT NOT NULL,
                    payload_length INTEGER NOT NULL,
                    payload_hex TEXT NOT NULL,
                    payload_text TEXT,
                    total_bytes INTEGER NOT NULL,
                    magic TEXT NOT NULL,
                    raw_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_packets_captured_at
                    ON packets(captured_at);

                CREATE INDEX IF NOT EXISTS idx_packets_type
                    ON packets(type_raw);
            """)
            self._conn.commit()

    def insert(self, packet, captured_at=None):
        """
        Insert a single parsed packet into the database.
        Uses parameterized query — safe against SQL injection.
        """
        if captured_at is None:
            captured_at = datetime.now(timezone.utc).isoformat()

        header = packet.get("header", {})
        payload = packet.get("payload", {})

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO packets
                    (captured_at, type_raw, type_name, payload_length,
                     payload_hex, payload_text, total_bytes, magic, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    captured_at,
                    header.get("type_raw", 0),
                    header.get("type_name", "UNKNOWN"),
                    header.get("payload_length", 0),
                    payload.get("hex", ""),
                    payload.get("text"),
                    packet.get("total_bytes", 0),
                    packet.get("magic", ""),
                    json.dumps(packet, ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def insert_many(self, packets_with_ts):
        """
        Bulk insert. packets_with_ts is a list of (packet_dict, captured_at_str).
        """
        if not packets_with_ts:
            return

        rows = []
        for packet, captured_at in packets_with_ts:
            header = packet.get("header", {})
            payload = packet.get("payload", {})
            rows.append((
                captured_at,
                header.get("type_raw", 0),
                header.get("type_name", "UNKNOWN"),
                header.get("payload_length", 0),
                payload.get("hex", ""),
                payload.get("text"),
                packet.get("total_bytes", 0),
                packet.get("magic", ""),
                json.dumps(packet, ensure_ascii=False),
            ))

        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO packets
                    (captured_at, type_raw, type_name, payload_length,
                     payload_hex, payload_text, total_bytes, magic, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()

    def query_by_type(self, type_raw=None, limit=100, offset=0):
        """
        Query packets by type. If type_raw is None, returns all.
        Returns list of Row objects.
        """
        with self._lock:
            if type_raw is None:
                cur = self._conn.execute(
                    "SELECT * FROM packets ORDER BY id LIMIT ? OFFSET ?",
                    (limit, offset),
                )
            else:
                cur = self._conn.execute(
                    "SELECT * FROM packets WHERE type_raw = ? ORDER BY id LIMIT ? OFFSET ?",
                    (type_raw, limit, offset),
                )
            return [dict(row) for row in cur.fetchall()]

    def replay(self, type_raw=None, limit=None):
        """
        Generator that yields packets (parsed JSON dicts) in insertion order.
        """
        with self._lock:
            if type_raw is None:
                if limit is None:
                    cur = self._conn.execute(
                        "SELECT raw_json FROM packets ORDER BY id"
                    )
                else:
                    cur = self._conn.execute(
                        "SELECT raw_json FROM packets ORDER BY id LIMIT ?",
                        (limit,),
                    )
            else:
                if limit is None:
                    cur = self._conn.execute(
                        "SELECT raw_json FROM packets WHERE type_raw = ? ORDER BY id",
                        (type_raw,),
                    )
                else:
                    cur = self._conn.execute(
                        "SELECT raw_json FROM packets WHERE type_raw = ? ORDER BY id LIMIT ?",
                        (type_raw, limit),
                    )
            for row in cur.fetchall():
                yield json.loads(row[0])

    def stats(self):
        """
        Return summary statistics from the database.
        """
        with self._lock:
            cur = self._conn.execute(
                "SELECT COUNT(*) AS total, MIN(captured_at) AS earliest, MAX(captured_at) AS latest FROM packets"
            )
            summary = dict(cur.fetchone())
            cur = self._conn.execute(
                "SELECT type_raw, type_name, COUNT(*) AS count FROM packets GROUP BY type_raw ORDER BY count DESC"
            )
            by_type = [dict(row) for row in cur.fetchall()]
            return {"summary": summary, "by_type": by_type}

    def close(self):
        with self._lock:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class LiveHistogram:
    """
    Real-time histogram of packet types over a sliding 1-minute window.

    Uses a ring buffer of 60 1-second buckets. Each bucket stores a
    {type_raw: count} dict. Every second, the oldest bucket is dropped
    and a new empty one is added. The display thread refreshes the
    terminal every N seconds.
    """

    def __init__(self, window_seconds=60, refresh_interval=1.0, bar_width=30):
        self.window = window_seconds
        self.refresh_interval = refresh_interval
        self.bar_width = bar_width
        self._buckets = [{} for _ in range(window_seconds)]
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None
        self._total_packets = 0

    def record(self, type_raw):
        """Record a packet of the given type in the current (latest) bucket."""
        with self._lock:
            self._buckets[-1][type_raw] = self._buckets[-1].get(type_raw, 0) + 1
            self._total_packets += 1

    def _tick(self):
        """Advance the sliding window by one second. Called by the timer thread."""
        with self._lock:
            self._buckets.pop(0)
            self._buckets.append({})

    def _aggregate(self):
        """Aggregate counts across all buckets in the current window."""
        totals = {}
        with self._lock:
            for bucket in self._buckets:
                for t, c in bucket.items():
                    totals[t] = totals.get(t, 0) + c
        return totals

    def _render(self):
        """Render the histogram as an ANSI terminal string."""
        totals = self._aggregate()
        if not totals:
            return f"\r  [no packets in last {self.window}s]  "

        max_count = max(totals.values())
        if max_count == 0:
            return f"\r  [no packets in last {self.window}s]  "

        lines = []
        sorted_types = sorted(totals.items(), key=lambda x: x[1], reverse=True)

        for type_raw, count in sorted_types:
            name = type_name(type_raw)
            bar_len = int((count / max_count) * self.bar_width)
            bar = "█" * bar_len
            lines.append(f"  0x{type_raw:02X}  {name:<18}  {bar}  {count}")

        header = f"  === Packet Type Histogram (last {self.window}s) ==="
        footer = f"  total: {sum(totals.values())} packets"

        return "\r" + header + "\n" + "\n".join(lines) + "\n" + footer

    def _display_loop(self):
        """Background thread that periodically re-renders the histogram."""
        tick_accum = 0.0
        last_time = time.time()
        last_refresh = 0.0

        while not self._stop_event.is_set():
            time.sleep(0.05)
            now = time.time()
            delta = now - last_time
            last_time = now
            tick_accum += delta

            if tick_accum >= 1.0:
                self._tick()
                tick_accum -= 1.0

            if now - last_refresh >= self.refresh_interval:
                last_refresh = now
                display = self._render()
                lines = display.count("\n") + 1
                if lines > 1:
                    clear_lines = "\033[1A\033[2K" * (lines - 1)
                else:
                    clear_lines = ""
                sys.stderr.write(clear_lines + display + "\n")
                sys.stderr.flush()

        final_display = self._render()
        sys.stderr.write("\n" + final_display + "\n")
        sys.stderr.flush()

    def start(self):
        """Start the display thread."""
        sys.stderr.write("\n" * 8)
        sys.stderr.flush()
        self._thread = threading.Thread(target=self._display_loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Stop the display thread and print final histogram."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    @property
    def total_packets(self):
        return self._total_packets


def live_capture(interface, magic, type_filter, max_payload, db_path=None, show_histogram=False, buffer_timeout=0.5):
    """
    Capture packets from a raw socket on the given interface.
    Uses StreamParser to handle TCP fragmentation correctly.
    Optionally persists to SQLite and/or shows a live histogram.
    """
    platform = sys.platform
    try:
        if platform in ('linux', 'darwin'):
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            sock.bind((interface, 0))
        else:
            print(f"[!] Windows raw socket capture requires Administrator privileges.", file=sys.stderr)
            print(f"[!] Falling back to AF_INET SOCK_RAW on {interface}...", file=sys.stderr)
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((interface, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    except PermissionError:
        print("[ERROR] Permission denied. Raw socket capture requires root/Admin.", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"[ERROR] Could not create raw socket: {e}", file=sys.stderr)
        print("[HINT] On Windows, try: runas /user:Administrator python proto_sniffer.py live ...", file=sys.stderr)
        sys.exit(1)

    sp = StreamParser(magic=magic, type_filter=type_filter, max_payload=max_payload)

    store = None
    if db_path:
        store = PacketStore(db_path)
        print(f"[*] Persisting packets to: {db_path}", file=sys.stderr)

    hist = None
    if show_histogram:
        hist = LiveHistogram(window_seconds=60, refresh_interval=1.0)

    sock.settimeout(buffer_timeout)
    print(f"[*] Listening on interface '{interface}' (magic={magic.hex().upper()})...", file=sys.stderr)
    if type_filter is not None:
        print(f"[*] Filter: type=0x{type_filter:02X} ({type_name(type_filter)})", file=sys.stderr)
    print(f"[*] Max frame size: {PROTOCOL_HEADER_SIZE + max_payload} bytes", file=sys.stderr)
    print(f"[*] StreamParser active — handles half/sticky packets", file=sys.stderr)
    print(f"[*] Press Ctrl+C to stop.\n", file=sys.stderr)

    if hist:
        hist.start()

    pending_db = []
    pending_db_lock = threading.Lock()
    db_batch_size = 50

    def emit(pkt):
        nonlocal pending_db
        if pkt.get("_invalid") or pkt.get("_incomplete") or pkt.get("_discarded"):
            return

        captured_at = datetime.now(timezone.utc).isoformat()
        pkt["captured_at"] = captured_at

        if not show_histogram:
            print(json.dumps(pkt, ensure_ascii=False, indent=2))
            sys.stdout.flush()

        if hist:
            hist.record(pkt["header"]["type_raw"])

        if store:
            with pending_db_lock:
                pending_db.append((pkt, captured_at))
                if len(pending_db) >= db_batch_size:
                    store.insert_many(pending_db)
                    pending_db = []

    try:
        while True:
            try:
                chunk = sock.recv(65535)
            except socket.timeout:
                continue

            if not chunk:
                continue

            for pkt in sp.feed(chunk):
                emit(pkt)

    except KeyboardInterrupt:
        for pkt in sp.flush():
            emit(pkt)

        if store and pending_db:
            with pending_db_lock:
                store.insert_many(pending_db)

        if hist:
            hist.stop()

        stats = sp.stats
        print(f"\n[*] Capture stopped.", file=sys.stderr)
        print(
            f"[*] Stats: {stats['packets_parsed']} parsed, "
            f"{stats['packets_emitted']} emitted, "
            f"{stats['packets_filtered']} filtered by type, "
            f"{stats['bytes_discarded']} bytes discarded, "
            f"{stats['invalid_frames']} invalid frames",
            file=sys.stderr,
        )

        if store:
            db_stats = store.stats()
            total = db_stats["summary"]["total"]
            print(f"[*] Database: {total} packets persisted to {db_path}", file=sys.stderr)
            if hist:
                print(f"[*] Total tracked by histogram: {hist.total_packets}", file=sys.stderr)
    finally:
        if store:
            store.close()
        sock.close()


def parse_from_source(filepath, raw_mode, magic, type_filter, max_payload, chunk_size=0, db_path=None):
    """
    Read data from a file or stdin, parse using StreamParser, and print JSON.
    When chunk_size > 0, data is fed to StreamParser in chunks to simulate
    TCP fragmentation (useful for testing half/sticky packet handling).
    Optionally writes results to an SQLite database.
    """
    if filepath:
        read_mode = 'rb' if raw_mode else 'r'
        with open(filepath, read_mode) as f:
            content = f.read()
    else:
        content = sys.stdin.buffer.read()
        raw_mode = True

    if raw_mode:
        data = content if isinstance(content, bytes) else content.encode('latin-1')
    else:
        hex_str = content.replace('\n', '').replace('\r', '').replace(' ', '').replace('\t', '')
        if hex_str.startswith('0x') or hex_str.startswith('0X'):
            hex_str = hex_str[2:]
        try:
            data = bytes.fromhex(hex_str)
        except ValueError as e:
            print(f"[ERROR] Invalid hex input: {e}", file=sys.stderr)
            sys.exit(1)

    if not data:
        print("[WARN] No data to parse.", file=sys.stderr)
        return

    sp = StreamParser(magic=magic, type_filter=type_filter, max_payload=max_payload)
    store = PacketStore(db_path) if db_path else None

    all_packets = []

    def process_packet(pkt):
        all_packets.append(pkt)
        if store and not any(pkt.get(key) for key in ('_invalid', '_incomplete', '_discarded')):
            ts = datetime.now(timezone.utc).isoformat()
            store.insert(pkt, captured_at=ts)

    if chunk_size > 0:
        print(f"[*] Simulating TCP fragmentation: chunk_size={chunk_size} bytes", file=sys.stderr)
        for i in range(0, len(data), chunk_size):
            chunk = data[i:i + chunk_size]
            for pkt in sp.feed(chunk):
                process_packet(pkt)
    else:
        for pkt in sp.feed(data):
            process_packet(pkt)

    for pkt in sp.flush():
        process_packet(pkt)

    stats = sp.stats

    if store:
        store.close()
        print(f"[*] Packets persisted to: {db_path}", file=sys.stderr)

    if not all_packets:
        print("[INFO] No valid packets found with the given magic number.", file=sys.stderr)
        return

    valid_count = sum(1 for p in all_packets if not p.get("_gap") and not p.get("_invalid") and not p.get("_incomplete") and not p.get("_discarded"))

    output = {
        "source": filepath or "stdin",
        "input_bytes": len(data),
        "magic_filter": magic.hex().upper(),
        "type_filter": f"0x{type_filter:02X} ({type_name(type_filter)})" if type_filter is not None else None,
        "chunk_size": chunk_size if chunk_size > 0 else None,
        "packet_count": valid_count,
        "stats": stats,
        "packets": all_packets,
    }

    print(json.dumps(output, ensure_ascii=False, indent=2))


def generate_test_file(filepath, magic=DEFAULT_MAGIC):
    """
    Generate a sample hex dump file with mixed packet types for testing.
    """
    packets = []

    def make_packet(pkt_type, payload):
        payload_bytes = payload.encode('utf-8') if isinstance(payload, str) else payload
        header = magic + struct.pack('!H', len(payload_bytes)) + bytes([pkt_type])
        return header + payload_bytes

    packets.append(make_packet(0x01, "CLIENT_HELLO"))
    packets.append(make_packet(0x02, "SERVER_HELLO_OK"))
    packets.append(make_packet(0x05, ""))
    packets.append(make_packet(0x03, '{"sensor_id":"T-042","temp":23.7,"humidity":61}'))
    packets.append(make_packet(0x04, "ACK"))
    packets.append(make_packet(0x05, ""))
    packets.append(make_packet(0x06, ""))
    packets.append(make_packet(0x03, '{"sensor_id":"T-043","temp":25.1,"humidity":58}'))
    packets.append(make_packet(0x05, ""))
    packets.append(make_packet(0x07, "BYE"))

    raw_data = b''.join(packets)

    if filepath:
        with open(filepath, 'w') as f:
            for i in range(0, len(raw_data), 16):
                chunk = raw_data[i:i + 16]
                hex_part = ' '.join(f'{b:02X}' for b in chunk)
                f.write(hex_part + '\n')
        print(f"[+] Test hex file written to: {filepath}", file=sys.stderr)
    else:
        print(raw_data.hex().upper())

    print(f"[+] Generated {len(packets)} test packets ({len(raw_data)} bytes total)", file=sys.stderr)
    print(f"[+] Packet types: 0x01(x1) 0x02(x1) 0x05(x3) 0x03(x2) 0x04(x1) 0x06(x1) 0x07(x1)", file=sys.stderr)


def replay_from_db(db_path, type_filter=None, limit=None):
    """
    Replay packets from an SQLite database, printing JSON to stdout.
    """
    store = PacketStore(db_path)
    try:
        count = 0
        for pkt in store.replay(type_raw=type_filter, limit=limit):
            print(json.dumps(pkt, ensure_ascii=False, indent=2))
            count += 1
        print(f"\n[*] Replayed {count} packets from {db_path}", file=sys.stderr)
    finally:
        store.close()


def stats_from_db(db_path):
    """
    Print statistics from an SQLite database.
    """
    store = PacketStore(db_path)
    try:
        s = store.stats()
        summary = s["summary"]
        by_type = s["by_type"]

        print(f"\n  === Database Stats: {db_path} ===\n")
        print(f"  Total packets : {summary['total']}")
        print(f"  Earliest      : {summary['earliest']}")
        print(f"  Latest        : {summary['latest']}")
        print(f"\n  By type:\n")

        if by_type:
            max_count = max(t["count"] for t in by_type)
            bar_width = 40

            for t in by_type:
                bar_len = int((t["count"] / max_count) * bar_width)
                bar = "█" * bar_len
                print(
                    f"    0x{t['type_raw']:02X}  {t['type_name']:<18}  "
                    f"{bar}  {t['count']}"
                )
        else:
            print("    (no packets)")

        print()
    finally:
        store.close()


def parse_magic_string(magic_str):
    if magic_str.startswith('0x') or magic_str.startswith('0X'):
        magic_str = magic_str[2:]
    if len(magic_str) != 8:
        print(f"[ERROR] Magic number must be exactly 4 bytes (8 hex chars), got: {magic_str}", file=sys.stderr)
        sys.exit(1)
    try:
        return bytes.fromhex(magic_str)
    except ValueError:
        print(f"[ERROR] Invalid hex in magic number: {magic_str}", file=sys.stderr)
        sys.exit(1)


def parse_type_string(type_str):
    try:
        if type_str.startswith('0x') or type_str.startswith('0X'):
            return int(type_str, 16)
        return int(type_str)
    except ValueError:
        print(f"[ERROR] Invalid type value: {type_str}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Private Protocol Sniffer & Parser — Raw Socket capture + binary protocol decoder",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Live capture on interface
  %(prog)s live -i eth0 --magic 0xDEADBEEF

  # Live capture with SQLite persistence and live histogram
  %(prog)s live -i eth0 --db capture.db --histogram

  # Parse hex dump file, filter heartbeat (type 0x05)
  %(prog)s parse -f capture.hex --type 0x05

  # Parse raw binary from stdin
  cat data.bin | %(prog)s parse --raw --magic 0xDEADBEEF

  # Simulate TCP fragmentation with 3-byte chunks
  %(prog)s parse -f capture.bin --raw --chunk-size 3

  # Replay packets from database
  %(prog)s replay -d capture.db --type 0x05

  # Show database statistics
  %(prog)s stats -d capture.db

  # Generate a test hex file
  %(prog)s generate -o test.hex
""",
    )
    parser.add_argument('--magic', default='DEADBEEF',
                        help='4-byte magic number in hex (default: DEADBEEF)')

    sub = parser.add_subparsers(dest='command', required=True)

    # --- live ---
    live_p = sub.add_parser('live', help='Capture from raw socket (requires root/Admin)')
    live_p.add_argument('-i', '--interface', required=True,
                        help='Network interface to listen on (e.g. eth0, 192.168.1.10)')
    live_p.add_argument('-d', '--db', dest='db_path', default=None,
                        help='SQLite database file to persist captured packets')
    live_p.add_argument('--histogram', action='store_true',
                        help='Show real-time packet type histogram in terminal')

    # --- parse ---
    parse_p = sub.add_parser('parse', help='Parse from hex dump file or stdin')
    parse_p.add_argument('-f', '--file', default=None,
                         help='Input file path (omit to read from stdin)')
    parse_p.add_argument('--raw', action='store_true',
                         help='Treat input as raw binary instead of hex dump')
    parse_p.add_argument('--chunk-size', type=int, default=0,
                         help='Feed data in N-byte chunks to simulate TCP fragmentation (default: 0=all at once)')
    parse_p.add_argument('-d', '--db', dest='db_path', default=None,
                         help='Also write parsed packets to SQLite database')

    # --- replay ---
    replay_p = sub.add_parser('replay', help='Replay packets from an SQLite database')
    replay_p.add_argument('-d', '--db', dest='db_path', required=True,
                          help='SQLite database file path')
    replay_p.add_argument('--type', dest='type_filter', default=None,
                          help='Filter by packet type (e.g. 0x05 for heartbeat)')
    replay_p.add_argument('-n', '--limit', type=int, default=None,
                          help='Maximum number of packets to replay')

    # --- stats ---
    stats_p = sub.add_parser('stats', help='Show statistics from an SQLite database')
    stats_p.add_argument('-d', '--db', dest='db_path', required=True,
                         help='SQLite database file path')

    # --- generate ---
    gen_p = sub.add_parser('generate', help='Generate a test hex dump file')
    gen_p.add_argument('-o', '--output', default=None,
                       help='Output file path (omit to print to stdout)')

    # Common options for live/parse/replay
    for p in [live_p, parse_p]:
        p.add_argument('--type', dest='type_filter', default=None,
                       help='Filter by packet type (e.g. 0x05 for heartbeat)')
        p.add_argument('--max-frame', type=int, default=MAX_PAYLOAD_SIZE,
                       help=f'Max allowed payload length per frame (default: {MAX_PAYLOAD_SIZE})')

    args = parser.parse_args()

    magic = parse_magic_string(args.magic)
    type_filter = parse_type_string(args.type_filter) if hasattr(args, 'type_filter') and args.type_filter else None
    max_payload = args.max_frame if hasattr(args, 'max_frame') else MAX_PAYLOAD_SIZE

    if args.command == 'live':
        live_capture(args.interface, magic, type_filter, max_payload,
                     db_path=args.db_path, show_histogram=args.histogram)
    elif args.command == 'parse':
        chunk_size = getattr(args, 'chunk_size', 0)
        db_path = getattr(args, 'db_path', None)
        parse_from_source(args.file, args.raw, magic, type_filter, max_payload, chunk_size, db_path=db_path)
    elif args.command == 'replay':
        limit = getattr(args, 'limit', None)
        replay_from_db(args.db_path, type_filter=type_filter, limit=limit)
    elif args.command == 'stats':
        stats_from_db(args.db_path)
    elif args.command == 'generate':
        generate_test_file(args.output, magic)


if __name__ == '__main__':
    main()
