"""Thread-safe live capture adapter. Capture callback never calls Streamlit."""
from collections import deque
from queue import Queue, Empty, Full
from threading import Lock
from time import time
from scapy.all import AsyncSniffer
from analysis.packet_parser import packet_to_record
from config import LIVE_QUEUE_SIZE

class LiveCaptureManager:
    def __init__(self, interface=None, bpf_filter="ip or ip6", queue_size=LIVE_QUEUE_SIZE):
        self.interface = interface or None
        self.bpf_filter = bpf_filter
        self.queue = Queue(maxsize=queue_size)
        self.sniffer = None
        self.lock = Lock()
        self.started_at = None
        self.total_seen = 0
        self.total_dropped = 0
        self.last_packet_at = None
        self.errors = []

    @property
    def running(self):
        return bool(self.sniffer and self.sniffer.running)

    def _on_packet(self, packet):
        try:
            record = packet_to_record(packet)
            with self.lock:
                self.total_seen += 1
                self.last_packet_at = time()
            try:
                self.queue.put_nowait(record)
            except Full:
                with self.lock:
                    self.total_dropped += 1
        except Exception as exc:
            with self.lock:
                self.errors.append(str(exc))
                self.errors = self.errors[-10:]

    def start(self):
        if self.running:
            return
        self.queue = Queue(maxsize=self.queue.maxsize)
        self.started_at = time()
        self.sniffer = AsyncSniffer(
            iface=self.interface, filter=self.bpf_filter,
            prn=self._on_packet, store=False
        )
        self.sniffer.start()

    def stop(self):
        if self.sniffer and self.sniffer.running:
            self.sniffer.stop()

    def drain(self, limit=1500):
        batch = []
        for _ in range(limit):
            try:
                batch.append(self.queue.get_nowait())
            except Empty:
                break
        return batch

    def stats(self):
        with self.lock:
            return {
                "total_seen": self.total_seen,
                "total_dropped": self.total_dropped,
                "queued": self.queue.qsize(),
                "last_packet_at": self.last_packet_at,
                "errors": list(self.errors),
                "running": self.running,
            }
