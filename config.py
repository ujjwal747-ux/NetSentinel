from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
CAPTURE_DIR = DATA_DIR / "captures"
REPORT_DIR = DATA_DIR / "reports"
DB_PATH = DATA_DIR / "netsentinel.db"

# These are initial lab defaults, not universal attack thresholds.
DETECTION_CONFIG = {
    "port_scan": {"unique_ports": 15, "window_seconds": 10, "cooldown_seconds": 30},
    "syn_rate": {"packets": 80, "window_seconds": 10, "cooldown_seconds": 30},
    "udp_rate": {"packets": 250, "window_seconds": 10, "cooldown_seconds": 30},
    "icmp_rate": {"packets": 120, "window_seconds": 10, "cooldown_seconds": 30},
    "connection_burst": {"syn_attempts": 60, "window_seconds": 10, "cooldown_seconds": 30},
    "dns_rate": {"queries": 100, "window_seconds": 30, "cooldown_seconds": 60},
    "repeated_service": {"attempts": 35, "window_seconds": 30, "cooldown_seconds": 30},
    "beaconing": {"minimum_intervals": 6, "tolerance": 0.15, "cooldown_seconds": 120},
    "traffic_spike": {"minimum_packets": 100, "multiplier": 5, "window_seconds": 10, "cooldown_seconds": 60},
}
LIVE_QUEUE_SIZE = 10000
LIVE_BATCH_SIZE = 1500
LIVE_HISTORY_SIZE = 20000

for directory in (DATA_DIR, CAPTURE_DIR, REPORT_DIR):
    directory.mkdir(parents=True, exist_ok=True)
