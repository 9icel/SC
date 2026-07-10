#!/usr/bin/env bash
# ------------------------------------------------------------
#  Interactive Cloudflare WS Scanner — Premium Edition
#  • Prompts for DOMAIN, PORT, WS_PATH and RANGES_FILE
#  • Runs the original Python scanner with those values
#  • Saves results to result.csv (can be changed in the script)
# ------------------------------------------------------------

# ---------- 0️⃣ ‌   ----------
if [[ -t 1 ]]; then
  BOLD=$'\033[1m'; DIM=$'\033[2m'; RESET=$'\033[0m'
  RED=$'\033[38;5;203m'; GREEN=$'\033[38;5;114m'; YELLOW=$'\033[38;5;221m'
  BLUE=$'\033[38;5;75m'; CYAN=$'\033[38;5;80m'; MAGENTA=$'\033[38;5;176m'
  GRAY=$'\033[38;5;245m'
else
  BOLD=""; DIM=""; RESET=""; RED=""; GREEN=""; YELLOW=""; BLUE=""; CYAN=""; MAGENTA=""; GRAY=""
fi

hr() { printf "%b" "${GRAY}$(printf '─%.0s' $(seq 1 "${1:-60}"))${RESET}\n"; }

banner() {
  echo
  printf "%b" "${CYAN}${BOLD}"
  cat <<'EOF'
  ┌────────────────────────────────────────────────────┐
  │        ☁  Cloudflare WebSocket IP Scanner  ☁        │
  └────────────────────────────────────────────────────┘
EOF
  printf "%b" "${RESET}"
}

prompt() {
  # $1 = emoji+label, $2 = default
  local label="$1" def="$2" val
  read -p "$(printf "%b" "  ${BLUE}➤${RESET} ${label} ${DIM}(‌: ${def})${RESET}: ")" val
  echo "${val:-$def}"
}

banner
echo -e "  ${MAGENTA}${BOLD}    :${RESET}"
hr 56

# ---------- 1️⃣    ----------
DOMAIN=$(prompt "🌐 " "htnlond.par30tekno-mobile.ir")
PORT=$(prompt "🔢 " "8443")
WS_PATH=$(prompt "📁  WebSocket" "/?ed=8880")
RANGES_FILE=$(prompt "📂   IP" "ranges.txt")

hr 56

#     
if [[ ! -f "$RANGES_FILE" ]]; then
  echo -e "  ${RED}${BOLD}❌   '${RANGES_FILE}'  .${RESET}     ."
  exit 1
fi

#    Python   ‌
export DOMAIN PORT WS_PATH RANGES_FILE
export COL_BOLD="$BOLD" COL_DIM="$DIM" COL_RESET="$RESET" COL_RED="$RED" \
       COL_GREEN="$GREEN" COL_YELLOW="$YELLOW" COL_BLUE="$BLUE" COL_CYAN="$CYAN" \
       COL_MAGENTA="$MAGENTA" COL_GRAY="$GRAY"

# ---------- 2️⃣   Python ----------
python3 - <<'PY'
import os
import ipaddress
import socket
import ssl
import time
import csv
import base64
import sys

from concurrent.futures import ThreadPoolExecutor, as_completed

# ----- ‌ (  ‌ ‌)
B   = os.getenv("COL_BOLD", "")
D   = os.getenv("COL_DIM", "")
R   = os.getenv("COL_RESET", "")
RED = os.getenv("COL_RED", "")
GRN = os.getenv("COL_GREEN", "")
YLW = os.getenv("COL_YELLOW", "")
BLU = os.getenv("COL_BLUE", "")
CYN = os.getenv("COL_CYAN", "")
MAG = os.getenv("COL_MAGENTA", "")
GRY = os.getenv("COL_GRAY", "")

# -----   (‌ ‌    )
THREADS = 30
TIMEOUT = 3
OUTPUT_FILE = "result.csv"
TOP_N = 20
PING_COUNT = 5

# ----- ‌ ‌  
DOMAIN = os.getenv("DOMAIN")
PORT = int(os.getenv("PORT"))
WS_PATH = os.getenv("WS_PATH")
RANGES_FILE = os.getenv("RANGES_FILE")

# ------------------------------------------------------------
def load_ranges():
    try:
        with open(RANGES_FILE, "r") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"{RED}❌ ranges.txt not found{R}")
        return []

def generate_ips(ranges):
    ips = []
    for cidr in ranges:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            for ip in net.hosts():
                ips.append(str(ip))
        except Exception:
            continue
    return ips

def make_ws_key():
    return base64.b64encode(os.urandom(16)).decode()

def build_ws_upgrade(host, path, key):
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"\r\n"
    )

def recv_until(sock, marker, max_bytes=4096, timeout=3):
    sock.settimeout(timeout)
    data = b""
    while marker not in data:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
        if len(data) > max_bytes:
            break
    return data

def ws_send_ping(sock, payload=b"ping"):
    mask = os.urandom(4)
    masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    frame = bytes([0x89, 0x80 | len(payload)]) + mask + masked
    sock.send(frame)

def ws_recv_pong(sock, timeout=2):
    try:
        sock.settimeout(timeout)
        data = sock.recv(32)
        return bool(data) and (data[0] & 0x0F) == 0xA
    except Exception:
        return False

def test_ip(ip):
    try:
        start = time.time()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        sock = socket.create_connection((ip, PORT), timeout=TIMEOUT)
        sock.settimeout(TIMEOUT)
        ssock = ctx.wrap_socket(sock, server_hostname=DOMAIN)

        tls_time = (time.time() - start) * 1000

        # WebSocket Upgrade
        ws_key = make_ws_key()
        ssock.send(build_ws_upgrade(DOMAIN, WS_PATH, ws_key).encode())
        response = recv_until(ssock, b"\r\n\r\n", timeout=TIMEOUT)
        decoded = response.decode(errors="ignore")

        if "101" not in decoded:
            status_line = decoded.split("\r\n")[0] if decoded else "no response"
            ssock.close()
            return {
                "ip": ip,
                "status": "WS_FAIL",
                "detail": status_line[:60],
                "tls_latency": round(tls_time, 2),
                "avg_rtt": None,
                "min_rtt": None,
                "max_rtt": None,
                "loss": 100.0,
            }

        # Ping/Pong
        rtts = []
        sent = received = 0
        for _ in range(PING_COUNT):
            try:
                t = time.time()
                ws_send_ping(ssock)
                sent += 1
                if ws_recv_pong(ssock, timeout=2):
                    rtts.append((time.time() - t) * 1000)
                    received += 1
                time.sleep(0.1)
            except Exception:
                break

        ssock.close()
        loss = round((1 - received / sent) * 100, 1) if sent else 100.0

        if received == 0:
            return {
                "ip": ip,
                "status": "OK_NOPONG",
                "detail": "WS OK, no pong replies",
                "tls_latency": round(tls_time, 2),
                "avg_rtt": None,
                "min_rtt": None,
                "max_rtt": None,
                "loss": loss,
            }

        avg_rtt = round(sum(rtts) / len(rtts), 2)
        min_rtt = round(min(rtts), 2)
        max_rtt = round(max(rtts), 2)
        jitter = round(max_rtt - min_rtt, 2)

        return {
            "ip": ip,
            "status": "OK",
            "detail": f"jitter={jitter}ms",
            "tls_latency": round(tls_time, 2),
            "avg_rtt": avg_rtt,
            "min_rtt": min_rtt,
            "max_rtt": max_rtt,
            "loss": loss,
        }

    except (socket.timeout, ConnectionRefusedError, ssl.SSLError):
        return None
    except Exception:
        return None

def save(results):
    with open(OUTPUT_FILE, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "IP",
            "Status",
            "TLS(ms)",
            "Avg_RTT(ms)",
            "Min_RTT(ms)",
            "Max_RTT(ms)",
            "Loss%",
            "Detail",
        ])
        for r in results:
            w.writerow([
                r["ip"],
                r["status"],
                r["tls_latency"],
                r["avg_rtt"] if r["avg_rtt"] is not None else "-",
                r["min_rtt"] if r["min_rtt"] is not None else "-",
                r["max_rtt"] if r["max_rtt"] is not None else "-",
                r["loss"],
                r["detail"],
            ])

def score(r):
    if r["avg_rtt"] is None:
        return 99999
    return r["avg_rtt"] + r["loss"] * 10   # 1 % loss = 10 ms penalty

def hr(n=78):
    print(f"{GRY}{'─' * n}{R}")

def print_progress(scanned, total, ok_count, bar_len=30):
    frac = scanned / total if total else 0
    filled = int(bar_len * frac)
    bar = f"{GRN}{'█' * filled}{GRY}{'░' * (bar_len - filled)}{R}"
    pct = f"{frac * 100:5.1f}%"
    sys.stdout.write(
        f"\r  {CYN}⏳{R} [{bar}] {B}{pct}{R}  "
        f"{scanned}/{total}  {GRN}✅ {ok_count}{R}   "
    )
    sys.stdout.flush()

# ------------------- Main -------------------
print()
hr(56)
print(f"  {MAG}{B}⚙   {R}")
hr(56)
print(f"  {BLU}       :{R} {DOMAIN}")
print(f"  {BLU}        :{R} {PORT}")
print(f"  {BLU} WS     :{R} {WS_PATH}")
print(f"  {BLU}     :{R} {RANGES_FILE}")
hr(56)

ranges = load_ranges()
if not ranges:
    exit(1)

ips = generate_ips(ranges)
print(f"  {CYN}📡 ‌:{R} {len(ranges)}   {CYN}🌍  IP:{R} {len(ips)}   {CYN}🔁  ‌  IP:{R} {PING_COUNT}\n")
hr(56)
print(f"  {B}  ...{R}\n")

results = []
scanned = 0
ok_count = 0
total = len(ips)

with ThreadPoolExecutor(max_workers=THREADS) as ex:
    futures = {ex.submit(test_ip, ip): ip for ip in ips}
    for f in as_completed(futures):
        scanned += 1
        res = f.result()
        if res:
            results.append(res)
            if res["status"] == "OK":
                ok_count += 1
        print_progress(scanned, total, ok_count)

print("\n")
hr(56)

if not results:
    print(f"\n  {RED}{B}❌  IP   {R}\n")
    exit(0)

ok = [r for r in results if r["status"] == "OK"]
nopong = [r for r in results if r["status"] == "OK_NOPONG"]
fail = [r for r in results if r["status"] == "WS_FAIL"]

ok.sort(key=score)
nopong.sort(key=lambda x: x["tls_latency"])

final = (ok + nopong + fail)[:TOP_N]

print(f"\n  {MAG}{B}🏆  IP‌{R}\n")

col = f"{'IP':<17}{'':<12}{'TLS':>8}{'Avg':>9}{'Min':>9}{'Max':>9}{'Loss':>8}   "
print(f"  {B}{col}{R}")
hr(len(col) + 2)

def status_color(status):
    return {"OK": GRN, "OK_NOPONG": YLW, "WS_FAIL": RED}.get(status, GRY)

for r in final:
    avg = f"{r['avg_rtt']}ms" if r['avg_rtt'] is not None else "-"
    mn  = f"{r['min_rtt']}ms" if r['min_rtt'] is not None else "-"
    mx  = f"{r['max_rtt']}ms" if r['max_rtt'] is not None else "-"
    sc = status_color(r["status"])
    line = (
        f"{r['ip']:<17}{sc}{r['status']:<12}{R}{r['tls_latency']:>6}ms{avg:>9}{mn:>9}{mx:>9}"
        f"{r['loss']:>7}%   {D}{r['detail']}{R}"
    )
    print(f"  {line}")

hr(len(col) + 2)

save(final)
print(f"\n  {GRN}💾    :{R} {B}{OUTPUT_FILE}{R}")
if ok:
    best = ok[0]
    print(
        f"  {GRN}{B}🥇  IP:{R} {B}{best['ip']}{R}   "
        f"{GRN}RTT:{R} {best['avg_rtt']}ms   {GRN}Loss:{R} {best['loss']}%"
    )
print()
PY

# ---------- 3️⃣    ----------
chmod +x "$0"
echo -e "  ${GREEN}${BOLD}✅   .${RESET}    : ${CYAN}./$(basename "$0")${RESET}"
echo
