#  uv run .\superNmap.py -t 150 --only-open --nmap -p- -sU -sT -T4 --datadir C:\Users\user\Documents\nmap_mavlink --script C:\Users\user\Documents\nmap_mavlink\mavlink-detect.nse 192.168.0.100
import subprocess
import concurrent.futures
import xml.etree.ElementTree as ET
import argparse
import os
import sys
import re
import threading
import tempfile
from datetime import datetime

from rich.console import Console, Group
from rich.live import Live
from rich.table import Table
from rich.text import Text
from rich.progress_bar import ProgressBar
from rich import box

console = Console()

BANNER = r"""
                                                                       
 ▄▄▄▄▄▄▄                               ▄▄▄    ▄▄▄                      
█████▀▀▀                               ████▄  ███                      
 ▀████▄  ██ ██ ████▄ ▄█▀█▄ ████▄       ███▀██▄███ ███▄███▄  ▀▀█▄ ████▄ 
   ▀████ ██ ██ ██ ██ ██▄█▀ ██ ▀▀ ▀▀▀▀▀ ███  ▀████ ██ ██ ██ ▄█▀██ ██ ██ 
███████▀ ▀██▀█ ████▀ ▀█▄▄▄ ██          ███    ███ ██ ██ ██ ▀█▄██ ████▀ 
               ██                                                ██    
               ▀▀                                                ▀▀    
"""


PORT_MIN, PORT_MAX = 0, 65535
NMAP_FULL = (1, 65535)          # nmap 的 -p- 代表 1-65535

status_lock        = threading.Lock()
thread_status      = {}
_active_procs      = []
_active_procs_lock = threading.Lock()


def _kill_all_procs():
    with _active_procs_lock:
        for proc in list(_active_procs):
            try:
                proc.terminate()
            except Exception:
                pass


class PortSpecError(ValueError):
    pass


def is_admin():
    """跨平台管理員/root 權限檢查"""
    if sys.platform == "win32":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    else:
        return os.geteuid() == 0


def check_root():
    if not is_admin():
        if sys.platform == "win32":
            console.print("\n[red][!] 需要管理員權限，請用「以系統管理員身分執行」開啟終端機[/]")
            console.print("    或在 PowerShell 執行：Start-Process python -Verb RunAs\n")
        else:
            console.print("\n[red][!] 需要 root 權限，請用 sudo 執行：[/]")
            console.print(f"    sudo {' '.join(sys.argv)}\n")
        sys.exit(1)


# ── Port 解析工具（支援原生 nmap 寫法）──────────────────────

def preprocess_port_spec(spec):
    """
    處理協定前綴（T:/U:/S:/P:）與服務名稱。
    回傳 (純數字 spec, proto)；不支援的寫法丟出清楚的錯誤。
    """
    if not spec or not spec.strip():
        raise PortSpecError("port spec 不可為空")
    spec = spec.strip()

    parts = spec.split(",")
    if not any(":" in p for p in parts):
        return spec, None

    prefixes = set()
    cleaned  = []
    for p in parts:
        p = p.strip()
        if ":" in p:
            pre, rest = p.split(":", 1)
            pre = pre.upper()
            if pre not in ("T", "U", "S", "P"):
                raise PortSpecError(f"未知的協定前綴「{pre}:」（只支援 T:/U:/S:/P:）")
            prefixes.add(pre)
            p = rest
        cleaned.append(p)

    if len(prefixes) > 1:
        raise PortSpecError(
            "偵測到混合協定前綴（例如 T: 與 U: 並存）。\n"
            "    superNmap 以 port 號分段平行掃描，無法在單次切分中同時處理不同協定。\n"
            "    請拆成兩條指令分別執行，例如：\n"
            "      --nmap -sT -p 80,443 <目標>\n"
            "      --nmap -sU -p 53     <目標>"
        )
    return ",".join(cleaned), (prefixes.pop() if prefixes else None)


def parse_port_spec(spec):
    """
    展開 port spec 成 sorted list，回傳 (ports, proto)。
    支援原生 nmap 寫法：
      22 / 22,80,443 / 100-200 / 22,80,100-200,443
      -        (全部，等同 1-65535)
      N-       (N 到 65535)
      -N       (1 到 N)
      U:53 / T:1-1000   (單一協定前綴會被保留並套用到每個分段)
    """
    spec, proto = preprocess_port_spec(spec)

    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue

        if part == "-":                       # -p-  全 port
            ports.update(range(NMAP_FULL[0], NMAP_FULL[1] + 1))
            continue

        if "-" in part:
            s, e = part.split("-", 1)
            s, e = s.strip(), e.strip()
            if (s and not s.isdigit()) or (e and not e.isdigit()):
                raise PortSpecError(f"不支援的 port 寫法「{part}」（服務名稱請改用數字）")
            start = int(s) if s else NMAP_FULL[0]
            end   = int(e) if e else NMAP_FULL[1]
            if start > end:
                raise PortSpecError(f"起點不可大於終點：{part}")
            if start < PORT_MIN or end > PORT_MAX:
                raise PortSpecError(f"port 超出範圍 {PORT_MIN}-{PORT_MAX}：{part}")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise PortSpecError(f"不支援的 port 寫法「{part}」（服務名稱請改用數字）")
            v = int(part)
            if v < PORT_MIN or v > PORT_MAX:
                raise PortSpecError(f"port 超出範圍 {PORT_MIN}-{PORT_MAX}：{v}")
            ports.add(v)

    if not ports:
        raise PortSpecError("沒有有效 port 可掃描")
    return sorted(ports), proto


def ports_to_spec(ports):
    """把 port list 壓回 nmap spec 字串（合併連續段）"""
    if not ports:
        return ""
    ranges = []
    start = end = ports[0]
    for p in ports[1:]:
        if p == end + 1:
            end = p
        else:
            ranges.append(str(start) if start == end else f"{start}-{end}")
            start = end = p
    ranges.append(str(start) if start == end else f"{start}-{end}")
    return ",".join(ranges)


def extract_port_spec(nmap_args):
    """
    從 nmap_args 抽出 -p 的值並移除，回傳 (port_spec_str, cleaned_args)。
    沒有 -p 時 port_spec_str 為 None。
    """
    args      = list(nmap_args)
    port_spec = None
    i = 0
    while i < len(args):
        if args[i] == "-p" and i + 1 < len(args):
            port_spec = args[i + 1]
            args.pop(i); args.pop(i)
            continue
        elif args[i].startswith("-p") and len(args[i]) > 2:
            port_spec = args[i][2:]
            args.pop(i)
            continue
        i += 1
    return port_spec, args


def sanitize_nmap_args(args):
    """
    讓使用者可以貼近原生 nmap 寫法，同時避免和 superNmap 內部需求衝突。
    - 移除使用者自帶的輸出旗標（-oX/-oN/-oG/-oA/-oS）：superNmap 需要自己收 XML。
    - 偵測 --stats-every：使用者有給就用他的，否則之後自動補。
    回傳 (cleaned_args, warnings, has_stats_every)
    """
    out_flags = {"-oX", "-oN", "-oG", "-oA", "-oS"}
    cleaned, warnings = [], []
    has_stats = False
    i = 0
    while i < len(args):
        a = args[i]
        if a in out_flags:
            warnings.append(f"已忽略輸出旗標 {a}（superNmap 會自行處理結果輸出）")
            i += 2 if (i + 1 < len(args) and not args[i + 1].startswith("-")) else 1
            continue
        if a.startswith("-o") and len(a) > 2 and a[:3] in {"-oX", "-oN", "-oG", "-oA", "-oS"}:
            warnings.append(f"已忽略輸出旗標 {a}（superNmap 會自行處理結果輸出）")
            i += 1
            continue
        if a == "--stats-every":
            has_stats = True
        cleaned.append(a)
        i += 1
    return cleaned, warnings, has_stats


def split_port_list(ports, n):
    """把 port list 切成 n 份，回傳 list of list"""
    if n < 1:
        raise ValueError("執行緒數量必須 >= 1")
    if not ports:
        raise ValueError("port list 不可為空")
    n = min(n, len(ports))
    base  = len(ports) // n
    extra = len(ports) %  n
    chunks, start = [], 0
    for i in range(n):
        end   = start + base + (1 if i < extra else 0)
        chunk = ports[start:end]
        if chunk:
            chunks.append(chunk)
        start = end
    return chunks


# ── 顯示（rich Live，自適應終端機高度）──────────────────────

def _progress_cell(pct, width=10):
    """進度條 + 百分比，包成小 grid 塞進欄位"""
    grid = Table.grid(padding=(0, 1))
    grid.add_column()
    grid.add_column(justify="right", width=4)
    grid.add_row(
        ProgressBar(total=100, completed=pct, width=width,
                    complete_style="yellow", finished_style="green"),
        f"{pct:>3.0f}%",
    )
    return grid


def _effective_pct(info):
    s = info["status"]
    if s == "done":
        return 100.0
    if s == "running":
        return min(99.0, float(info.get("progress", 0)))
    return 0.0


def build_summary(snapshot, num_threads, elapsed_s):
    """整體摘要：總進度條 + 各狀態數量 + 找到數 + 耗時。執行緒再多也只佔一行。"""
    waiting = sum(1 for i in snapshot if i["status"] == "waiting")
    running = sum(1 for i in snapshot if i["status"] == "running")
    done    = sum(1 for i in snapshot if i["status"] == "done")
    error   = sum(1 for i in snapshot if i["status"] == "error")
    found   = sum(i.get("found", 0) for i in snapshot)
    overall = (sum(_effective_pct(i) for i in snapshot) / len(snapshot)) if snapshot else 0.0

    counts = f"✅ {done}  🔄 {running}  ⏳ {waiting}"
    if error:
        counts += f"  ❌ {error}"
    mm, ss = divmod(int(elapsed_s), 60)

    grid = Table.grid(padding=(0, 2))
    for _ in range(5):
        grid.add_column()
    grid.add_row(
        Text("總進度", style="bold cyan"),
        _progress_cell(overall, width=24),
        Text(counts, style="white"),
        Text(f"找到 {found}", style="bold yellow"),
        Text(f"{mm:02d}:{ss:02d}", style="dim"),
    )
    return grid


def _state_and_found(info):
    s = info["status"]
    if s == "waiting":
        return Text("⏳ 等待中", style="dim"), "-"
    if s == "running":
        return _progress_cell(info.get("progress", 0)), "-"
    if s == "done":
        return Text("✅ 完成", style="bold green"), str(info.get("found", 0))
    return Text("❌ 錯誤", style="bold red"), "-"


def build_thread_table(rows, caption=None):
    table = Table(
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold cyan",
        expand=False,
        pad_edge=False,
        caption=caption,
        caption_style="dim",
    )
    table.add_column("執行緒", width=6)
    table.add_column("Port 區段", width=18, no_wrap=True)
    table.add_column("進度", width=18)
    table.add_column("找到", justify="right", width=4)
    table.add_column("耗時", justify="right", width=6)

    for tid, info in rows:
        # 耗時
        if info.get("end") and info.get("start"):
            elapsed = f"{int((info['end'] - info['start']).total_seconds())}s"
        elif info.get("start"):
            elapsed = f"{int((datetime.now() - info['start']).total_seconds())}s"
        else:
            elapsed = ""
        state, found = _state_and_found(info)
        table.add_row(f"T{tid + 1}", info["range"], state, found, elapsed)
    return table


def build_thread_table_with_done(active_rows, done_rows, caption=None):
    """active 執行緒完整列 + 底部 done 折疊摘要列"""
    table = Table(
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold cyan",
        expand=False,
        pad_edge=False,
        caption=caption,
        caption_style="dim",
    )
    table.add_column("執行緒", width=6)
    table.add_column("Port 區段", width=18, no_wrap=True)
    table.add_column("進度", width=18)
    table.add_column("找到", justify="right", width=4)
    table.add_column("耗時", justify="right", width=6)

    for tid, info in active_rows:
        if info.get("end") and info.get("start"):
            elapsed = f"{int((info['end'] - info['start']).total_seconds())}s"
        elif info.get("start"):
            elapsed = f"{int((datetime.now() - info['start']).total_seconds())}s"
        else:
            elapsed = ""
        state, found = _state_and_found(info)
        table.add_row(f"T{tid + 1}", info["range"], state, found, elapsed)

    if done_rows:
        done_found = sum(i.get("found", 0) for _, i in done_rows)
        table.add_row(
            f"✅ ×{len(done_rows)}",
            "",
            Text("全部完成", style="bold green"),
            str(done_found),
            "",
        )

    return table


def build_display(num_threads, start_time):
    """
    自適應顯示：摘要永遠顯示。
    active（running/waiting/error）執行緒全部顯示，超出版面才截斷並加 caption。
    done 執行緒永遠折疊成一列摘要，不佔用 active 的版面。
    """
    with status_lock:
        rows = [(tid, dict(thread_status[tid]))
                for tid in range(num_threads) if tid in thread_status]
    snapshot = [info for _, info in rows]

    elapsed_s = (datetime.now() - start_time).total_seconds()
    summary   = build_summary(snapshot, num_threads, elapsed_s)

    active_rows = [(tid, info) for tid, info in rows if info["status"] in ("running", "waiting", "error")]
    done_rows   = [(tid, info) for tid, info in rows if info["status"] == "done"]

    # 預留：摘要(1) + 表頭/上下框(3) + done 摘要列(1) + 安全邊界(3)
    term_h     = console.size.height or 24
    max_active = max(1, term_h - 8)

    if len(active_rows) <= max_active:
        shown_active  = active_rows
        hidden_active = 0
    else:
        shown_active  = active_rows[:max_active]
        hidden_active = len(active_rows) - max_active

    cap   = f"… 另 {hidden_active} 個執行中執行緒" if hidden_active else None
    table = build_thread_table_with_done(shown_active, done_rows, caption=cap)

    return Group(summary, table)


class StatusDisplay:
    """讓 Live 每次刷新時自動重算畫面（透過 __rich__ 協定）"""
    def __init__(self, num_threads, start_time):
        self.num_threads = num_threads
        self.start_time  = start_time

    def __rich__(self):
        return build_display(self.num_threads, self.start_time)


def build_header(base_args, port_label, total_ports, num_threads, start_time):
    info = Text()
    info.append("  目標指令 : ", style="bold")
    info.append(" ".join(base_args) + "\n", style="bold white")
    info.append("  Port 指定: ", style="bold")
    info.append(f"{port_label}  ({total_ports} ports)\n")
    info.append("  執行緒   : ", style="bold")
    info.append(f"{num_threads} 段同時掃描\n")
    info.append("  開始時間 : ", style="bold")
    info.append(start_time.strftime("%H:%M:%S"))
    return info


def print_results(all_results, elapsed):
    console.print()
    console.rule(f"[bold green]掃描完成！總耗時 {elapsed}", style="green")
    console.print(f"  共發現 [bold yellow]{len(all_results)}[/] 個 port")

    if all_results:
        table = Table(box=box.SIMPLE_HEAD, header_style="bold",
                      border_style="dim", pad_edge=False)
        table.add_column("PORT")
        table.add_column("STATE")
        table.add_column("SERVICE")
        table.add_column("REASON")
        for r in all_results:
            label = f"{r['port']}/{r['proto']}"
            color = "green" if r["state"] == "open" else "yellow"
            table.add_row(label, f"[{color}]{r['state']}[/]", r["service"], r["reason"])
        console.print(table)
    else:
        console.print("  [dim]（未發現任何開放 port）[/]")
    console.print()


# ── nmap 執行 ────────────────────────────────────────────────

def _update_progress(thread_id, text):
    """從 nmap 輸出行解析『About X% done』並更新進度"""
    m = re.search(r"About ([\d.]+)% done", text)
    if m:
        new_pct = float(m.group(1))
        with status_lock:
            if thread_id in thread_status:
                current = thread_status[thread_id].get("progress", 0)
                thread_status[thread_id]["progress"] = max(current, new_pct)


def _run_with_pty(cmd, thread_id):
    """
    Linux/macOS：用偽終端 (PTY) 跑 nmap。
    nmap 偵測到對 tty 輸出時會即時 flush 進度（避免 pipe 區塊緩衝把進度卡住）。
    nmap 的狀態/進度輸出走 stdout，這裡把 stdout+stderr 都導到同一個 PTY 一起讀。
    """
    import pty
    import select

    master, slave = pty.openpty()
    proc = subprocess.Popen(cmd, stdout=slave, stderr=slave, close_fds=True)
    os.close(slave)
    with _active_procs_lock:
        _active_procs.append(proc)

    buf = ""
    try:
        while True:
            try:
                r, _, _ = select.select([master], [], [], 0.2)
            except (OSError, ValueError):
                break
            if master in r:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:                       # 子程序結束，PTY EOF
                    break
                buf += data.decode("utf-8", "replace")
                # 進度行可能以 \n 或 \r 結尾，逐段解析
                segments = re.split(r"[\r\n]", buf)
                buf = segments.pop()               # 最後一段可能不完整，留著
                for seg in segments:
                    _update_progress(thread_id, seg)
            elif proc.poll() is not None:
                break
    finally:
        try:
            os.close(master)
        except OSError:
            pass
        with _active_procs_lock:
            try:
                _active_procs.remove(proc)
            except ValueError:
                pass
    proc.wait()


def _run_with_pipe(cmd, thread_id):
    """Windows：無 PTY，退回 pipe（stderr 併入 stdout 一起讀）。
    區塊緩衝可能使進度更新較不即時，但功能正常。"""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        encoding="utf-8",
        errors="replace",
    )
    with _active_procs_lock:
        _active_procs.append(proc)
    try:
        for line in iter(proc.stdout.readline, ""):
            _update_progress(thread_id, line)
    except (ValueError, OSError):
        pass
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
        with _active_procs_lock:
            try:
                _active_procs.remove(proc)
            except ValueError:
                pass
    proc.wait()


def run_nmap(base_args, port_chunk, thread_id, proto=None, include_states=None):
    spec = ports_to_spec(port_chunk)
    if proto:                                       # 保留使用者的協定前綴
        spec = f"{proto}:{spec}"
    port_label = f"{port_chunk[0]}-{port_chunk[-1]}"

    with status_lock:
        thread_status[thread_id] = {
            "range":    port_label,
            "status":   "running",
            "found":    0,
            "start":    datetime.now(),
            "end":      None,
            "progress": 0,
        }

    # XML 寫到暫存檔（不佔用 stdout，避免與進度輸出互相干擾）
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="supernmap_")
    os.close(fd)
    cmd = base_args + ["-p", spec, "-oX", xml_path]

    try:
        if sys.platform == "win32":
            _run_with_pipe(cmd, thread_id)
        else:
            _run_with_pty(cmd, thread_id)

        with open(xml_path, "r", encoding="utf-8", errors="replace") as f:
            xml_output = f.read()
    except Exception:
        with status_lock:
            if thread_id in thread_status:
                thread_status[thread_id].update({"status": "error", "end": datetime.now()})
        raise
    finally:
        try:
            os.unlink(xml_path)
        except OSError:
            pass

    ports = parse_nmap_xml(xml_output, include_states)
    with status_lock:
        thread_status[thread_id].update({
            "status":   "done",
            "found":    len(ports),
            "progress": 100,
            "end":      datetime.now(),
        })
    return spec, xml_output


def parse_nmap_xml(xml_str, include_states=None):
    """
    解析 nmap XML，預設只回傳 open / open|filtered。
    避免 closed / filtered 被誤算進結果。
    """
    if include_states is None:
        include_states = {"open", "open|filtered"}

    found = []
    try:
        root = ET.fromstring(xml_str)
        for port_elem in root.findall(".//port"):
            portid       = port_elem.get("portid")
            proto        = port_elem.get("protocol")
            state_elem   = port_elem.find("state")
            service_elem = port_elem.find("service")
            if state_elem is None:
                continue
            state_val = state_elem.get("state")
            if state_val not in include_states:
                continue
            found.append({
                "port":    portid,
                "proto":   proto,
                "state":   state_val,
                "reason":  state_elem.get("reason"),
                "service": service_elem.get("name") if service_elem is not None else "unknown",
            })
    except ET.ParseError:
        pass
    return found


# ── 主程式 ───────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="superNmap",
        description=BANNER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用方式：
  sudo uv run superNmap.py -t <執行緒數> --nmap <原生 nmap 參數>

範例：
  sudo uv run superNmap.py -t 8  --nmap -sU -T4 --open 192.168.87.73
  sudo uv run superNmap.py -t 8  --nmap -sS -T4 --open -p- 192.168.87.73
  sudo uv run superNmap.py -t 8  --nmap -sU -T4 --open -p 22,80,443,8000-9000 192.168.87.73
  sudo uv run superNmap.py -t 4  --nmap -sV --open -p 1-1000 192.168.87.73

說明：
  -t       切幾段同時跑（預設 8）
  --nmap   後面完全照原生 nmap 寫法，-p 支援原生語法：
             -p-            全部 port（1-65535）
             -p 80-         80 到 65535
             -p -1000       1 到 1000
             -p 22,80,100-200,443
             -p U:53 / -p T:1-1000   單一協定前綴會套用到每個分段
           沒有 -p 預設掃 0-65535
           輸出旗標（-oX/-oN/...）由 superNmap 接管，會自動忽略

Port 狀態：
  open            收到回應，確定開放
  open|filtered   無回應，可能開放或被防火牆過濾
  closed          收到 ICMP Unreachable，確定關閉
        """
    )
    parser.add_argument("-t", type=int, default=8, metavar="N",
                        help="執行緒數量（預設：8）")
    parser.add_argument("--only-open", action="store_true",
                        help="只顯示 open 狀態，排除 open|filtered")
    parser.add_argument("--nmap", nargs=argparse.REMAINDER, metavar="ARGS",
                        help="原生 nmap 參數（--nmap 之後的所有內容）")

    args           = parser.parse_args()
    nmap_args      = args.nmap or []
    include_states = {"open"} if args.only_open else None

    if not nmap_args:
        console.print("[red][!] 請用 --nmap 提供 nmap 參數[/]")
        console.print("    例如：sudo uv run superNmap.py -t 8 --nmap -sU -T4 192.168.87.73")
        sys.exit(1)

    check_root()

    if nmap_args[0] == "nmap":
        nmap_args = nmap_args[1:]

    # 抽出 -p，清掉會衝突的輸出旗標
    port_spec, rest_args = extract_port_spec(nmap_args)
    cleaned_args, warnings, has_stats = sanitize_nmap_args(rest_args)

    # 不支援的「無法依 port 切分」旗標：-F / --top-ports
    for flag in cleaned_args:
        if flag == "-F" or flag == "--top-ports":
            console.print(f"[red][!] 不支援 {flag}[/]：superNmap 需要明確的 port 範圍才能分段平行掃描。")
            console.print("    請改用 -p 指定，例如 -p-（全部）或 -p 1-1000。")
            sys.exit(1)

    # 沒給 -p 就用預設
    if port_spec is None:
        port_spec = "0-65535"

    try:
        all_ports, proto = parse_port_spec(port_spec)
    except PortSpecError as e:
        console.print(f"[red][!] -p 格式錯誤：[/]{e}")
        sys.exit(1)

    if args.t < 1:
        console.print("[red][!] -t 必須 >= 1[/]")
        sys.exit(1)

    # 自動補 --stats-every（使用者沒給才補）讓進度能即時更新
    base_args = ["nmap"] + cleaned_args
    if not has_stats:
        base_args += ["--stats-every", "2s"]

    num_threads = min(args.t, len(all_ports))
    chunks      = split_port_list(all_ports, num_threads)
    all_results = []
    start_time  = datetime.now()

    # 初始化狀態
    for i, chunk in enumerate(chunks):
        label = ports_to_spec(chunk)
        if proto:
            label = f"{proto}:{label}"
        thread_status[i] = {
            "range":  label,
            "status": "waiting", "found": 0, "start": None, "end": None, "progress": 0,
        }

    # banner + 標頭（靜態，印一次）
    console.print(Text(BANNER, style="bold cyan"))
    console.print(build_header(base_args, port_spec, len(all_ports), num_threads, start_time))
    for w in warnings:
        console.print(f"  [yellow]· {w}[/]")
    console.print()

    errors      = []
    interrupted = False
    try:
        with Live(StatusDisplay(num_threads, start_time), console=console,
                  refresh_per_second=8, transient=False):
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
                futures = {
                    executor.submit(run_nmap, base_args, chunk, i, proto, include_states): i
                    for i, chunk in enumerate(chunks)
                }
                try:
                    for future in concurrent.futures.as_completed(futures):
                        try:
                            _, xml_output = future.result()
                            all_results.extend(parse_nmap_xml(xml_output, include_states))
                        except Exception as e:
                            errors.append(str(e))
                except KeyboardInterrupt:
                    interrupted = True
                    _kill_all_procs()
                    for f in futures:
                        f.cancel()
    except KeyboardInterrupt:
        interrupted = True
        _kill_all_procs()

    if interrupted:
        console.print("\n[yellow][!] 掃描已被使用者中斷[/]")
        sys.exit(0)

    if errors:
        console.print("\n[red][!] 部分執行緒發生錯誤：[/]")
        for err in errors:
            console.print(f"  {err}")

    # 靜態完整執行緒摘要（T1 → Tn 順序，不受 Live 最後一幀影響）
    with status_lock:
        final_rows = [(tid, dict(thread_status[tid]))
                      for tid in range(num_threads) if tid in thread_status]
    console.rule("[bold cyan]執行緒摘要", style="cyan")
    console.print(build_thread_table(final_rows))

    elapsed = datetime.now() - start_time
    all_results.sort(key=lambda x: int(x["port"]))
    print_results(all_results, elapsed)


if __name__ == "__main__":
    main()


