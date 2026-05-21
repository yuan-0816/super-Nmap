import subprocess
import concurrent.futures
import xml.etree.ElementTree as ET
import argparse
import os
import sys
import re
import threading
import time
from datetime import datetime

# Windows 啟用 ANSI escape code
if sys.platform == "win32":
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)

BANNER = r"""
 ____                           _   _
/ ___| _   _ _ __   ___ _ __   | \ | |_ __ ___   __ _ _ __
\___ \| | | | '_ \ / _ \ '__|  |  \| | '_ ` _ \ / _` | '_ \
 ___) | |_| | |_) |  __/ |     | |\  | | | | | | (_| | |_) |
|____/ \__,_| .__/ \___|_|     |_| \_|_| |_| |_|\__,_| .__/
            |_|                                        |_|
  多執行緒 nmap 掃描器
"""

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[31m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
CYAN   = "\033[36m"
DIM    = "\033[2m"

status_lock   = threading.Lock()
thread_status = {}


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
            print(f"\n{RED}[!] 需要管理員權限，請用「以系統管理員身分執行」開啟終端機{RESET}")
            print( "    或在 PowerShell 執行：Start-Process python -Verb RunAs\n")
        else:
            print(f"\n{RED}[!] 需要 root 權限，請用 sudo 執行：{RESET}")
            print(f"    sudo {' '.join(sys.argv)}\n")
        sys.exit(1)


# ── Port 解析工具 ───────────────────────────────────────────

def parse_port_spec(spec):
    """
    展開 port spec 成 sorted list。
    支援：22 / 22,80,443 / 100-200 / 22,80,100-200,443
    """
    if not spec or not spec.strip():
        raise ValueError("port spec 不可為空")

    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            s, e = part.split("-", 1)
            if not s.isdigit() or not e.isdigit():
                raise ValueError(f"port range 格式錯誤：{part}")
            start, end = int(s), int(e)
            if start > end:
                raise ValueError(f"起點不可大於終點：{part}")
            if start < 0 or end > 65535:
                raise ValueError(f"port 超出範圍 0-65535：{part}")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"port 必須是數字：{part}")
            port = int(part)
            if port < 0 or port > 65535:
                raise ValueError(f"port 超出範圍 0-65535：{port}")
            ports.add(port)

    if not ports:
        raise ValueError("沒有有效 port 可掃描")
    return sorted(ports)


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
    從 nmap_args 抽出 -p 的值並移除，
    回傳 (port_spec_str, cleaned_args)
    port_spec_str 預設 "0-65535"
    """
    args      = list(nmap_args)
    port_spec = "0-65535"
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


# ── 顯示 ────────────────────────────────────────────────────

def render_table(num_threads):
    lines = []
    lines.append(f"{CYAN}{'─'*62}{RESET}")
    lines.append(f"{CYAN}  {'執行緒':<6} {'Port 區段':<18} {'進度':<10} {'找到':>5}  {'耗時':>6}{RESET}")
    lines.append(f"{CYAN}{'─'*62}{RESET}")

    with status_lock:
        for tid in range(num_threads):
            info = thread_status.get(tid)
            if not info:
                continue

            # 耗時（完成後鎖定）
            if info.get("end"):
                secs    = int((info["end"] - info["start"]).total_seconds())
                elapsed = f"{secs}s"
            elif info.get("start"):
                secs    = int((datetime.now() - info["start"]).total_seconds())
                elapsed = f"{secs}s"
            else:
                elapsed = ""

            status = info["status"]
            if status == "waiting":
                state_str = f"{DIM}⏳ 等待中{RESET}"
                found     = "-"
            elif status == "running":
                pct       = info.get("progress", 0)
                bar_done  = int(pct / 10)
                bar       = "█" * bar_done + "░" * (10 - bar_done)
                state_str = f"{YELLOW}{bar} {pct:>3.0f}%{RESET}"
                found     = "-"
            elif status == "done":
                state_str = f"{GREEN}✅ 完成{'─'*9}{RESET}"
                found     = str(info.get("found", 0))
            else:
                state_str = f"{RED}❌ 錯誤{RESET}"
                found     = "-"

            port_label = info["range"]
            lines.append(
                f"  T{tid+1:<5} {port_label:<18} {state_str}  {found:>5}  {elapsed:>6}"
            )

    lines.append(f"{CYAN}{'─'*62}{RESET}")
    return lines


def refresh_display(num_threads, stop_event, header_text=""):
    line_count = num_threads + 4

    if sys.platform == "win32":
        # Windows：cls 清整個畫面後重印，避免所有游標計算問題
        def redraw():
            os.system("cls")
            if header_text:
                sys.stdout.write(header_text)
            for line in render_table(num_threads):
                sys.stdout.write(f"{line}\n")
            sys.stdout.flush()

        redraw()
        while not stop_event.is_set():
            time.sleep(0.5)
            redraw()
        redraw()

    else:
        # Linux / macOS：ANSI 游標移動
        def draw(lines):
            sys.stdout.write("\033[J")
            for line in lines:
                sys.stdout.write(f"\033[2K{line}\n")
            sys.stdout.flush()

        def move_up(n):
            sys.stdout.write(f"\033[{n}A")
            sys.stdout.flush()

        draw(render_table(num_threads))
        while not stop_event.is_set():
            time.sleep(0.5)
            move_up(line_count)
            draw(render_table(num_threads))
        move_up(line_count)
        draw(render_table(num_threads))


# ── nmap 執行 ────────────────────────────────────────────────

def run_nmap(base_args, port_chunk, thread_id):
    spec       = ports_to_spec(port_chunk)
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

    cmd  = base_args + ["--stats-every", "2s", "-p", spec, "-oX", "-"]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        encoding="utf-8",
        errors="replace",
    )

    def read_stderr():
        try:
            # iter(..., '') 遇到 EOF 自動停止，不會碰到已關閉的 pipe
            for line in iter(proc.stderr.readline, ""):
                m = re.search(r"About ([\d.]+)% done", line)
                if m:
                    with status_lock:
                        thread_status[thread_id]["progress"] = float(m.group(1))
        except (ValueError, OSError):
            pass  # pipe 已關閉，安全忽略

    t = threading.Thread(target=read_stderr, daemon=True)
    t.start()

    # 手動讀 stdout，不用 communicate()，避免提早關閉 stderr pipe
    stdout = proc.stdout.read()
    proc.stdout.close()
    proc.wait()
    t.join(timeout=3)

    ports = parse_nmap_xml(stdout)

    with status_lock:
        thread_status[thread_id].update({
            "status":   "done",
            "found":    len(ports),
            "progress": 100,
            "end":      datetime.now(),
        })

    return spec, stdout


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
            portid      = port_elem.get("portid")
            proto       = port_elem.get("protocol")
            state_elem  = port_elem.find("state")
            service_elem= port_elem.find("service")
            if state_elem is None:
                continue
            state_val = state_elem.get("state")
            if state_val not in include_states:
                continue                          # 過濾 closed / filtered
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
  sudo uv run superNmap.py -t <執行緒數> --nmap <nmap 完整參數>

範例：
  sudo uv run superNmap.py -t 8  --nmap -sU -T4 --open 192.168.87.73
  sudo uv run superNmap.py -t 8  --nmap -sU -T4 --open -p 0-65535 192.168.87.73
  sudo uv run superNmap.py -t 8  --nmap -sU -T4 --open -p 22,80,443,8000-9000 192.168.87.73
  sudo uv run superNmap.py -t 4  --nmap -sV --open 192.168.87.73

說明：
  -t       切幾段同時跑（預設 8）
  --nmap   完整 nmap 參數，-p 支援原生 nmap 語法
           例如：-p 22,80,100-200,443
           沒有 -p 預設掃描 0-65535
           -oX 由 superNmap 自動加入

Port 狀態：
  open            收到回應，確定開放
  open|filtered   無回應，可能開放或被防火牆過濾
  closed          收到 ICMP Unreachable，確定關閉
        """
    )
    parser.add_argument("-t", type=int, default=8, metavar="N",
                        help="執行緒數量（預設：8）")
    parser.add_argument("--nmap", nargs=argparse.REMAINDER, metavar="ARGS",
                        help="nmap 參數（--nmap 之後的所有內容）")

    args      = parser.parse_args()
    nmap_args = args.nmap or []

    if not nmap_args:
        print(f"{RED}[!] 請用 --nmap 提供 nmap 參數{RESET}")
        print( "    例如：sudo uv run superNmap.py -t 8 --nmap -sU -T4 192.168.87.73")
        sys.exit(1)

    check_root()

    if nmap_args[0] == "nmap":
        nmap_args = nmap_args[1:]

    # 抽出 -p，其餘當 base_args
    port_spec, cleaned_args = extract_port_spec(nmap_args)
    base_args = ["nmap"] + cleaned_args

    # 展開 port list 並切分
    try:
        all_ports = parse_port_spec(port_spec)
    except ValueError:
        print(f"{RED}[!] -p 格式錯誤：{port_spec}{RESET}")
        sys.exit(1)

    if args.t < 1:
        print(f"{RED}[!] -t 必須 >= 1{RESET}")
        sys.exit(1)

    num_threads = min(args.t, len(all_ports))
    chunks      = split_port_list(all_ports, num_threads)
    all_results = []
    start_time  = datetime.now()

    # 初始化狀態
    for i, chunk in enumerate(chunks):
        thread_status[i] = {
            "range":  ports_to_spec(chunk),
            "status": "waiting", "found": 0, "start": None, "end": None,
        }

    header_text = (
        f"{CYAN}{BOLD}{BANNER}{RESET}\n"
        f"  目標指令 : {BOLD}{' '.join(base_args)}{RESET}\n"
        f"  Port 指定: {port_spec}  ({len(all_ports)} ports)\n"
        f"  執行緒   : {num_threads} 段同時掃描\n"
        f"  開始時間 : {start_time.strftime('%H:%M:%S')}\n"
    )
    sys.stdout.write(header_text)
    sys.stdout.flush()

    stop_event     = threading.Event()
    display_thread = threading.Thread(
        target=refresh_display, args=(num_threads, stop_event, header_text), daemon=True
    )
    display_thread.start()

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = {
            executor.submit(run_nmap, base_args, chunk, i): i
            for i, chunk in enumerate(chunks)
        }
        errors = []
        for future in concurrent.futures.as_completed(futures):
            try:
                _, xml_output = future.result()
                all_results.extend(parse_nmap_xml(xml_output))
            except RuntimeError as e:
                errors.append(str(e))

        if errors:
            print(f"\n{RED}[!] 部分執行緒發生錯誤：{RESET}")
            for err in errors:
                print(f"  {err}\n")

    stop_event.set()
    display_thread.join()

    elapsed = datetime.now() - start_time
    all_results.sort(key=lambda x: int(x["port"]))

    print(f"\n{GREEN}{BOLD}{'='*62}{RESET}")
    print(f"  掃描完成！總耗時: {BOLD}{elapsed}{RESET}")
    print(f"  共發現 {YELLOW}{BOLD}{len(all_results)}{RESET} 個 port")
    print(f"{GREEN}{BOLD}{'='*62}{RESET}")

    if all_results:
        print(f"\n  {BOLD}{'PORT':<12} {'STATE':<18} {'SERVICE':<14} REASON{RESET}")
        print(f"  {'-'*58}")
        for r in all_results:
            label       = f"{r['port']}/{r['proto']}"
            state_color = GREEN if r["state"] == "open" else YELLOW
            print(f"  {label:<12} {state_color}{r['state']:<18}{RESET} {r['service']:<14} {r['reason']}")
    else:
        print(f"\n  {DIM}（未發現任何開放 port）{RESET}")

    print()


if __name__ == "__main__":
    main()