import sys
import os
import json
import time
import importlib

# ── PATH SETUP ──
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
sys.path.insert(0, os.path.join(BASE_DIR, "src"))
from security import safe_file_id, safe_filename, valid_service_url, expected_sha256

REQUIREMENTS = {
    "requests":        {"import": "requests", "pip": "requests[socks]>=2.32.4,<3"},
    "rich":            {"import": "rich",     "pip": "rich>=13.0.0"},
    "Pillow":          {"import": "PIL",      "pip": "Pillow>=10.0.0"},
    "beautifulsoup4":  {"import": "bs4",      "pip": "beautifulsoup4"},
}


# ════════════════ REQUIREMENT CHECKING ════════════════

def get_version(import_name):
    """Get installed version of a package."""
    try:
        module = importlib.import_module(import_name)
        return getattr(module, "__version__", "unknown")
    except ImportError:
        return None


def check_requirements():
    """Check imports only; never install packages automatically."""
    os.makedirs(DATA_DIR, exist_ok=True)
    missing = [key for key, info in REQUIREMENTS.items() if get_version(info["import"]) is None]
    if missing:
        print("Missing dependencies:", ", ".join(missing))
        print("Install explicitly in a virtual environment: python -m pip install -r requirements.txt")
        return False
    return True


# ════════════════ FILE INFO ════════════════

def get_file_info(file_id):
    """Fetch file name and size from K2S."""
    import requests
    try:
        r = requests.post("https://k2s.cc/api/v2/getFilesInfo", json={"ids": [file_id]}, timeout=10, verify=True, allow_redirects=False)
        if r.status_code == 200:
            info = r.json()['files'][0]
            name, size = safe_filename(info['name']), int(info['size'])
            if size <= 0:
                raise ValueError('Invalid file size')
            return name, size
    except Exception as e:
        print(f"  Error fetching file info: {e}")
    return None, None


# ════════════════ TOKEN CHECK ════════════════

def check_cached_tokens(file_id):
    """Check how many cached tokens exist for this file."""
    token_file = os.path.join(DATA_DIR, "tokens-v2.json")
    if not os.path.exists(token_file):
        return 0
    try:
        with open(token_file, "r") as f:
            data = json.load(f)
        if file_id in data:
            now = time.time()
            return sum(1 for t in data[file_id]['tokens'] if now < t.get('expiry', 0) and valid_service_url(t.get('url')))
    except:
        pass
    return 0


def load_cached_tokens(file_id):
    """Load cached token URLs for this file."""
    token_file = os.path.join(DATA_DIR, "tokens-v2.json")
    if not os.path.exists(token_file):
        return []
    try:
        with open(token_file, "r") as f:
            data = json.load(f)
        if file_id in data:
            now = time.time()
            return [t['url'] for t in data[file_id]['tokens'] if now < t.get('expiry', 0) and valid_service_url(t.get('url'))]
    except:
        pass
    return []


# ════════════════ HELPERS ════════════════

def format_time(seconds):
    if seconds < 0 or seconds == float('inf'):
        return "--:--:--"
    h = int(seconds // 3600)
    m = int((seconds % 3600) // 60)
    s = int(seconds % 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def format_dashboard(dl_engine, proxy_engine, start_time):

    stats = dl_engine.get_full_stats()
    workers = stats["workers"]
    proxy_stats = proxy_engine.get_stats()

    # ── LINE 1: GLOBAL PROGRESS ──
    pct = stats["pct"]
    completed = stats["completed"]
    total = stats["total"]
    kb_dl = stats["kb_downloaded"]
    kb_total = stats["kb_total"]
    speed = stats["speed_kbps"]

    bar_len = 20
    filled = int(bar_len * pct / 100)
    bar = '█' * filled + '░' * (bar_len - filled)

    elapsed = time.time() - start_time
    elapsed_str = format_time(elapsed)

    if speed > 0:
        kb_remaining = kb_total - kb_dl
        eta_seconds = kb_remaining / speed
        eta_str = format_time(eta_seconds)
    else:
        eta_str = "--:--:--"

    line1 = f"Overall: {pct:>5.2f}% {bar} {kb_dl:.0f}KB / {kb_total:.0f}KB [{completed}/{total}]"
    line1 += f"  |  Speed: {speed:.1f}KB/s  |  Elapsed: {elapsed_str}  |  ETA: {eta_str}"

    # ── LINE 2: TOKENS & WORKERS ──
    line2 = f"Tokens: {stats['tokens_available']}  |  Bindings: {stats['bindings']}"
    line2 += f"  |  Active: {stats['active_workers']}  |  Waiting: {stats['waiting_workers']}  |  Disconnected: {stats['disconnected_workers']}"

    # ── LINE 3: PROXY POOL ──
    line3 = f"Proxies: Validated: {proxy_stats['validated']}  |  Cold: {proxy_stats['cold']}  |  Prison: {proxy_stats['prison']}"

    lines = [line1, line2, line3, ""]

    # ── WORKERS ──
    for wid in sorted(workers.keys()):
        ws = workers[wid]
        state = ws["state"]
        state_time = int(time.time() - ws["state_since"])
        chunk_id = ws["current_chunk"]
        chunk_bytes = ws["chunk_bytes"]
        chunk_total = ws["chunk_total"]
        speed_w = ws["speed_kbps"]
        resume = ws["resume_bytes"]

        if chunk_id >= 0 and chunk_total > 0:
            kb_bytes = chunk_bytes / 1024
            kb_total_w = chunk_total / 1024
            chunk_str = f"{kb_bytes:.0f}KB / {kb_total_w:.0f}KB"
            chunk_label = f"Chunk {chunk_id:>3}"
        else:
            chunk_str = "---"
            chunk_label = "Chunk ---"

        if state == "downloading":
            state_str = f"Downloading ({state_time}s)"
        elif state == "connecting":
            state_str = f"Connecting ({state_time}s)"
        elif state == "waiting_proxy":
            state_str = f"Waiting ({state_time}s)"
        elif state == "waiting_token":
            state_str = f"No token ({state_time}s)"
        elif state == "waiting":
            state_str = f"Idle ({state_time}s)"
        elif state == "disconnected":
            state_str = f"Disconnected ({state_time}s)"
        elif state == "recovery":
            state_str = f"Recovery ({state_time}s)"
        elif state == "finished":
            state_str = "Finished"
        else:
            state_str = state

        resume_str = f" (resumed {resume / 1024:.0f}KB)" if resume > 0 and state == "downloading" else ""

        line = f"W{wid:02d} : {chunk_label} | {chunk_str:>20} | {speed_w:>8.2f}KB/s | {state_str}{resume_str}"
        lines.append(line.ljust(120))

    return "\n".join(lines)


# ════════════════ MAIN ════════════════

def main():
    print()
    print("═" * 60)
    print("  K2S Downloader")
    print("═" * 60)
    print()

    # ── STEP 1: REQUIREMENTS ──
    print("[1/5] Checking requirements...")
    if not check_requirements():
        print("\n  Cannot continue. Fix requirements and try again.")
        input("\n  Press Enter to exit.")
        return
    print()

    # Import after requirements confirmed
    import requests

    from proxy_engine import ProxyEngine
    from minter import Minter
    from state_manager import StateManager
    from download_engine import DownloadEngine

    # ── STEP 2: FILE INFO ──
    print("[2/5] File info...")
    file_id = input("  File ID: ").strip()
    if not file_id:
        print("  No file ID. Exiting.")
        return

    safe_file_id(file_id)
    expected_sha256()
    file_name, file_size = get_file_info(file_id)
    if not file_name:
        print("  Could not fetch file info. Check file ID.")
        input("\n  Press Enter to exit.")
        return

    size_mb = file_size / (1024 * 1024)
    print(f"  File: {file_name} ({size_mb:.1f} MB)")
    print()

    # ── STEP 3: PROXY CHECK ──
    print("[3/5] Checking proxies...")
    engine = ProxyEngine()
    engine.start()
    for _ in range(30):
        proxy_stats = engine.get_stats()
        if proxy_stats['validated'] + proxy_stats['cold'] > 0:
            break
        time.sleep(1)

    proxy_stats = engine.get_stats()
    validated = proxy_stats['validated']
    cold = proxy_stats['cold']

    if validated + cold == 0:
        print("  No proxies found. Try again later; no proxy has been discovered.")
        engine.stop()
        input("\n  Press Enter to exit.")
        return

    print(f"  Proxies: {validated} validated, {cold} cold. ✅")
    print()

    # ── STEP 4: TOKEN CHECK ──
    print("[4/5] Checking tokens...")
    token_count = check_cached_tokens(file_id)
    if token_count < 250:
        print(f"  Tokens: {token_count} found. Need more. Starting minter...")
        print()
        minter = Minter(engine)
        try:
            minter.mint(file_id, target_tokens=250)
        except KeyboardInterrupt:
            print("\n  Minting cancelled.")
            engine.stop()
            input("\n  Press Enter to exit.")
            return

        token_count = check_cached_tokens(file_id)
        if token_count == 0:
            print("  No tokens minted. Cannot download.")
            engine.stop()
            input("\n  Press Enter to exit.")
            return
    else:
        print(f"  Tokens: {token_count} cached. ✅")

    tokens = load_cached_tokens(file_id)
    print()

    # ── STEP 5: DOWNLOAD ──
    print("[5/5] Starting download...")
    chunk_size = 5 * 1024 * 1024  # 5MB
    thread_count = 75

    state = StateManager()
    if state.load_state(file_name, file_id, file_size):
        completed, total = state.get_progress_chunks()
        print(f"  Resuming from {completed}/{total} chunks")
    else:
        state.init_download(file_id, file_name, file_size, chunk_size)
        print(f"  Fresh start. {state.total_chunks} chunks.")

    state.add_tokens(tokens)

    dl = DownloadEngine(state, engine, thread_count)
    dl.setup()

    start_time = time.time()

    try:
        import threading
        dl_thread = threading.Thread(target=dl.start, daemon=True)
        dl_thread.start()

        while dl_thread.is_alive():
            output = format_dashboard(dl, engine, start_time)
            os.system('cls' if os.name == 'nt' else 'clear')
            print(output)
            sys.stdout.flush()
            time.sleep(1)

        dl_thread.join()

        # Final display
        os.system('cls' if os.name == 'nt' else 'clear')
        print(format_dashboard(dl, engine, start_time))
        sys.stdout.flush()

        if dl.finalized:
            elapsed = time.time() - start_time
            print(f"\n  ✅ Download complete! File: {dl.final_path}  |  Time: {format_time(elapsed)}")
        else:
            print(f"\n  Download stopped. Progress saved. Run again to resume.")

    except KeyboardInterrupt:
        print("\n\n  Stopping...")
        dl.stop()
        dl_thread.join(timeout=10)

    engine.stop()
    print()
    input("Press Enter to exit.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n  Cancelled. Run again to resume.")
    except Exception as e:
        print(f"\n  Error: {e}")
        input("\n  Press Enter to exit.")
