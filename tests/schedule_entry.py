"""Exercise the delivered GUI executable's headless entry with dummy local-only data."""
import ctypes, ctypes.wintypes as wt
import datetime, json, pathlib, shutil, socket, subprocess, sys, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[1] / "out"
USER32 = ctypes.windll.user32
ENUM = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
USER32.EnumWindows.argtypes = [ENUM, wt.LPARAM]
USER32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
USER32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
USER32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]

def own_window(pid):
    hits = []
    @ENUM
    def callback(hwnd, _):
        owner = wt.DWORD()
        USER32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            name = ctypes.create_unicode_buffer(256)
            USER32.GetClassNameW(hwnd, name, len(name))
            if name.value.startswith("CandyWake.Window."):
                hits.append(hwnd)
        return True
    USER32.EnumWindows(callback, 0)
    return hits[0] if hits else None

def wait_window(process):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("fixture GUI exited")
        hwnd = own_window(process.pid)
        if hwnd:
            return hwnd
        time.sleep(.05)
    raise RuntimeError("fixture GUI failed to open")

def run_arch(arch):
    folder = ROOT / ("cw-schedule-test-" + uuid.uuid4().hex)
    folder.mkdir()
    assert folder.resolve().parent == ROOT.resolve()
    exe = folder / "CandyWake.exe"
    test = folder / "CandyWakeTests.exe"
    shutil.copy2(ROOT / arch / exe.name, exe)
    shutil.copy2(ROOT / arch / test.name, test)
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    main = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(.6)
        try:
            if datetime.datetime.now().second >= 50:
                time.sleep(61-datetime.datetime.now().second)
            args = subprocess.check_output([str(test), "--prepare-schedule-fixture", str(rx.getsockname()[1])], cwd=folder, creationflags=subprocess.CREATE_NO_WINDOW, text=True).strip().split()
            assert len(args) == 2
            main = subprocess.Popen([str(exe)], cwd=folder, startupinfo=startup)
            hwnd = wait_window(main)
            def scheduled(revision):
                return subprocess.run([str(exe), "--scheduled", args[0], revision], cwd=folder, startupinfo=startup, timeout=10).returncode
            def no_packet():
                try:
                    rx.recv(2048)
                except TimeoutError:
                    return
                raise AssertionError("unexpected datagram")
            assert scheduled(str(uuid.uuid4())) == 0
            no_packet()
            assert scheduled(args[1]) == 0
            data, sender = rx.recvfrom(2048)
            assert data == b"\xff"*6 + bytes.fromhex("020001020301")*16 and sender[0] == "127.0.0.1"
            assert main.poll() is None and own_window(main.pid) == hwnd
            assert scheduled(args[1]) == 0
            no_packet()
            book = json.loads((folder/"CandyWake.devices.json.schedules.json").read_text(encoding="utf-8"))
            assert book["plans"][0]["sent"] == 1 and book["plans"][0]["lastResult"] == "done"
            print(f"PASS {arch}: actual EXE headless entry, GUI remains open, wrong revision and duplicate do not send", flush=True)
        finally:
            if main is not None and main.poll() is None:
                hwnd=own_window(main.pid)
                if hwnd:
                    USER32.PostMessageW(hwnd, 0x10, 0, 0)
                    main.wait(timeout=10)
    allowed={"CandyWake.exe","CandyWakeTests.exe","CandyWake.devices.json","CandyWake.devices.json.bak","CandyWake.devices.json.columns","CandyWake.devices.json.tasks.log","CandyWake.devices.json.schedules.json"}
    for p in folder.iterdir():
        assert p.name in allowed and p.is_file(), f"unexpected fixture artifact {p.name}"
        p.unlink()
    folder.rmdir()

for architecture in sys.argv[1:] or ("x64","x86"):
    assert architecture in ("x64","x86")
    run_arch(architecture)
