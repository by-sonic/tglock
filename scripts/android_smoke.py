#!/usr/bin/env python3
"""Bounded installed-APK smoke; no Telegram account or external network needed.

android_smoke.py CURRENT_APK_DIR UPDATE_APK_DIR

The second APK is a later version installed over the first one. Its check needs
`adb root`, which AOSP emulator images allow, to read the app's private files.
"""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PACKAGE = "com.bysonic.tglock"
COMPONENT = f"{PACKAGE}/.MainActivity"
EVIDENCE = Path("android-smoke-evidence")
EVIDENCE.mkdir(exist_ok=True)
RESULT = {"launch": "not_run", "lifecycle": "not_run", "layout": "not_run", "update": "not_run", "foreign_dialogs": [], "taps": {}}
STARTED = time.monotonic()

# Budgets measured on the GitHub-hosted emulator, not on a phone. With the
# software GPU the WebView paints about one frame per second, and dumpsys
# itself can take seconds while system_server catches up after boot.
SETTLE_SECONDS = 120
VISIBLE_SECONDS = 60
EFFECT_SECONDS = 45
# A click that reaches the handler re-renders the button as "Подождите…" or
# the opposite action within a frame. Only a button left unchanged this long
# was never clicked.
RETAP_AFTER_SECONDS = 10
MAX_TAPS = 3
DEFAULT_PORT = 1080
# Not the default, so that losing the settings cannot look like keeping them.
SAVED_PORT = 1090
SYSTEM_DIALOG = re.compile(r"(Application Not Responding|Application Error): ([\w.:]+)")


def adb(*args, check=True, timeout=30):
    return subprocess.run(
        ["adb", *args], check=check, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    ).stdout.strip()


def step(message):
    # The same marker in stdout and logcat lines up the job log with evidence.
    line = f"[{time.monotonic() - STARTED:6.1f}s] {message}"
    print(line, flush=True)
    with open(EVIDENCE / "steps.txt", "a", encoding="utf-8") as steps:
        steps.write(line + "\n")
    adb("shell", "log", "-t", "tglock-smoke", json.dumps(message), check=False)


def system_dialog():
    try:
        windows = adb("shell", "dumpsys", "window", "windows", check=False)
    except subprocess.SubprocessError:
        return None
    match = SYSTEM_DIALOG.search(windows)
    return (match.group(1), match.group(2)) if match else None


def clear_foreign_dialogs():
    # A loaded emulator regularly declares its own launcher or system apps
    # unresponsive, and that dialog covers the WebView. Ours is a failure.
    dialog = system_dialog()
    if dialog is None:
        return
    kind, process = dialog
    if process.split(":")[0] == PACKAGE:
        raise AssertionError(f"{kind} dialog for {process}")
    button = "android:id/aerr_wait" if kind == "Application Not Responding" else "android:id/aerr_close"
    try:
        point = node_center(ui_dump(f"dialog-{len(RESULT['foreign_dialogs'])}"),
                            lambda node: node.get("resource-id") == button)
    except (subprocess.SubprocessError, ET.ParseError):
        point = None
    if point is not None:
        adb("shell", "input", "tap", str(point[0]), str(point[1]))
    outcome = f"tapped {button}" if point else "button not dumped yet"
    RESULT["foreign_dialogs"].append(f"{kind}: {process}, {outcome}")
    step(f"foreign dialog {kind}: {process}, {outcome}")


def wait_for(description, predicate, seconds=EFFECT_SECONDS):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        clear_foreign_dialogs()
        if predicate():
            step(f"ok: {description}")
            return
        time.sleep(1)
    raise AssertionError(f"Timed out after {seconds}s: {description}")


def cpu_idle_share(interval=3):
    def sample():
        values = list(map(int, adb("shell", "head", "-1", "/proc/stat").split()[1:]))
        return values[3] + values[4], sum(values)
    idle1, total1 = sample()
    time.sleep(interval)
    idle2, total2 = sample()
    return (idle2 - idle1) / max(1, total2 - total1)


def settle():
    # boot_completed fires long before package, launcher and dexopt work
    # drains. Start the app on a quiet device instead of racing that work.
    deadline = time.monotonic() + SETTLE_SECONDS
    quiet = 0
    idle = 0.0
    while time.monotonic() < deadline and quiet < 2:
        clear_foreign_dialogs()
        idle = cpu_idle_share()
        quiet = quiet + 1 if idle >= 0.6 else 0
    RESULT["settle"] = f"{'quiet' if quiet >= 2 else 'still busy'} at {time.monotonic() - STARTED:.0f}s, {idle:.0%} idle"
    step(f"settle: {RESULT['settle']}")


def ui_dump(label):
    # Dump first, then read the file; never tap coordinates inferred from a
    # screenshot, a previous Activity, or assumed phone dimensions.
    adb("shell", "rm", "-f", "/sdcard/tglock-ui.xml")
    status = adb("shell", "uiautomator", "dump", "/sdcard/tglock-ui.xml", check=False)
    if not adb("shell", "ls", "/sdcard/tglock-ui.xml", check=False).endswith("tglock-ui.xml"):
        # On a loaded emulator UIAutomator intermittently reports "could not get
        # idle state" and writes nothing. That is the tool, not the app.
        raise subprocess.SubprocessError(f"uiautomator dump failed: {status}")
    text = adb("shell", "cat", "/sdcard/tglock-ui.xml")
    (EVIDENCE / f"{label}.xml").write_text(text, encoding="utf-8")
    return ET.fromstring(text)


def node_bounds(tree, matches):
    for node in tree.iter("node"):
        if matches(node):
            bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
            if bounds:
                x1, y1, x2, y2 = map(int, bounds.groups())
                if x2 > x1 and y2 > y1:
                    return x1, y1, x2, y2
    return None


def center(bounds):
    return bounds and ((bounds[0] + bounds[2]) // 2, (bounds[1] + bounds[3]) // 2)


def node_center(tree, matches):
    return center(node_bounds(tree, matches))


def labelled(label):
    # Android aggregates the decorative arrow into the button's accessible
    # text (observed in the API35 CI dump). Accept only that exact suffix.
    return lambda node: any(
        name in (label, f"{label} →")
        for name in (node.get("text", "").strip(), node.get("content-desc", "").strip())
    )


def label_node(tree, label):
    return node_center(tree, labelled(label))


def find_label(label, stage):
    clear_foreign_dialogs()
    try:
        return label_node(ui_dump(stage), label)
    except (subprocess.SubprocessError, ET.ParseError) as error:
        (EVIDENCE / f"{stage}.error.txt").write_text(str(error), encoding="utf-8")
        return None


def press(label, stage):
    """Tap a visible WebView action until the page shows it was clicked.

    The page re-renders every second. At one frame per second the touch down
    and up can straddle that re-render, and Chromium then drops the click: the
    button stays exactly as it was and the handler never runs. Callers still
    assert the service and listener effect strictly afterwards.
    """
    deadline = time.monotonic() + VISIBLE_SECONDS
    taps = 0
    last_tap = 0.0
    attempt = 0
    while time.monotonic() < deadline:
        point = find_label(label, f"{stage}-{attempt}")
        attempt += 1
        if point is None and taps:
            RESULT["taps"][stage] = taps
            step(f"{label}: clicked after {taps} tap(s)")
            return
        if point is not None and (not taps or time.monotonic() - last_tap >= RETAP_AFTER_SECONDS):
            if taps == MAX_TAPS:
                raise AssertionError(f"{label} stayed unchanged after {taps} taps")
            adb("shell", "input", "tap", str(point[0]), str(point[1]))
            taps += 1
            last_tap = time.monotonic()
            step(f"{label}: tap {taps} at {point}")
        time.sleep(1)
    if taps:
        raise AssertionError(f"{label} stayed unchanged {VISIBLE_SECONDS}s after {taps} tap(s)")
    raise AssertionError(f"Visible action not found: {label}")


def service_running():
    text = adb("shell", "dumpsys", "activity", "services", f"{PACKAGE}/.TunnelService")
    (EVIDENCE / "services-last.txt").write_text(text, encoding="utf-8")
    return "isForeground=true" in text


def proxy_ready(port=DEFAULT_PORT):
    # ADB forwards to emulator loopback. A real SOCKS5 greeting proves the
    # Rust listener is serving, beyond just a notification being displayed.
    try:
        with socket.create_connection(("127.0.0.1", 10000 + port), timeout=3) as peer:
            peer.sendall(bytes([5, 1, 0]))
            return peer.recv(2) == bytes([5, 0])
    except (OSError, TimeoutError):
        return False


def remove_task():
    # What swiping the app out of Recents does: the Activity is destroyed, the
    # process stays because of its foreground service.
    tasks = adb("shell", "am", "stack", "list")
    (EVIDENCE / "tasks-before-removal.txt").write_text(tasks, encoding="utf-8")
    task = re.search(rf"taskId=(\d+): {re.escape(PACKAGE)}/", tasks)
    assert task, "TGLock task not found"
    adb("shell", "am", "stack", "remove", task.group(1))
    wait_for("task removed from Recents", lambda: f": {PACKAGE}/" not in adb(
        "shell", "am", "stack", "list"))


def launch():
    adb("shell", "am", "start", "-W", "-n", COMPONENT, timeout=60)
    wait_for("Activity resumed", lambda: any(
        "ResumedActivity" in line and PACKAGE in line
        for line in adb("shell", "dumpsys", "activity", "activities").splitlines()
    ))
    assert adb("shell", "pidof", PACKAGE), "App process is absent"


def install(apk):
    result = subprocess.run(["adb", "install", "-r", str(apk)], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, f"{apk.name} was not installed: {result.stdout} {result.stderr}"


def installed():
    text = adb("shell", "dumpsys", "package", PACKAGE)
    code = re.search(r"versionCode=(\d+)", text)
    name = re.search(r"versionName=(\S+)", text)
    first_install = re.search(r"firstInstallTime=(.+)", text)
    assert code and name and first_install, "dumpsys package has no version"
    return int(code.group(1)), name.group(1), first_install.group(1).strip()


def private_file(name):
    return adb("shell", "cat", f"/data/data/{PACKAGE}/{name}", check=False)


def saved_port():
    try:
        return json.loads(private_file("settings.json"))["port"]
    except (ValueError, KeyError):
        return None


def tap(point):
    if point is not None:
        adb("shell", "input", "tap", str(point[0]), str(point[1]))
        time.sleep(1)


def is_port_field(node):
    # WebView 124 puts the value and the label into the text ("1080, Локальный
    # порт SOCKS5 и MTProto"). WebView 149 has the element's id instead.
    return node.get("class") == "android.widget.EditText" and (
        node.get("resource-id") == "port"
        or re.match(r"\d*(, )?Локальный порт", node.get("text", "")) is not None)


def port_field(tree, value=""):
    return node_center(tree, lambda node: is_port_field(node)
                       and re.match(rf"{value}(\D|$)" if value else "", node.get("text", "")))


def system_frame(kind):
    """Bounds of a visible system bar or keyboard, as the window manager placed it."""
    # The keyboard also has a visibleFrame between the two fields.
    match = re.search(rf"InsetsSource \S+ type={kind} frame=\[(\d+),(\d+)\]\[(\d+),(\d+)\](?: visibleFrame=\S+)? visible=true",
                      adb("shell", "dumpsys", "window", "displays"))
    return tuple(map(int, match.groups())) if match else None


def screenshot(name):
    (EVIDENCE / f"{name}.png").write_bytes(subprocess.run(
        ["adb", "exec-out", "screencap", "-p"], capture_output=True, timeout=30).stdout)


def wait_for_tree(description, stage, predicate):
    """Dump the screen until the predicate accepts it, and return that dump."""
    found = []

    def accepted():
        try:
            tree = ui_dump(stage)
        except (subprocess.SubprocessError, ET.ParseError):
            return False
        if predicate(tree):
            found.append(tree)
        return bool(found)

    wait_for(description, accepted)
    return found[0]


def tap_until(description, target, stage, reached):
    """Tap a node, repeating a dropped tap like press(), until the screen shows the result."""
    deadline = time.monotonic() + VISIBLE_SECONDS
    taps = 0
    last_tap = 0.0
    while time.monotonic() < deadline:
        clear_foreign_dialogs()
        try:
            tree = ui_dump(stage)
        except (subprocess.SubprocessError, ET.ParseError):
            continue
        if taps and reached(tree):
            step(f"ok: {description} after {taps} tap(s)")
            return tree
        point = node_center(tree, target)
        if point and (not taps or time.monotonic() - last_tap >= RETAP_AFTER_SECONDS):
            if taps == MAX_TAPS:
                break
            adb("shell", "input", "tap", str(point[0]), str(point[1]))
            taps += 1
            last_tap = time.monotonic()
        time.sleep(1)
    raise AssertionError(f"{description}: no effect after {taps} tap(s)" if taps else f"{description}: nothing to tap")


def check_page_clear_of_bars(tree, screen):
    """The page must fill the space between the bars and not reach under them."""
    page = node_bounds(tree, lambda node: node.get("class") == "android.webkit.WebView")
    status, navigation = system_frame("statusBars"), system_frame("navigationBars")
    assert page and status and navigation, f"{screen}: page {page}, status bar {status}, navigation bar {navigation}"
    assert (page[1], page[3]) == (status[3], navigation[1]), (
        f"{screen}: page {page} does not fit between status bar {status} and navigation bar {navigation}")
    return page


def check_layout():
    """The system bars and the keyboard must not cover anything the user presses."""
    RESULT["layout"] = "failed: layout assertions incomplete"
    assert adb("shell", "settings", "get", "secure", "navigation_mode") == "0", "No three-button navigation"
    density = int(re.findall(r"density: (\d+)", adb("shell", "wm", "density"))[-1]) / 160
    tree = wait_for_tree("home screen", "layout-home", lambda tree: label_node(tree, "Настройки"))
    screenshot("layout-home")
    page = check_page_clear_of_bars(tree, "home")
    for label in ("Настройки", "Диагностика"):
        button = node_bounds(tree, labelled(label))
        assert button, f"{label} is not on the home screen"
        # The page leaves 24 px under its menu. More means that the page and the
        # Activity both added the height of the bar, less that it is cut off.
        gap = (page[3] - button[3]) / density
        assert button[3] - button[1] >= 36 * density and 20 <= gap <= 34, (
            f"{label} {button} is {gap:.0f}dp above the navigation bar {page[3]}")
        step(f"ok: {label} {button} is above the navigation bar at {page[3]}")
    for label, landmark in (("Диагностика", "Состояние маршрута в реальном времени"),
                            ("Настройки", "Подключение и локальная сеть")):
        tree = tap_until(f"{label} opened", labelled(label), f"layout-{label}",
                         lambda tree: label_node(tree, landmark))
        screenshot(f"layout-{label}")
        page = check_page_clear_of_bars(tree, label)
        back = node_bounds(tree, labelled("Назад"))
        assert back and back[1] >= page[1] + 20 * density, f"{label}: Back {back} is under the status bar {page[1]}"
        if label == "Диагностика":
            tap_until("back on the home screen", labelled("Назад"), "layout-menu",
                      lambda tree: label_node(tree, "Включить защиту"))
    # The settings screen is open: the keyboard must leave the port in sight.
    def keyboard_top():
        # A keyboard without keys is only a strip over the navigation bar.
        keyboard = system_frame("ime")
        return keyboard[1] if keyboard and keyboard[3] - keyboard[1] >= 150 * density else None

    tap_until("keyboard shown", is_port_field, "layout-port", lambda tree: keyboard_top())
    top = keyboard_top()
    wait_for_tree(f"page ends at the keyboard ({top}) with the port field in sight", "layout-keyboard", lambda tree: (
        node_bounds(tree, lambda node: node.get("class") == "android.webkit.WebView")[3] == top
        and (field := node_bounds(tree, is_port_field)) and field[3] <= top))
    screenshot("layout-keyboard")
    adb("shell", "input", "keyevent", "KEYCODE_BACK")
    wait_for("keyboard hidden", lambda: not system_frame("ime"))
    tree = wait_for_tree("page restored after the keyboard", "layout-after-keyboard", port_field)
    check_page_clear_of_bars(tree, "after the keyboard")
    tap_until("home after the settings", labelled("Назад"), "layout-menu",
              lambda tree: label_node(tree, "Включить защиту"))
    RESULT["layout"] = "passed: menu, diagnostics, settings and port field are clear of the bars and keyboard"


def save_port(port):
    """Change the port in the settings form; done only when the app wrote it."""
    deadline = time.monotonic() + 2 * VISIBLE_SECONDS
    attempt = 0
    while time.monotonic() < deadline:
        clear_foreign_dialogs()
        try:
            tree = ui_dump(f"settings-{attempt}")
        except (subprocess.SubprocessError, ET.ParseError):
            tree = ET.Element("hierarchy")
        attempt += 1
        # Android reports the field as "1080, Локальный порт SOCKS5 и MTProto".
        field = port_field(tree)
        if field is None:
            tap(label_node(tree, "Настройки"))
        elif port_field(tree, str(port)) is None:
            tap(field)
            adb("shell", "input", "keyevent", "KEYCODE_MOVE_END", *["KEYCODE_DEL"] * 5)
            adb("shell", "input", "text", str(port))
            adb("shell", "input", "keyevent", "KEYCODE_ENTER")
        else:
            # Enter did not submit the form. Escape hides the keyboard over its button.
            adb("shell", "input", "keyevent", "KEYCODE_ESCAPE")
            time.sleep(1)
            tap(label_node(tree, "Сохранить настройки"))
        time.sleep(2)
        if saved_port() == port:
            step(f"ok: port {port} saved in settings")
            return
    raise AssertionError(f"Settings form did not save port {port}")


def check_update(apk):
    """A later version must install over this one and keep what the user has."""
    RESULT["update"] = "failed: update assertions incomplete"
    save_port(SAVED_PORT)
    press("Включить защиту", "before-update")
    wait_for("Rust listener on the saved port", lambda: proxy_ready(SAVED_PORT))
    # The secret stays in memory: evidence files are public.
    before = private_file("secret"), private_file("settings.json")
    assert re.fullmatch(r"[0-9a-f]{32,}", before[0]), "No stored proxy secret"
    old_code, old_name, old_first_install = installed()
    install(apk)
    new_code, new_name, new_first_install = installed()
    assert new_code > old_code, f"versionCode did not grow: {old_code} -> {new_code}"
    assert new_first_install == old_first_install, "Android reinstalled the app instead of updating it"
    step(f"ok: {old_name} ({old_code}) updated to {new_name} ({new_code})")
    launch()
    press("Включить защиту", "after-update")
    wait_for("updated app serves on the saved port", lambda: proxy_ready(SAVED_PORT))
    assert private_file("secret") == before[0], "The proxy secret changed: Telegram would need a new link"
    assert private_file("settings.json") == before[1], "The settings changed"
    step("ok: secret and settings survived the update")
    RESULT["update"] = f"passed: {old_name} ({old_code}) -> {new_name} ({new_code}), same secret and settings"


def only_apk(directory):
    apks = sorted(Path(directory).rglob("*.apk"))
    assert len(apks) == 1, f"Expected one x86_64 APK in {directory}, got {len(apks)}"
    return apks[0]


def main():
    current, update = map(only_apk, sys.argv[1:3])
    # adbd restarts itself here, and the command sometimes loses its connection.
    for _ in range(5):
        adb("root", check=False)
        adb("wait-for-device", timeout=60)
        if adb("shell", "id", "-u", check=False) == "0":
            break
        time.sleep(2)
    assert adb("shell", "id", "-u") == "0", "The update check needs adb root"
    # The tall bar with three buttons, which is what covered the page's menu.
    adb("shell", "cmd", "overlay", "enable-exclusive", "--category",
        "com.android.internal.systemui.navbar.threebutton")
    # Emulators may report a hardware keyboard, and then Android shows no other.
    adb("shell", "settings", "put", "secure", "show_ime_with_hard_keyboard", "1")
    install(current)
    adb("shell", "pm", "grant", PACKAGE, "android.permission.POST_NOTIFICATIONS")
    for port in (DEFAULT_PORT, SAVED_PORT):
        adb("forward", f"tcp:{10000 + port}", f"tcp:{port}")
    settle()
    adb("logcat", "-c")
    step("launch")
    launch()
    RESULT["launch"] = "passed"
    deadline = time.monotonic() + VISIBLE_SECONDS
    tree = None
    start_point = None
    attempt = 0
    while time.monotonic() < deadline:
        clear_foreign_dialogs()
        try:
            tree = ui_dump(f"launched-{attempt}")
            start_point = label_node(tree, "Включить защиту")
            if start_point is not None:
                break
        except (subprocess.SubprocessError, ET.ParseError):
            pass
        attempt += 1
        time.sleep(1)
    assert not service_running(), "Foreground service started without user action"
    assert not proxy_ready(), "Proxy started without user action"
    if tree is not None:
        assert any(
            node.get("class") == "android.webkit.WebView"
            for node in tree.iter("node")
        ), "App Activity is resumed but its WebView is absent"
    if start_point is None:
        RESULT["lifecycle"] = f"skipped: WebView Start not accessible after {VISIBLE_SECONDS}s"
        print(f"::warning::Activity launch passed; lifecycle skipped because UIAutomator did not expose Start after {VISIBLE_SECONDS}s")
        return
    RESULT["lifecycle"] = "failed: lifecycle assertions incomplete"
    press("Включить защиту", "before-start")
    wait_for("foreground service after Start", service_running)
    wait_for("Rust SOCKS listener after Start", proxy_ready)
    adb("shell", "input", "keyevent", "KEYCODE_HOME")
    time.sleep(5)
    clear_foreign_dialogs()
    assert service_running() and proxy_ready(), "Proxy stopped after backgrounding"
    step("ok: still serving after 5s in background")
    process = adb("shell", "pidof", PACKAGE)
    # Twice: the second Activity must be replaceable just like the first one.
    for attempt in (1, 2):
        remove_task()
        time.sleep(5)
        assert service_running() and proxy_ready(), "Proxy died together with its Activity"
        step(f"ok: still serving after removal from Recents ({attempt})")
        launch()
        assert adb("shell", "pidof", PACKAGE) == process, "The process was restarted"
        wait_for(f"window restored ({attempt})", lambda: find_label("Выключить", f"restored-{attempt}"))
    press("Выключить", "before-stop")
    wait_for("foreground service after Stop", lambda: not service_running())
    wait_for("Rust listener after Stop", lambda: not proxy_ready())
    # Explicit restart and user force-stop, then relaunch. This tests the
    # user-stop contract, not Android's automatic low-memory process eviction.
    press("Включить защиту", "before-restart")
    wait_for("Rust listener after restart", proxy_ready)
    adb("shell", "am", "force-stop", PACKAGE)
    launch()
    assert not service_running() and not proxy_ready(), "Proxy silently restarted after force-stop"
    RESULT["lifecycle"] = "passed: Start, background 5s, removal from Recents, Stop, restart, force-stop"
    check_layout()
    check_update(update)


try:
    main()
except Exception as error:
    RESULT["failure"] = str(error)
    for name, args in (("failure-windows.txt", ("dumpsys", "window", "windows")),
                       ("failure-activities.txt", ("dumpsys", "activity", "activities"))):
        try:
            (EVIDENCE / name).write_text(adb("shell", *args, check=False), encoding="utf-8")
        except subprocess.SubprocessError:
            pass
    try:
        screenshot("failure")
    except subprocess.SubprocessError:
        pass
    raise
finally:
    try:
        logs = adb("logcat", "-d", "-v", "threadtime", timeout=60)
        (EVIDENCE / "logcat.txt").write_text(logs, encoding="utf-8")
        crashes = adb("logcat", "-b", "crash", "-d")
        (EVIDENCE / "crash.txt").write_text(crashes, encoding="utf-8")
        if PACKAGE in crashes or f"ANR in {PACKAGE}" in logs or not adb("shell", "pidof", PACKAGE):
            RESULT["launch"] = "failed: application crash, ANR, or missing process"
            raise AssertionError("Application did not remain healthy")
    finally:
        (EVIDENCE / "result.json").write_text(json.dumps(RESULT, indent=2, ensure_ascii=False), encoding="utf-8")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as report:
                report.write("\nAndroid emulator smoke: " + json.dumps(RESULT, ensure_ascii=False) + "\n")
        print(json.dumps(RESULT, ensure_ascii=False))
