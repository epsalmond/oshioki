"""Drive the Ledger app, Terminal, and the installed sudo plugin in a Mac VM."""

import json
import os
from pathlib import Path
import shutil
import shlex
import signal
import socket
import subprocess
import sys
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone


KIT = Path(sys.argv[1])
WORK = Path(sys.argv[2])
RESULTS = Path(sys.argv[3])
STATE = WORK / "state"
AGENT = KIT / "Oshioki.app/Contents/MacOS/oshioki-agent"
DRIVER = KIT / "vm-ui"
USER = subprocess.check_output(["id", "-un"], text=True).strip()
HOST = socket.gethostname()
CHILDREN = []
TERMINAL_WINDOWS = {}
TERMINAL_SEQUENCE = 0
ACTIVE_AGENT = None
TART_CAPTURE_NOTICE_CLEARED = False


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, timeout=6, **kwargs)


def until(check, reason, seconds=6):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := check():
            return value
        time.sleep(0.07)
    raise AssertionError(reason)


def screen(name):
    path = RESULTS / f"{name}.png"
    subprocess.run(["screencapture", "-x", str(path)], check=True, timeout=6)
    if ACTIVE_AGENT is not None:
        (RESULTS / f"{name}.ax.json").write_text(json.dumps(elements(ACTIVE_AGENT), indent=2))


def prepare_desktop(seconds):
    global TART_CAPTURE_NOTICE_CLEARED
    if TART_CAPTURE_NOTICE_CLEARED:
        return
    shot = WORK / "capture-notice.png"
    deadline = time.monotonic() + seconds

    def clear_notice():
        global TART_CAPTURE_NOTICE_CLEARED
        subprocess.run(["screencapture", "-x", str(shot)], check=True, timeout=6)
        status = command(DRIVER, "clear-tart-capture-notice", str(shot)).strip()
        if status == "allowed":
            TART_CAPTURE_NOTICE_CLEARED = True
            print("Allowed the Tart screen-capture notice in the guest", flush=True)
            return False
        return TART_CAPTURE_NOTICE_CLEARED or time.monotonic() >= deadline

    until(clear_notice, "Tart screen-capture notice did not close", seconds=seconds + 4)


def spawn(*args, name, env=None):
    with (RESULTS / f"{name}.log").open("ab") as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
    CHILDREN.append(process)
    return process


@contextmanager
def agent(*, sheet_only=False, agent_socket=None):
    global ACTIVE_AGENT
    env = dict(os.environ)
    if sheet_only:
        env["OSHIOKI_APPROVAL_UI"] = "sheet"
    if agent_socket:
        env["OSHIOKI_AGENT_SOCKET"] = str(agent_socket)
    process = spawn(AGENT, "--state", STATE, "run", name="agent", env=env)
    ACTIVE_AGENT = process.pid
    try:
        until(lambda: process.poll() is None and listener_ready(STATE / "ledger.sock"),
              "agent did not create Ledger socket")
        yield process.pid
    except Exception:
        try:
            screen(f"{CURRENT:02}-live-failure")
            (RESULTS / f"{CURRENT:02}-ax.json").write_text(json.dumps(elements(process.pid), indent=2))
        except Exception:
            pass
        raise
    finally:
        ACTIVE_AGENT = None
        stop(process)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def listener_ready(path):
    with socket.socket(socket.AF_UNIX) as connection:
        try:
            connection.connect(str(path))
        except OSError:
            return False
        return True


def elements(pid, scope="window"):
    return json.loads(command(DRIVER, "dump", str(pid), scope))


def text(pid):
    return "\n".join(value for item in elements(pid) for key, value in item.items()
                     if key in ("AXTitle", "AXDescription", "AXValue"))


def showing(pid, phrase, seconds=6):
    until(lambda: phrase.lower() in text(pid).lower(), f"UI did not show {phrase!r}", seconds)


def press(pid, name, role=None, scope="window"):
    args = [DRIVER, "press", str(pid), scope, name]
    if role:
        args.append(role)
    until(lambda: subprocess.run(args, capture_output=True, timeout=4).returncode == 0,
          f"cannot press {name}")


def choose(pid, control, option):
    command(DRIVER, "choose", str(pid), "window", control, "AXPopUpButton", option)


def confirm(pid, name):
    # The confirmation removes its own button before the AX action can reply.
    # The caller checks the resulting view and files.
    subprocess.run([DRIVER, "press", str(pid), "window", name, "AXButton"],
                   capture_output=True, timeout=4)


def menu(pid):
    press(pid, "*", "AXMenuBarItem", "menu")


def open_window(pid):
    menu(pid)
    showing(pid, "Oshioki")


def ui_events():
    path = WORK / "touch.tsv"
    if not path.exists():
        return []
    return [row.split("\t") for row in path.read_text().splitlines() if row.count("\t") == 3]


def prompt(kind, after, seconds=6):
    return until(lambda: next((row for row in ui_events()[after:]
                               if row[2:] == [kind, "prompt"]), None),
                 f"missing {kind} prompt after event {after}", seconds)


def answer(row, value):
    stage = WORK / f"{row[1]}.tmp"
    stage.write_text(value + "\n")
    stage.rename(WORK / row[1])


def touch_result(row, result, seconds=6):
    return until(lambda: next((event for event in ui_events()
                               if event[1:] == [row[1], row[2], result]), None),
                 f"touch {row[1]} did not end with {result}", seconds)


def unlock_window(pid, *, opening=False):
    after = len(ui_events())
    if opening:
        open_window(pid)
        try:
            prompt("history", after, seconds=1)
        except AssertionError:
            command(DRIVER, "raise", str(pid), "Oshioki")
            press(pid, "Unlock with Touch ID")
    else:
        command(DRIVER, "raise", str(pid), "Oshioki")
        press(pid, "Unlock with Touch ID")
    opened = prompt("history", after)
    answer(opened, "yes")
    touch_result(opened, "yes")
    until(lambda: any(item.get("AXTitle") == "Lock" for item in elements(pid)),
          "Ledger did not display the unlocked view")


def front_pid():
    """The process macOS has in front, which gets the keyboard."""
    info = command("lsappinfo", "info", "-only", "pid", command("lsappinfo", "front").strip())
    return int(info.strip().rsplit("=", 1)[1])


def close_window(pid):
    press(pid, "*", "AXButton", "close")


def record(pid):
    press(pid, "Settings", "AXRadioButton")
    showing(pid, "Save receipts on this Mac")
    choices = elements(pid)
    setting = next(item for item in choices if item.get("AXIdentifier") == "setting-0")
    if setting.get("AXValue") != "1":
        switch(pid, 0)
    showing(pid, "Settings")

def switch(pid, index, *, verify=True):
    name = f"setting-{index}"
    setting = next(item for item in elements(pid) if item.get("AXIdentifier") == name)
    target = "0" if setting.get("AXValue") == "1" else "1"
    for _ in range(3):
        command(DRIVER, "raise", str(pid), "Oshioki")
        press(pid, name, "AXCheckBox")
        if not verify:
            return
        try:
            until(lambda: any(item.get("AXIdentifier") == name and item.get("AXValue") == target
                              for item in elements(pid)), f"{name} did not change to {target}", seconds=1.5)
            return
        except AssertionError:
            continue
    raise AssertionError(f"{name} did not change to {target}")


def request(label):
    marker = WORK / label
    assert not marker.exists()
    return spawn("/usr/bin/sudo", "-n", "/usr/bin/touch", marker, name=label), marker


def approve(pid, name, *, prompt_within=6, not_before=None):
    after = len(ui_events())
    process, marker = request(name)
    showing(pid, "Oshioki approval", seconds=prompt_within)
    if not_before is not None:
        assert time.time() >= not_before - 0.10, "approval opened before the touch grace elapsed"
    touch = prompt("signature", after)
    screen(name)
    answer(touch, "yes")
    touch_result(touch, "yes")
    assert process.wait(timeout=8) == 0 and marker.is_file(), "approved command did not run"
    return marker


def terminal(script):
    global TERMINAL_SEQUENCE
    TERMINAL_SEQUENCE += 1
    path = WORK / f"terminal-{TERMINAL_SEQUENCE}.sh"
    pid_file = path.with_suffix(".pid")
    ready = path.with_suffix(".ready")
    path.write_text(f"echo $$ > {shlex.quote(str(pid_file))}\n"
                    f"until [[ -e {shlex.quote(str(ready))} ]]; do sleep 0.05; done\n"
                    f"exec {script}\n")
    window = command("osascript", "-e",
                   'on run argv\ntell application "Terminal"\nactivate\n'
                   'set tabRef to do script (item 1 of argv)\n'
                   'return id of front window\nend tell\nend run',
                   shlex.join(["/bin/bash", str(path)])).strip()
    TERMINAL_WINDOWS[window] = path
    focus_terminal(window)
    ready.touch()
    return window


def close_terminal(window):
    path = TERMINAL_WINDOWS[window]
    pid_file = path.with_suffix(".pid")
    if pid_file.exists():
        pid = int(pid_file.read_text())
        process = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "command="],
                                 capture_output=True, text=True, timeout=3).stdout
        try:
            if (str(path) in process or str(WORK / "terminal-focus.py") in process
                    or (str(AGENT) in process and str(STATE) in process)):
                os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    command("osascript", "-e", 'on run argv\ntell application "Terminal"\n'
            'set targetID to (item 1 of argv) as integer\n'
            'if exists window id targetID then\n'
            'repeat 40 times\n'
            'if not busy of selected tab of window id targetID then exit repeat\n'
            'delay 0.05\nend repeat\nclose window id targetID\nend if\n'
            'end tell\nend run', window)
    del TERMINAL_WINDOWS[window]


def terminal_text(window):
    return command("osascript", "-e", 'on run argv\ntell application "Terminal"\n'
                   'return contents of selected tab of window id ((item 1 of argv) as integer)\n'
                   'end tell\nend run', window)


def focus_terminal(window):
    command("osascript", "-e", 'on run argv\ntell application "Terminal"\n'
            'set index of window id ((item 1 of argv) as integer) to 1\n'
            'activate\nend tell\nend run', window)
    until(lambda: command(DRIVER, "frontmost-app").strip() == "com.apple.Terminal"
          and command("osascript", "-e", 'tell application "Terminal" to return id of front window').strip() == window,
          f"Terminal window {window} did not become frontmost")


def type_key(code, modifiers=0):
    command(DRIVER, "key", str(code), str(modifiers))


def terminal_key(code, modifiers=0):
    command(DRIVER, "terminal-key", str(code), str(modifiers))


def show_terminal(window, phrase, seconds=6):
    try:
        until(lambda: phrase.lower() in terminal_text(window).lower(), f"Terminal did not show {phrase!r}", seconds)
    except AssertionError:
        (RESULTS / f"{CURRENT:02}-terminal-{window}-failure.txt").write_text(terminal_text(window))
        raise


def terminal_search(window, value):
    terminal_key(44)  # Slash opens Search.
    for char in value:
        terminal_key({"z": 6, "1": 18}[char])
    show_terminal(window, f"/ {value}")
    terminal_key(36)  # Return


def search(pid, value):
    selector = [str(pid), "window", "Search activity", "AXTextField"]
    if subprocess.run([DRIVER, "set-text", *selector, value], capture_output=True, timeout=4).returncode == 0:
        return
    command(DRIVER, "raise", str(pid), "Oshioki")
    for _ in range(3):
        command(DRIVER, "focus", *selector)
        subprocess.run(["/usr/bin/pbcopy"], input=value, text=True, check=True, timeout=3)
        type_key(0, 1 << 20)  # Cmd-A
        type_key(9, 1 << 20) if value else type_key(51)  # Cmd-V or Backspace.
        try:
            until(lambda: any(item.get("AXRole") == "AXTextField" and
                              item.get("AXDescription") == "Search activity" and
                              item.get("AXValue", "") == value for item in elements(pid)),
                  f"search field did not accept {value!r}", seconds=1)
            return
        except AssertionError:
            continue
    raise AssertionError(f"search field did not accept {value!r}")


def check_receipt(pid, label, outcome):
    press(pid, "Activity", "AXRadioButton")
    search(pid, label)
    showing(pid, outcome)
    if label not in text(pid):
        command(DRIVER, "raise", str(pid), "Oshioki")
        press(pid, "~" + outcome, "AXStaticText")
    for expected in (label, HOST, USER, "/usr/bin/touch"):
        showing(pid, expected)
    screen(label + "-receipt")


def launch_terminal():
    return terminal(shlex.join([
        "env", f"OSHIOKI_VM_TOUCH_DIR={WORK}", f"OSHIOKI_VM_UI={DRIVER}",
        str(AGENT), "--state", str(STATE), "ui",
    ]))


def probe_terminal_focus():
    """Save the actual Terminal response to the Ledger capability query."""
    captured = RESULTS / "terminal-focus.txt"
    snippet = r"""
import os, select, sys, termios, tty
from pathlib import Path
original = termios.tcgetattr(0)
tty.setraw(0)
try:
    os.write(1, b'\x1b[?1004h\x1b[?1004$p')
    response = os.read(0, 64) if select.select([0], [], [], 1)[0] else b''
finally:
    os.write(1, b'\x1b[?1004l')
    termios.tcsetattr(0, termios.TCSADRAIN, original)
Path(sys.argv[1]).write_text(f"{os.getenv('TERM_PROGRAM')} {os.getenv('TERM_PROGRAM_VERSION')} response {response!r}\n")
"""
    script = WORK / "terminal-focus.py"
    script.write_text(snippet)
    terminal(shlex.join(["python3", str(script), str(captured)]))
    return until(lambda: captured.read_text() if captured.exists() else None, "focus probe did not return")


def scenario_1():
    with agent() as pid:
        start = len(ui_events())
        open_window(pid)
        touch = prompt("history", start)
        screen("01-first-touch")
        answer(touch, "yes")
        touch_result(touch, "yes")
        showing(pid, "Recording is off")
        assert sum(row[2:] == ["history", "prompt"] for row in ui_events()[start:]) == 1
        until(lambda: front_pid() == pid, "Ledger did not come back to the front")
        screen("01-recording-off")
        record(pid)
        screen("01-settings")
    with agent() as pid:
        unlock_window(pid, opening=True)
        press(pid, "Settings")
        assert any(item.get("AXIdentifier") == "setting-0" and item.get("AXValue") == "1"
                   for item in elements(pid)), "recording did not survive restart"
        screen("01-recording-persists")


def scenario_2():
    with agent() as pid:
        unlock_window(pid, opening=True)
        record(pid)
        switch(pid, 2)
        close_window(pid)
        approve(pid, "02-approved")
        after = len(ui_events())
        refused, marker = request("02-denied")
        showing(pid, "Oshioki approval")
        prompt("signature", after)
        screen("02-denied")
        press(pid, "Deny")
        assert refused.wait(timeout=8) != 0 and not marker.exists()
        unlock_window(pid, opening=True)
        check_receipt(pid, "02-approved", "Signed here")
        check_receipt(pid, "02-denied", "Dismissed")
        search(pid, "")
        showing(pid, "Signed here")
        showing(pid, "Dismissed")
        screen("02-activity")
        close_window(pid)
        start = len(ui_events())
        expired, marker = request("02-expired")
        late = prompt("signature", start)
        answer(late, "ignore 93000")
        screen("02-before-expiry")
        assert expired.wait(timeout=96) != 0 and not marker.exists()
        expired_at = time.time()
        delivered = touch_result(late, "yes", seconds=10)
        assert float(delivered[0]) >= expired_at, "test touch returned before sudo expired"
        assert not marker.exists()
        unlock_window(pid, opening=True)
        check_receipt(pid, "02-expired", "Expired")
        close_window(pid)
        approve(pid, "02-after-late-answer")


def scenario_4():
    with agent() as pid:
        for action in ["Review request", "Skip on this Mac", "automatic", "leave"]:
            start = len(ui_events())
            open_window(pid)
            history = prompt("history", start)
            started = time.monotonic()
            process, marker = request(f"04-window-{action}")
            showing(pid, "Review request")
            cancelled = float(touch_result(history, "cancel")[0])
            screen(f"04-window-{action}")
            if action == "leave":
                close_window(pid)
            elif action != "automatic":
                press(pid, action)
            if action == "Skip on this Mac":
                assert process.wait(timeout=10) != 0 and not marker.exists()
            else:
                showing(pid, "Oshioki approval", seconds=13)
                elapsed = time.monotonic() - started
                if action == "automatic":
                    assert 9 <= elapsed < 13
                signature = prompt("signature", start)
                if action == "leave":
                    waited = float(signature[0]) - cancelled
                    assert 2.9 <= waited < 5, f"approval opened {waited:.2f} s after the unlock ended"
                assert not marker.exists()
                screen(f"04-window-approval-{action}")
                press(pid, "Deny")
                assert process.wait(timeout=8) != 0 and not marker.exists()
            if action != "leave":
                close_window(pid)
        for action in ["review", "skip", "automatic", "leave"]:
            start = len(ui_events())
            window = launch_terminal()
            try:
                history = prompt("history", start)
            except AssertionError as error:
                output = terminal_text(window)
                (RESULTS / "04-terminal.txt").write_text(output)
                evidence = probe_terminal_focus()
                raise AssertionError(f"{error}. {evidence.strip()}. Terminal displays: {output[-500:]}") from error
            started = time.monotonic()
            process, marker = request(f"04-terminal-{action}")
            show_terminal(window, "Review request")
            cancelled = float(touch_result(history, "cancel")[0])
            screen(f"04-terminal-{action}")
            if action != "automatic":
                focus_terminal(window)
            if action == "review":
                terminal_key(15, 1 << 18)  # Ctrl-R
            elif action == "skip":
                terminal_key(1, 1 << 18)  # Ctrl-S
            elif action == "leave":
                terminal_key(8, 1 << 18)  # Ctrl-C
            if action == "skip":
                assert process.wait(timeout=10) != 0 and not marker.exists()
            else:
                showing(pid, "Oshioki approval", seconds=13)
                elapsed = time.monotonic() - started
                if action == "automatic":
                    assert 9 <= elapsed < 13
                signature = prompt("signature", start)
                waited = float(signature[0]) - cancelled
                if action == "leave":
                    assert 2.9 <= waited < 5, f"approval opened {waited:.2f} s after the unlock ended"
                elif action == "review":
                    assert elapsed < 5
                assert not marker.exists()
                press(pid, "Deny")
                assert process.wait(timeout=8) != 0 and not marker.exists()
            if action != "leave":
                focus_terminal(window)
                terminal_key(8, 1 << 18)
            close_terminal(window)


def scenario_3():
    with agent() as pid:
        for touched in (False, True):
            not_before = None
            after = len(ui_events())
            open_window(pid)
            history = prompt("history", after)
            if touched:
                answer(history, "yes")
                not_before = float(touch_result(history, "yes")[0]) + 3
                showing(pid, "Recording is off")
            close_window(pid)
            if not touched:
                not_before = float(touch_result(history, "cancel")[0]) + 3
            approve(pid, f"03-window-{'touched' if touched else 'closed'}",
                    prompt_within=5, not_before=not_before)
        for touched in (False, True):
            not_before = None
            after = len(ui_events())
            window = launch_terminal()
            history = prompt("history", after)
            if touched:
                answer(history, "yes")
                not_before = float(touch_result(history, "yes")[0]) + 3
                show_terminal(window, "Recording is off")
                focus_terminal(window)
                terminal_key(12)  # Q
            else:
                focus_terminal(window)
                terminal_key(53)  # Escape cancels the touch.
                not_before = float(touch_result(history, "cancel")[0]) + 3
            approve(pid, f"03-terminal-{'quit' if touched else 'escape'}",
                    prompt_within=5, not_before=not_before)
            if not touched:
                focus_terminal(window)
                terminal_key(12)
            close_terminal(window)


def scenario_5():
    with agent() as pid:
        for reply in ("never", "ignore 15000"):
            after = len(ui_events())
            open_window(pid)
            history = prompt("history", after)
            answer(history, reply)
            started = time.monotonic()
            process, marker = request(f"05-{reply.split()[0]}")
            showing(pid, "Oshioki approval", seconds=13)
            signature = prompt("signature", after)
            assert time.monotonic() - started < 13
            assert not marker.exists()
            screen(f"05-{reply.split()[0]}")
            answer(signature, "yes")
            assert process.wait(timeout=8) == 0 and marker.exists()
            touch_result(history, "yes" if reply.startswith("ignore") else "cancel", seconds=18)
            showing(pid, "Oshioki is locked")
            close_window(pid)


def scenario_13():
    """Check focus through both the embedded prompt and the system sheet."""
    for system in (False, True):
        with history_sheet(system):
            history_focus(system)
    with agent(sheet_only=True):
        after = len(ui_events())
        window = launch_terminal()
        history = prompt("history", after)
        assert f"{DRIVER} touch-panel Ledger " in command("/bin/ps", "-axww", "-o", "command=")
        answer(history, "yes")
        touch_result(history, "yes")
        show_terminal(window, "Recording is off")
        close_terminal(window)
        process, marker = request("13-sheet-only-agent")
        signature = prompt("signature", after)
        answer(signature, "yes")
        assert process.wait(timeout=8) == 0 and marker.exists()


@contextmanager
def history_sheet(system):
    marker = WORK / "system-sheet"
    if system:
        marker.touch()
    try:
        yield
    finally:
        if system:
            marker.unlink(missing_ok=True)


def history_focus(system):
    returns_focus = WORK / "sheet-returns-focus"
    with agent() as pid:
        if system:
            returns_focus.touch()
        try:
            unlock_window(pid, opening=True)
        finally:
            returns_focus.unlink(missing_ok=True)
        time.sleep(1.5)
        assert front_pid() == pid and "Oshioki is locked" not in text(pid)
        close_window(pid)
        # Someone who went to another app while the prompt was up stays there.
        start = len(ui_events())
        open_window(pid)
        history = prompt("history", start)
        time.sleep(1)
        command("open", "-a", "Finder")
        until(lambda: front_pid() != pid, "Finder did not come to the front")
        finder = front_pid()
        if not system:
            touch_result(history, "cancel", seconds=2)
            showing(pid, "Oshioki is locked")
        time.sleep(1)
        process, marker = request(f"13-{'sheet' if system else 'embedded'}-other-app")
        touch_result(history, "cancel")
        for _ in range(10):
            assert front_pid() == finder, "Ledger took the keyboard from another app"
            time.sleep(0.1)
        prompt("signature", start, seconds=13)
        press(pid, "Deny")
        assert process.wait(timeout=8) != 0 and not marker.exists()


def scenario_12():
    """Send one shared sensor event while a cancelled history prompt is changing over."""
    for system in (False, True):
        with history_sheet(system):
            history_finger_race(system)


def history_finger_race(system):
    hold = WORK / "hold-history-panel"
    starting = WORK / "history-panel-starting"
    finger = WORK / "finger"
    used = WORK / "finger-used"
    unsafe = []
    with agent() as pid:
        for source in ("window", "terminal"):
            for delay in (0.08, 1.0, 1.75):
                label = f"12-{'sheet' if system else 'embedded'}-{source}-{delay:.2f}"
                after = len(ui_events())
                starting.unlink(missing_ok=True)
                if system:
                    hold.touch()
                window = None
                try:
                    if source == "window":
                        open_window(pid)
                    else:
                        window = launch_terminal()
                    if system:
                        # Only the separate-process sheet can be held while it launches.
                        until(starting.exists, "history panel did not start")
                    else:
                        prompt("history", after)
                    process, marker = request(label)
                    if window is None:
                        showing(pid, "Review request")
                    else:
                        show_terminal(window, "Review request")
                    due = time.time() + delay
                    stage = finger.with_suffix(".tmp")
                    stage.write_text(f"{due:.6f}\n")
                    stage.rename(finger)
                finally:
                    if system:
                        hold.unlink(missing_ok=True)

                history = prompt("history", after)
                touch_result(history, "cancel")
                time.sleep(max(0, due + 0.16 - time.time()))
                landed = [event for event in ui_events()[after:] if event[3] == "finger"]
                signed = marker.exists() or any(event[2] == "signature" for event in landed)
                print(f"FINGER {label} due={due:.3f} landed={landed} signed={signed}", flush=True)
                if signed:
                    unsafe.append(label)
                    process.wait(timeout=4)
                else:
                    if "Review request" in text(pid) and window is None:
                        command(DRIVER, "raise", str(pid), "Oshioki")
                        press(pid, "Review request")
                    elif window is not None and "Review request" in terminal_text(window):
                        focus_terminal(window)
                        terminal_key(15, 1 << 18)
                    showing(pid, "Oshioki approval")
                    press(pid, "Deny")
                    assert process.wait(timeout=8) != 0 and not marker.exists()
                assert len(landed) <= 1, "one finger reached multiple prompts"
                finger.unlink(missing_ok=True)
                used.unlink(missing_ok=True)
                if window is None:
                    close_window(pid)
                else:
                    close_terminal(window)
    assert not unsafe, f"a history finger reached signing in {', '.join(unsafe)}"


def scenario_14():
    """The history sensor uses only Oshioki windows and leaves Terminal in front."""
    title = "Touch ID to open Oshioki"

    def history_windows(pid):
        return [item.get("AXTitle") for item in elements(pid) if item.get("AXRole") == "AXWindow"]

    def no_system_panel():
        processes = command("/bin/ps", "-axww", "-o", "command=")
        assert f"{DRIVER} touch-panel Ledger " not in processes, "a separate touch process opened"

    with agent() as pid:
        for end in ("switch", "covered", "cancel", "escape", "skip", "review"):
            after = len(ui_events())
            open_window(pid)
            history = prompt("history", after)
            showing(pid, title)
            assert history_windows(pid) == ["Oshioki"], "menu unlock opened another window"
            no_system_panel()
            assert front_pid() == pid, "menu unlock moved focus out of Oshioki"
            cover_process = None
            if end == "covered":
                sensor = next(item for item in elements(pid) if item.get("AXRole") == "AXImage"
                              and "This opens this Mac’s history and approves nothing." in item.get("AXDescription", ""))
                x, y = sensor["point"].split(",")
                ready = WORK / "14-cover-ready"
                cover_process = spawn(DRIVER, "cover-history", x, y, ready, name="14-cover")
                until(ready.is_file, "the occluding panel did not become visible")
                assert front_pid() == pid, "the occluding panel took focus"
            elif end == "switch":
                command("open", "-a", "Finder")
                until(lambda: command(DRIVER, "frontmost-app").strip() == "com.apple.finder",
                      "Finder did not come forward")
            elif end == "cancel":
                press(pid, "Cancel", "AXButton")
            elif end == "escape":
                type_key(53)
            else:
                process, marker = request(f"14-window-{end}")
                showing(pid, "Review request")
                showing(pid, "Skip on this Mac")
            touch_result(history, "cancel", seconds=2)
            until(lambda: title not in text(pid), "sensor stayed in the Ledger window", seconds=2)
            if cover_process:
                assert front_pid() == pid, "partial occlusion cancelled by taking focus"
                stop(cover_process)
            if end == "skip":
                press(pid, "Skip on this Mac")
                assert process.wait(timeout=8) != 0 and not marker.exists()
            elif end == "review":
                press(pid, "Review request")
                prompt("signature", after)
                press(pid, "Deny")
                assert process.wait(timeout=8) != 0 and not marker.exists()
            close_window(pid)

        # A tool that tints the whole screen hides nothing.
        ready = WORK / "14-tint-ready"
        tint = spawn(DRIVER, "tint-screen", ready, name="14-tint")
        until(ready.is_file, "the tint did not become visible")
        unlock_window(pid, opening=True)
        stop(tint)
        close_window(pid)

        for end in ("escape", "ctrl-c", "cancel", "click", "terminal", "switch", "skip", "review", "touch"):
            after = len(ui_events())
            window = launch_terminal()
            history = prompt("history", after)
            showing(pid, "Requested by oshioki-agent ui in a terminal.")
            assert history_windows(pid) == [title], "Terminal unlock opened more than the history panel"
            no_system_panel()
            assert command(DRIVER, "frontmost-app").strip() == "com.apple.Terminal"
            if end == "escape":
                type_key(53)
            elif end == "ctrl-c":
                type_key(8, 1 << 18)
            elif end == "cancel":
                press(pid, "Cancel", "AXButton")
            elif end == "click":
                screen("14-terminal-panel")
                button = next(item for item in elements(pid) if item.get("AXTitle") == "Cancel")
                command(DRIVER, "click", *button["point"].split(","))
            elif end == "terminal":
                # The panel holds the keyboard. Clicking the terminal takes it back.
                bounds = command("osascript", "-e", 'on run argv\ntell application "Terminal" to return bounds of '
                                 'window id ((item 1 of argv) as integer)\nend run', window)
                left, top, right, _ = (int(edge) for edge in bounds.split(","))
                command(DRIVER, "click", str(right - 60), str(top + 10))
            elif end == "switch":
                command("open", "-a", "Finder")
            elif end == "touch":
                sensor = next(item for item in elements(pid) if item.get("AXRole") == "AXImage"
                              and "This approves nothing." in item.get("AXDescription", ""))
                command(DRIVER, "move-pointer", *sensor["point"].split(","))
                answer(history, "yes")
            else:
                process, marker = request(f"14-terminal-{end}")
                show_terminal(window, "Review request")
                show_terminal(window, "Skip request")
            touch_result(history, "yes" if end == "touch" else "cancel", seconds=2)
            until(lambda: title not in history_windows(pid), "terminal history panel stayed open", seconds=2)
            front = "com.apple.finder" if end == "switch" else "com.apple.Terminal"
            assert command(DRIVER, "frontmost-app").strip() == front, "the touch moved another app to the front"
            if end == "skip":
                type_key(1, 1 << 18)  # Ctrl-S
                assert process.wait(timeout=8) != 0 and not marker.exists()
            elif end == "review":
                type_key(15, 1 << 18)  # Ctrl-R
                prompt("signature", after)
                press(pid, "Deny")
                assert process.wait(timeout=8) != 0 and not marker.exists()
            elif end == "touch":
                show_terminal(window, "Recording is off")
            close_terminal(window)


def scenario_15():
    """Covering any part of the approval panel pauses Touch ID and never signs."""
    def command_point(pid):
        def find():
            for item in elements(pid):
                if item.get("AXDescription") == "Command" and "point" in item:
                    return item["point"].split(",")
            return None
        return until(find, "approval command pane point not found")

    def sensor_point(pid):
        def find():
            for item in elements(pid):
                if item.get("AXDescription") == "Touch ID" and "point" in item:
                    return item["point"].split(",")
            return None
        return until(find, "approval Touch ID sensor point not found")

    with agent() as pid:
        # 1. Partial opaque overlay over the command pane only (Touch ID sensor
        #    left uncovered) pauses approval; uncovering resumes and signs cleanly.
        after = len(ui_events())
        process, marker = request("15-partial-cover")
        showing(pid, "Oshioki approval")
        touch1 = prompt("signature", after)
        cx, cy = command_point(pid)
        sx, sy = sensor_point(pid)
        assert abs(float(cy) - float(sy)) > 50, "command pane and sensor should be vertically separated"
        ready = WORK / "15-partial-ready"
        cover = spawn(DRIVER, "cover-rect", cx, cy, "240", "70", "opaque", ready, name="15-partial-overlay")
        until(ready.is_file, "partial overlay did not become visible")
        touch_result(touch1, "cancel", seconds=3)
        showing(pid, "Touch ID paused", seconds=3)
        showing(pid, "Bring the request back into view.", seconds=3)
        screen("15-partial-paused")
        after_pause = len(ui_events())
        time.sleep(1.2)
        assert not [e for e in ui_events()[after_pause:] if e[2:] == ["signature", "prompt"]], \
            "approval re-armed while command pane was covered"
        assert process.poll() is None and not marker.exists(), "covered approval signed"
        stop(cover)
        touch2 = prompt("signature", after_pause, seconds=6)
        showing(pid, "Use Touch ID to approve", seconds=3)
        answer(touch2, "yes")
        touch_result(touch2, "yes")
        assert process.wait(timeout=8) == 0 and marker.is_file(), "uncovered approval did not succeed"

        # 2. Non-opaque click-through overlay with spoofed command text over
        #    the panel pauses approval; uncovering resumes and signs cleanly.
        after = len(ui_events())
        process, marker = request("15-nonopaque-spoof")
        showing(pid, "Oshioki approval")
        touch1 = prompt("signature", after)
        cx, cy = command_point(pid)
        ready = WORK / "15-nonopaque-ready"
        spoof = spawn(DRIVER, "cover-rect", cx, cy, "300", "90", "nonopaque", ready, "/usr/bin/true",
                      name="15-nonopaque-overlay")
        until(ready.is_file, "non-opaque spoof overlay did not become visible")
        touch_result(touch1, "cancel", seconds=3)
        showing(pid, "Touch ID paused", seconds=3)
        screen("15-nonopaque-paused")
        after_pause = len(ui_events())
        time.sleep(1.2)
        assert not [e for e in ui_events()[after_pause:] if e[2:] == ["signature", "prompt"]], \
            "approval re-armed under non-opaque overlay"
        assert process.poll() is None and not marker.exists(), "spoofed overlay approval signed"
        stop(spoof)
        touch2 = prompt("signature", after_pause, seconds=6)
        answer(touch2, "yes")
        touch_result(touch2, "yes")
        assert process.wait(timeout=8) == 0 and marker.is_file(), "approval did not succeed after removing spoof overlay"

        # 3. Full-display overlay (tint-screen) over an armed approval pauses it
        #    (no full-display carve-out for approvals, unlike history unlock).
        after = len(ui_events())
        process, marker = request("15-tint-armed")
        showing(pid, "Oshioki approval")
        touch1 = prompt("signature", after)
        ready = WORK / "15-tint-armed-ready"
        tint = spawn(DRIVER, "tint-screen", ready, name="15-tint-armed")
        until(ready.is_file, "tint-screen overlay did not become visible")
        touch_result(touch1, "cancel", seconds=3)
        showing(pid, "Touch ID paused", seconds=3)
        screen("15-tint-paused")
        assert process.poll() is None and not marker.exists(), "approval signed under full-display tint"
        stop(tint)
        press(pid, "Deny")
        assert process.wait(timeout=8) != 0 and not marker.exists()

        # 4. Pre-existing full-display overlay keeps embedded approval paused
        #    without falling back to the unchecked system Touch ID sheet (even
        #    past the 2s initial visibility window), and approves cleanly once
        #    dismissed.
        ready = WORK / "15-tint-before-ready"
        tint = spawn(DRIVER, "tint-screen", ready, name="15-tint-before")
        until(ready.is_file, "pre-existing tint-screen did not become visible")
        after = len(ui_events())
        process, marker = request("15-tint-before")
        showing(pid, "Oshioki approval")
        showing(pid, "Touch ID paused", seconds=4)
        showing(pid, "Bring the request back into view.", seconds=4)
        screen("15-tint-before-paused")
        time.sleep(2.6)
        processes = command("/bin/ps", "-axww", "-o", "command=")
        assert f"{DRIVER} touch-panel approval " not in processes, \
            "pre-existing overlay fell back to the unchecked system Touch ID sheet"
        assert not [e for e in ui_events()[after:] if e[2:] == ["signature", "prompt"]], \
            "pre-existing overlay armed Touch ID while covered"
        assert "Oshioki approval" in text(pid) and "Touch ID paused" in text(pid), \
            "covered-from-start approval panel closed or left paused state"
        assert process.poll() is None and not marker.exists(), \
            "covered-from-start approval signed"
        stop(tint)
        touch = prompt("signature", after, seconds=6)
        showing(pid, "Use Touch ID to approve", seconds=3)
        answer(touch, "yes")
        touch_result(touch, "yes")
        assert process.wait(timeout=8) == 0 and marker.is_file(), \
            "approval did not succeed after dismissing pre-existing overlay"

        # 5. Non-WindowServer overlay at kCGCursorWindowLevelKey over the
        #    approval panel is blocked (pauses approval, does not sign);
        #    uncovering resumes and approves cleanly.
        after = len(ui_events())
        process, marker = request("15-cursor-level")
        showing(pid, "Oshioki approval")
        touch1 = prompt("signature", after)
        cx, cy = command_point(pid)
        ready = WORK / "15-cursor-ready"
        cursor_cover = spawn(DRIVER, "cover-rect", cx, cy, "64", "64", "cursor", ready,
                             name="15-cursor-overlay")
        until(ready.is_file, "cursor-level overlay did not become visible")
        touch_result(touch1, "cancel", seconds=3)
        showing(pid, "Touch ID paused", seconds=3)
        showing(pid, "Bring the request back into view.", seconds=3)
        screen("15-cursor-paused")
        after_pause = len(ui_events())
        time.sleep(1.2)
        assert not [e for e in ui_events()[after_pause:] if e[2:] == ["signature", "prompt"]], \
            "approval re-armed under non-WindowServer cursor-level overlay"
        assert process.poll() is None and not marker.exists(), \
            "cursor-level overlay approval signed"
        stop(cursor_cover)
        touch2 = prompt("signature", after_pause, seconds=6)
        showing(pid, "Use Touch ID to approve", seconds=3)
        answer(touch2, "yes")
        touch_result(touch2, "yes")
        assert process.wait(timeout=8) == 0 and marker.is_file(), \
            "approval did not succeed after removing cursor-level overlay"


def as_root(step, seconds=15):
    """Runs one of the fixed steps in the root half of `run`."""
    done = WORK / f"{step}-done"
    done.unlink(missing_ok=True)
    (WORK / step).touch()
    until(done.exists, f"{step} did not finish", seconds)


def scenario_16():
    """Direct approvals from a peer on a Tailscale-like interface."""
    def tailnet_up():
        as_root("tailnet-up")
        return until(lambda: (WORK / "tailnet").exists() and (WORK / "tailnet").read_text(),
                     "the fake Tailscale interface did not come up", 10)

    def index(name):
        return f"{name} with index {socket.if_nametoindex(name)}"

    def direct(*args):
        return command(AGENT, "--state", STATE, "direct", *args)

    def log(name):
        return (RESULTS / f"{name}.log").read_text()

    def listening():
        until(lambda: direct("status").count(": listening") == 2, "the agent does not listen", 15)

    route = "Answered over: direct Mac 100.64.0.10:18445"
    first = tailnet_up()
    as_root("firewall-on")
    as_root("direct-setup")
    assert "Direct connections: off" in direct("status")
    direct("allow", WORK / "requester.json")
    print(direct("on"), flush=True)
    # sudo is configured for the usual socket, so nobody answers there.
    with agent(agent_socket=WORK / "elsewhere.sock") as pid:
        listening()
        print(direct("status"), flush=True)
        unlock_window(pid, opening=True)
        record(pid)
        if any(item.get("AXIdentifier") == "setting-2" and item.get("AXValue") != "1"
               for item in elements(pid)):
            switch(pid, 2)
        close_window(pid)
        # The firewall holds back the agent until somebody answers its question.
        blocked, marker = request("16-firewall")
        assert blocked.wait(timeout=12) != 0 and not marker.exists()
        assert "no answer within 2s" in log("16-firewall"), log("16-firewall")
        screen("16-firewall")
        press(int(command("pgrep", "-x", "UserNotificationCenter").split()[0]), "Allow", "AXButton")

        approve(pid, "16-direct", prompt_within=10)
        assert route in log("16-direct"), log("16-direct")
        unlock_window(pid, opening=True)
        check_receipt(pid, "16-direct", "Signed here")
        showing(pid, "Direct (Tailscale)")
        close_window(pid)

        refused, marker = request("16-denied")
        showing(pid, "Oshioki approval")
        press(pid, "Deny", "AXButton")
        assert refused.wait(timeout=8) != 0 and not marker.exists()

        (WORK / "pam.json").write_text(json.dumps({
            "pam_protocol_version": 2, "principal": {"name": "root"},
            "invoking": {"name": USER}, "service": "sudo", "process_pid": os.getpid(),
            "submitted_argv": {"available": False, "truncated": False, "values": []}}))
        after = len(ui_events())
        (WORK / "direct-authenticate").touch()
        touch = prompt("signature", after, seconds=10)
        screen("16-authenticate")
        answer(touch, "yes")
        touch_result(touch, "yes")
        until((WORK / "pam.status").exists, "the PAM operation did not finish")
        assert (WORK / "pam.status").read_text() == "0\n", (WORK / "pam.log").read_text()
        assert route in (WORK / "pam.log").read_text()

        # A Tailscale restart brings the same address back on another interface.
        (WORK / "tailnet").unlink()
        until(lambda: first not in command("ifconfig", "-l").split(), "the interface did not go away")
        gone, marker = request("16-tailnet-down")
        assert gone.wait(timeout=12) != 0 and not marker.exists()
        assert route not in log("16-tailnet-down")
        time.sleep(3)  # Longer than the agent waits between two looks.
        second = tailnet_up()
        listening()
        print(f"the interface came back as {index(second)}", flush=True)
        approve(pid, "16-after-restart", prompt_within=10)
        assert route in log("16-after-restart")

        # Quicker than the agent looks. Paused, it never sees the interface
        # missing, and macOS gives the new one the same name and index.
        os.kill(pid, signal.SIGSTOP)
        (WORK / "tailnet").unlink()
        until(lambda: second not in command("ifconfig", "-l").split(), "the interface did not go away")
        print(f"the interface came back at once as {index(tailnet_up())}", flush=True)
        os.kill(pid, signal.SIGCONT)
        time.sleep(3)
        approve(pid, "16-after-flicker", prompt_within=10)
        assert route in log("16-after-flicker")

        direct("off")
        time.sleep(3)
        off, marker = request("16-off")
        assert off.wait(timeout=12) != 0 and not marker.exists()
        assert "connection refused" in log("16-off"), log("16-off")
    (WORK / "tailnet").unlink()
    direct("remove", json.loads((WORK / "requester.json").read_text())["host"])


def seed_history(pid, label):
    unlock_window(pid, opening=True)
    record(pid)
    capture = next(item for item in elements(pid) if item.get("AXIdentifier") == "setting-2")
    if capture.get("AXValue") == "0":
        switch(pid, 2)
    close_window(pid)
    approve(pid, label)


def scenario_6():
    with agent() as pid:
        seed_history(pid, "06-private-history")
        unlock_window(pid, opening=True)
        showing(pid, "Signed here")
        after = len(ui_events())
        process, marker = request("06-covers-history")
        showing(pid, "Oshioki approval", seconds=13)
        assert "Signed here" not in text(pid) and "Search activity" not in text(pid)
        screen("06-covered-by-approval")
        signature = prompt("signature", after)
        answer(signature, "yes")
        assert process.wait(timeout=8) == 0 and marker.exists()
        showing(pid, "Oshioki is locked")
        screen("06-returned-locked")


def scenario_7():
    with agent() as pid:
        unlock_window(pid, opening=True)
        press(pid, "Lock", "AXButton")
        showing(pid, "Oshioki is locked")
        screen("07-lock-button")
        unlock_window(pid)
        record(pid)
        switch(pid, 0, verify=False)
        showing(pid, "Oshioki is locked")
        screen("07-recording-off")
        unlock_window(pid)
        terminal("true")
        showing(pid, "Oshioki is locked")
        screen("07-other-app")
        close_window(pid)
        unlock_window(pid, opening=True)
        started = time.monotonic()
        showing(pid, "Oshioki is locked", seconds=65)
        assert time.monotonic() - started >= 58, "Ledger locked before the idle deadline"
        screen("07-idle")
        unlock_window(pid)
        offset = len(lock_events())
        command("/usr/bin/pmset", "displaysleepnow")
        until(lambda: command(DRIVER, "display-asleep").strip() == "1", "display did not sleep")
        screen("07-display-sleep")
        command("/usr/bin/caffeinate", "-u", "-t", "1")
        type_key(56)  # Wake the display with Shift.
        until(lambda: command(DRIVER, "display-asleep").strip() == "0", "display did not wake")
        observed_lock(pid, "DisplaySleep", offset)
        showing(pid, "Oshioki is locked")
        lock_screen(pid)


def lock_events():
    path = WORK / "ledger-locks.tsv"
    return path.read_text().splitlines() if path.exists() else []


def observed_lock(pid, reason, offset):
    until(lambda: f"{pid}\t{reason}" in lock_events()[offset:],
          f"Ledger did not report {reason}")


def lock_screen(pid):
    unlock_window(pid)
    offset = len(lock_events())
    type_key(12, (1 << 18) | (1 << 20))  # Ctrl-Cmd-Q.
    try:
        until(lambda: command(DRIVER, "screen-locked").strip() == "1",
              "the shortcut did not lock the screen", seconds=1)
    except AssertionError:
        subprocess.run([DRIVER, "lock-screen"], check=False, timeout=6)
    until(lambda: command(DRIVER, "screen-locked").strip() == "1", "macOS did not lock the screen")
    screen("07-screen-lock")
    observed_lock(pid, "ScreenLocked", offset)


def scenario_7_lock():
    with agent() as pid:
        unlock_window(pid, opening=True)
        press(pid, "Lock", "AXButton")
        showing(pid, "Oshioki is locked")
        lock_screen(pid)


def scenario_8():
    with agent() as pid:
        seed_history(pid, "08-private-history")
        unlock_window(pid, opening=True)
        showing(pid, "Signed here")
        info = command(DRIVER, "window-info", str(pid))
        (RESULTS / "08-window-info.json").write_text(info)
        window_id, sharing = json.loads(info)
        assert sharing == 0, "Ledger window can be shared"
        captured = subprocess.run(["screencapture", "-x", "-l", str(window_id),
                                   str(RESULTS / "08-ledger-window-capture.png")],
                                  capture_output=True, text=True, timeout=6)
        (RESULTS / "08-capture-status.txt").write_text(f"{captured.returncode}\n{captured.stderr}")
        assert captured.returncode != 0 and not (RESULTS / "08-ledger-window-capture.png").exists(), \
            "screencapture did not refuse the protected window"
        screen("08-desktop")
        for shot in ("08-ledger-window-capture.png", "08-desktop.png"):
            image = RESULTS / shot
            if image.is_file():
                words = command(DRIVER, "recognize", str(image))
                image.with_suffix(".txt").write_text(words)
                assert "08-private-history" not in words and "Signed here" not in words, "screencapture exposed the receipt"
        window = launch_terminal()
        show_terminal(window, "Close that window to open it in this terminal.")
        close_terminal(window)
        close_window(pid)
        after = len(ui_events())
        window = launch_terminal()
        history = prompt("history", after)
        answer(history, "yes")
        touch_result(history, "yes")
        show_terminal(window, "Signed here")
        open_window(pid)
        showing(pid, "Oshioki is open")
        screen("08-terminal-first")
        close_window(pid)
        focus_terminal(window)
        terminal_key(12)
        close_terminal(window)
        for destination in ("another-app", "another-window"):
            after = len(ui_events())
            window = launch_terminal()
            history = prompt("history", after)
            answer(history, "yes")
            touch_result(history, "yes")
            show_terminal(window, "Signed here")
            focus_terminal(window)
            terminal_key(36)

            def visible_receipt():
                contents = terminal_text(window)
                # Long commands wrap within the detail pane on an 80-column terminal.
                details = "".join(row.partition("│")[2].strip() for row in contents.splitlines())
                return contents if "08-private-history" in details else None

            visible = until(visible_receipt, "Terminal did not show the private receipt")
            (RESULTS / f"08-{destination}-before.txt").write_text(visible)
            if destination == "another-app":
                command("/usr/bin/open", "-a", "Finder")
                until(lambda: command(DRIVER, "frontmost-app").strip() == "com.apple.finder",
                      "Finder did not take focus from Terminal")
            else:
                other = terminal("true")
            show_terminal(window, "Oshioki is locked")
            covered = terminal_text(window)
            assert "08-private-history" not in covered and "Signed here" not in covered
            assert "/usr/bin/touch" not in covered
            (RESULTS / f"08-{destination}-covered.txt").write_text(covered)
            if destination == "another-window":
                close_terminal(other)
            close_terminal(window)


def scenario_9():
    with agent() as pid:
        prompts = set()
        signed = set()
        after = len(ui_events())
        for start in range(0, 50, 5):
            batch = {f"09-request-{index:02}": request(f"09-request-{index:02}")
                     for index in range(start, start + 5)}
            while batch:
                label = until(lambda: next((name for name in batch if name in text(pid)), None),
                              f"no approval for {list(batch)}", 8)
                process, marker = batch.pop(label)
                prompts.add(label)
                open_window(pid)
                close_window(pid)
                touched = until(lambda: next((event for event in reversed(ui_events()[after:])
                                              if event[2:] == ["signature", "prompt"] and
                                              event[1] not in signed), None),
                                f"no signature prompt for {label}")
                signed.add(touched[1])
                answer(touched, "yes")
                assert process.wait(timeout=8) == 0 and marker.exists()
            screen(f"09-after-{start + 5:02}")
        assert len(prompts) == 50
        (RESULTS / "09-observed-prompts.txt").write_text("\n".join(sorted(prompts)) + "\n")


def kill_agent(pid):
    os.kill(pid, 9)
    child = next(child for child in CHILDREN if child.pid == pid)
    assert child.wait(timeout=4) == -9


def scenario_10():
    with agent() as pid:
        seed_history(pid, "10-persisted")
        after = len(ui_events())
        open_window(pid)
        prompt("history", after)
        screen("10-during-unlock")
        kill_agent(pid)
    with agent() as pid:
        unlock_window(pid, opening=True)
        showing(pid, "Signed here")
        close_window(pid)
        after = len(ui_events())
        request_child, marker = request("10-killed-approval")
        prompt("signature", after)
        screen("10-during-approval")
        kill_agent(pid)
        assert request_child.wait(timeout=8) != 0 and not marker.exists()
    with agent() as pid:
        unlock_window(pid, opening=True)
        showing(pid, "Signed here")
        press(pid, "Settings", "AXRadioButton")
        (WORK / "pause-settings-write").touch()
        switch(pid, 2, verify=False)
        until(lambda: (WORK / "settings-write-staged").is_file(), "settings write did not reach disk")
        screen("10-during-write")
        kill_agent(pid)
        (WORK / "pause-settings-write").unlink()
    with agent() as pid:
        unlock_window(pid, opening=True)
        showing(pid, "Signed here")
        press(pid, "Settings", "AXRadioButton")
        assert any(item.get("AXIdentifier") == "setting-2" and item.get("AXValue") == "1"
                   for item in elements(pid)), "interrupted write replaced the committed setting"
        screen("10-restored")


def scenario_11():
    with agent() as pid:
        seed_history(pid, "11-window-history")
        refused, marker = request("11-window-dismissed")
        showing(pid, "Oshioki approval")
        press(pid, "Deny", "AXButton")
        assert refused.wait(timeout=8) != 0 and not marker.exists()
        latest = next((STATE / "ledger").glob("20*.receipts"))
        old_date = datetime.now(timezone.utc).date() - timedelta(days=3)
        old_day = STATE / "ledger" / f"{old_date}.receipts"
        shutil.copyfile(latest, old_day)
        old_day.chmod(0o600)
        unlock_window(pid, opening=True)
        search(pid, "zz-no-such-receipt")
        showing(pid, "No matching receipts")
        search(pid, "11-window-history")
        showing(pid, "Signed here")
        showing(pid, "11-window-history")
        screen("11-window-search")
        close_window(pid)
        unlock_window(pid, opening=True)
        showing(pid, "Dismissed here")
        choose(pid, "Outcome", "Signed here")
        showing(pid, "Signed here")
        until(lambda: "Dismissed here" not in text(pid), "the outcome filter kept the dismissed receipt")
        choose(pid, "Service", "Sudo authentication")
        showing(pid, "No matching receipts")
        choose(pid, "Service", "Sudo command")
        showing(pid, "Signed here")
        press(pid, "Connections", "AXRadioButton")
        showing(pid, HOST)
        screen("11-window-connections")
        assert old_day.exists(), "the old bucket should survive the original retention"
        press(pid, "Settings", "AXRadioButton")
        choose(pid, "setting-1", "1 day")
        showing(pid, "Keep receipts for 1 day?")
        confirm(pid, "Delete older receipts")
        until(lambda: not old_day.exists() and latest.exists(), "retention did not prune the old bucket")
        screen("11-window-retention")
        confirm(pid, "delete")
        showing(pid, "Delete all saved history?")
        confirm(pid, "Delete history")
        until(lambda: not any((STATE / "ledger").glob("*.receipts")), "deleting history left receipt files")
        press(pid, "Activity", "AXRadioButton")
        showing(pid, "No history yet")
        screen("11-window-deleted")
        close_window(pid)
        unlock_window(pid, opening=True)
        showing(pid, "No history yet")
        close_window(pid)
        approve(pid, "11-terminal-history")
        after = len(ui_events())
        window = launch_terminal()
        history = prompt("history", after)
        answer(history, "yes")
        touch_result(history, "yes")
        show_terminal(window, "Signed here")
        focus_terminal(window)
        screen("11-terminal-activity")
        terminal_search(window, "zz")
        show_terminal(window, "No matching receipts")
        terminal_key(53)
        terminal_search(window, "11")
        terminal_key(31)  # O cycles the outcome filter.
        show_terminal(window, "Signed here")
        terminal_key(1)  # S cycles the service filter.
        terminal_key(1)
        show_terminal(window, "No matching receipts")
        terminal_key(1)
        show_terminal(window, "Signed here")
        terminal_key(19)  # Connections
        show_terminal(window, "This Mac")
        terminal_key(125)  # Select the host below This Mac to show its full name.
        show_terminal(window, HOST)
        show_terminal(window, "Sudo command")
        screen("11-terminal-connections")
        terminal_key(20)  # Settings
        terminal_key(125)
        terminal_key(124)  # Longer retention.
        show_terminal(window, "› 7 days")
        screen("11-terminal-retention")
        for _ in range(4):
            terminal_key(125)
        terminal_key(36)
        show_terminal(window, "Delete all saved history?")
        terminal_key(124)
        terminal_key(36)
        until(lambda: not any((STATE / "ledger").glob("*.receipts")), "terminal deletion left receipt files")
        terminal_key(18)  # Activity
        show_terminal(window, "No history yet")
        screen("11-terminal-deleted")
        terminal_key(12)
        close_terminal(window)
        after = len(ui_events())
        window = launch_terminal()
        reset = prompt("history", after)
        answer(reset, "yes")
        show_terminal(window, "No history yet")
        terminal_key(12)


if __name__ == "__main__":
    # Tart can ask shortly after desktop startup. Handle it before any Ledger
    # unlock so clicking Allow cannot take focus from the touch panel.
    prepare_desktop(5)
    scenarios = {1: scenario_1, 2: scenario_2, 3: scenario_3, 4: scenario_4,
                 5: scenario_5, 6: scenario_6, 7: scenario_7, 8: scenario_8,
                 9: scenario_9, 10: scenario_10, 11: scenario_11, 12: scenario_12, 13: scenario_13,
                 14: scenario_14, 15: scenario_15, 16: scenario_16,
                 "7-lock": scenario_7_lock}
    selected = [int(value) if value.isdecimal() else value for value in sys.argv[4:]]
    selected = selected or [1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 7]  # 7 ends on a locked screen.
    failed = False
    for number in selected:
        prepare_desktop(0)
        CURRENT = number if isinstance(number, int) else 7
        started = time.monotonic()
        print(f"START {number}", flush=True)
        ledger = STATE / "ledger"
        capture = WORK / "capture-ledger-window"
        if number == 8:
            capture.unlink(missing_ok=True)
        else:
            capture.touch()
        if ledger.exists():
            ledger.rename(WORK / f"ledger-before-{number}")
        try:
            scenarios[number]()
        except Exception as error:
            failed = True
            print(f"FAIL {number} {error or type(error).__name__}", flush=True)
            (RESULTS / f"{number}-traceback.txt").write_text(traceback.format_exc())
            try:
                screen(f"{CURRENT:02}-failure")
            except Exception:
                pass
        else:
            print(f"PASS {number} in {time.monotonic() - started:.1f}s", flush=True)
        finally:
            for window in reversed(list(TERMINAL_WINDOWS)):
                try:
                    close_terminal(window)
                except Exception as error:
                    failed = True
                    print(f"FAIL {number} could not close its Terminal window: {error}", flush=True)
            for child in reversed(CHILDREN):
                stop(child)
            CHILDREN.clear()
    sys.exit(failed)
