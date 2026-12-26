"""Drive the Ledger app, Terminal, and the installed sudo plugin in a Mac VM."""

import json
import os
from pathlib import Path
import shutil
import shlex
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
ACTIVE_AGENT = None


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
    subprocess.run(["screencapture", "-x", str(RESULTS / f"{name}.png")], check=True, timeout=6)
    if ACTIVE_AGENT is not None:
        (RESULTS / f"{name}.ax.json").write_text(json.dumps(elements(ACTIVE_AGENT), indent=2))


def spawn(*args, name):
    with (RESULTS / f"{name}.log").open("ab") as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    CHILDREN.append(process)
    return process


@contextmanager
def agent():
    global ACTIVE_AGENT
    process = spawn(AGENT, "--state", STATE, "run", name="agent")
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
    showing(pid, "Oshioki Ledger")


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
            command(DRIVER, "raise", str(pid), "Oshioki Ledger")
            press(pid, "Unlock with Touch ID")
    else:
        command(DRIVER, "raise", str(pid), "Oshioki Ledger")
        press(pid, "Unlock with Touch ID")
    opened = prompt("history", after)
    answer(opened, "yes")
    touch_result(opened, "yes")
    until(lambda: any(item.get("AXTitle") == "Lock" for item in elements(pid)),
          "Ledger did not display the unlocked view")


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
        command(DRIVER, "raise", str(pid), "Oshioki Ledger")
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


def approve(pid, name, *, prompt_within=6):
    after = len(ui_events())
    process, marker = request(name)
    showing(pid, "Oshioki approval", seconds=prompt_within)
    touch = prompt("signature", after)
    screen(name)
    answer(touch, "yes")
    touch_result(touch, "yes")
    assert process.wait(timeout=8) == 0 and marker.is_file(), "approved command did not run"
    return marker


def terminal(script):
    return command("osascript", "-e",
                   'on run argv\ntell application "Terminal"\nactivate\n'
                   'set tabRef to do script (item 1 of argv)\n'
                   'return id of front window\nend tell\nend run', script).strip()


def terminal_text(window):
    return command("osascript", "-e", 'on run argv\ntell application "Terminal"\n'
                   'return contents of selected tab of window id ((item 1 of argv) as integer)\n'
                   'end tell\nend run', window)


def focus_terminal(window):
    command("osascript", "-e", 'on run argv\ntell application "Terminal"\n'
            'set index of window id ((item 1 of argv) as integer) to 1\n'
            'activate\nend tell\nend run', window)


def type_key(code, modifiers=0):
    command(DRIVER, "key", str(code), str(modifiers))


def show_terminal(window, phrase, seconds=6):
    until(lambda: phrase.lower() in terminal_text(window).lower(), f"Terminal did not show {phrase!r}", seconds)


def write_text(value):
    command(DRIVER, "type", value)


def search(pid, value):
    selector = [str(pid), "window", "Search activity", "AXTextField"]
    if subprocess.run([DRIVER, "set-text", *selector, value], capture_output=True, timeout=4).returncode == 0:
        return
    command(DRIVER, "raise", str(pid), "Oshioki Ledger")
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
        command(DRIVER, "raise", str(pid), "Oshioki Ledger")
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
    terminal(shlex.join(["python3", "-c", snippet, str(captured)]))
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
            touch_result(history, "cancel")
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
                elif action == "leave":
                    assert elapsed < 5
                signature = prompt("signature", start)
                assert signature[1] != history[1] and not marker.exists()
                press(pid, "Deny")
                assert process.wait(timeout=8) != 0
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
            touch_result(history, "cancel")
            screen(f"04-terminal-{action}")
            if action == "review":
                type_key(15, 1 << 18)  # Ctrl-R
            elif action == "skip":
                type_key(1, 1 << 18)  # Ctrl-S
            elif action == "leave":
                type_key(8, 1 << 18)  # Ctrl-C
            if action == "skip":
                assert process.wait(timeout=10) != 0 and not marker.exists()
            else:
                showing(pid, "Oshioki approval", seconds=13)
                elapsed = time.monotonic() - started
                if action == "automatic":
                    assert 9 <= elapsed < 13
                elif action == "leave":
                    assert elapsed < 5
                signature = prompt("signature", start)
                assert signature[1] != history[1] and not marker.exists()
                press(pid, "Deny")
                assert process.wait(timeout=8) != 0
            if action != "leave":
                type_key(8, 1 << 18)


def scenario_3():
    with agent() as pid:
        for touched in (False, True):
            after = len(ui_events())
            open_window(pid)
            history = prompt("history", after)
            if touched:
                answer(history, "yes")
                touch_result(history, "yes")
                showing(pid, "Recording is off")
            close_window(pid)
            approve(pid, f"03-window-{'touched' if touched else 'closed'}", prompt_within=5)
            if not touched:
                touch_result(history, "cancel")
        for touched in (False, True):
            after = len(ui_events())
            window = launch_terminal()
            history = prompt("history", after)
            if touched:
                answer(history, "yes")
                touch_result(history, "yes")
                show_terminal(window, "Recording is off")
                write_text("q")
            else:
                focus_terminal(window)
                type_key(53)  # Escape cancels the touch.
                touch_result(history, "cancel")
            approve(pid, f"03-terminal-{'quit' if touched else 'escape'}", prompt_within=5)
            if not touched:
                write_text("q")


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
            assert signature[1] != history[1] and not marker.exists()
            screen(f"05-{reply.split()[0]}")
            answer(signature, "yes")
            assert process.wait(timeout=8) == 0 and marker.exists()
            touch_result(history, "yes" if reply.startswith("ignore") else "cancel", seconds=18)
            showing(pid, "Ledger is locked")
            close_window(pid)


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
        showing(pid, "Ledger is locked")
        screen("06-returned-locked")


def scenario_7():
    with agent() as pid:
        unlock_window(pid, opening=True)
        press(pid, "Lock", "AXButton")
        showing(pid, "Ledger is locked")
        screen("07-lock-button")
        unlock_window(pid)
        record(pid)
        switch(pid, 0, verify=False)
        showing(pid, "Ledger is locked")
        screen("07-recording-off")
        unlock_window(pid)
        terminal("true")
        showing(pid, "Ledger is locked")
        screen("07-other-app")
        close_window(pid)
        unlock_window(pid, opening=True)
        started = time.monotonic()
        showing(pid, "Ledger is locked", seconds=65)
        assert time.monotonic() - started >= 58, "Ledger locked before the idle deadline"
        screen("07-idle")
        unlock_window(pid)
        offset = (RESULTS / "agent.log").stat().st_size
        command("/usr/bin/pmset", "displaysleepnow")
        until(lambda: command(DRIVER, "display-asleep").strip() == "1", "display did not sleep")
        screen("07-display-sleep")
        command("/usr/bin/caffeinate", "-u", "-t", "1")
        type_key(56)  # Wake the display with Shift.
        until(lambda: command(DRIVER, "display-asleep").strip() == "0", "display did not wake")
        observed_lock("DisplaySleep", offset)
        showing(pid, "Ledger is locked")
        lock_screen(pid)


def observed_lock(reason, offset):
    prefix = f"VM Ledger cleared its view: {reason}"
    until(lambda: prefix.encode() in (RESULTS / "agent.log").read_bytes()[offset:],
          f"Ledger did not report {reason}", seconds=12)


def lock_screen(pid):
    unlock_window(pid)
    offset = (RESULTS / "agent.log").stat().st_size
    type_key(12, (1 << 18) | (1 << 20))  # Ctrl-Cmd-Q.
    try:
        until(lambda: command(DRIVER, "screen-locked").strip() == "1",
              "the shortcut did not lock the screen", seconds=1)
    except AssertionError:
        subprocess.run([DRIVER, "lock-screen"], check=False, timeout=6)
    until(lambda: command(DRIVER, "screen-locked").strip() == "1", "macOS did not lock the screen")
    screen("07-screen-lock")
    observed_lock("ScreenLocked", offset)


def scenario_7_lock():
    with agent() as pid:
        unlock_window(pid, opening=True)
        press(pid, "Lock", "AXButton")
        showing(pid, "Ledger is locked")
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
        screen("08-desktop")
        for shot in ("08-ledger-window-capture.png", "08-desktop.png"):
            image = RESULTS / shot
            if image.is_file():
                words = command(DRIVER, "recognize", str(image))
                image.with_suffix(".txt").write_text(words)
                assert "08-private-history" not in words and "Signed here" not in words, "screencapture exposed the receipt"
        window = launch_terminal()
        show_terminal(window, "Ledger is open")
        close_window(pid)
        after = len(ui_events())
        window = launch_terminal()
        history = prompt("history", after)
        answer(history, "yes")
        touch_result(history, "yes")
        show_terminal(window, "Signed here")
        open_window(pid)
        showing(pid, "Ledger is open")
        screen("08-terminal-first")
        close_window(pid)
        write_text("q")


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
        write_text("/zz-no-such-receipt")
        type_key(36)
        show_terminal(window, "No matching receipts")
        type_key(53)
        write_text("/11-terminal-history")
        type_key(36)
        write_text("o")
        show_terminal(window, "Signed here")
        write_text("ss")
        show_terminal(window, "No matching receipts")
        write_text("s")
        show_terminal(window, "Signed here")
        write_text("2")
        show_terminal(window, HOST)
        screen("11-terminal-connections")
        write_text("3")
        type_key(125)
        type_key(124)  # Longer retention.
        show_terminal(window, "7 days")
        screen("11-terminal-retention")
        for _ in range(4):
            type_key(125)
        type_key(36)
        show_terminal(window, "Delete all saved history?")
        type_key(124)
        type_key(36)
        until(lambda: not any((STATE / "ledger").glob("*.receipts")), "terminal deletion left receipt files")
        write_text("1")
        show_terminal(window, "No history yet")
        screen("11-terminal-deleted")
        write_text("q")
        after = len(ui_events())
        window = launch_terminal()
        reset = prompt("history", after)
        answer(reset, "yes")
        show_terminal(window, "No history yet")
        write_text("q")


if __name__ == "__main__":
    scenarios = {1: scenario_1, 2: scenario_2, 3: scenario_3, 4: scenario_4,
                 5: scenario_5, 6: scenario_6, 7: scenario_7, 8: scenario_8,
                 9: scenario_9, 10: scenario_10, 11: scenario_11, "7-lock": scenario_7_lock}
    selected = [int(value) if value.isdecimal() else value for value in sys.argv[4:]]
    selected = selected or [1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 7]
    failed = False
    for number in selected:
        CURRENT = number if isinstance(number, int) else 7
        started = time.monotonic()
        print(f"START {number}", flush=True)
        ledger = STATE / "ledger"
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
            for child in reversed(CHILDREN):
                stop(child)
            CHILDREN.clear()
    sys.exit(failed)
