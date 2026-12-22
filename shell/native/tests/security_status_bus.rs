// SPDX-License-Identifier: MPL-2.0
//! Live private-bus fake-broker integration test for `wcos_shell::security_status::SecurityClient`.
//!
//! Spawns a real `dbus-daemon` and a scripted Python `dbus_next` fake `org.wcos.Security1`
//! service to exercise F1, F2, F3, StatusChanged, and DN-0004 over the actual D-Bus wire.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use gtk4::gio;
use gtk4::glib;

use wcos_shell::security_status::{
    ClientState, DisplayModel, EngineState, SecurityClient, MSG_BLOCKED, MSG_READY, MSG_UNAVAILABLE,
};

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_private_bus() -> Option<(KillOnDrop, String)> {
    let mut child = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).ok()?;
    let addr = line.trim().to_string();
    if addr.is_empty() {
        let _ = child.kill();
        return None;
    }
    Some((KillOnDrop(child), addr))
}

fn pump_until(ctx: &glib::MainContext, timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        while ctx.iteration(false) {}
        std::thread::sleep(Duration::from_millis(10));
    }
    pred()
}

const FAKE_BROKER_PY: &str = r#"
import asyncio, os, signal, sys
from dbus_next import BusType, DBusError, Variant
from dbus_next.aio import MessageBus
from dbus_next.service import ServiceInterface, method, signal as dbus_signal

MODE_FILE = sys.argv[1]
READY_FILE = sys.argv[2]

def read_mode():
    try:
        return open(MODE_FILE).read().strip()
    except OSError:
        return "ready"

class FakeSecurity(ServiceInterface):
    def __init__(self):
        super().__init__("org.wcos.Security1")

    @method()
    def GetStatus(self) -> "a{sv}":
        mode = read_mode()
        if mode == "denied":
            raise DBusError("org.wcos.Security1.Error.AccessDenied", "denied by fake broker")
        if mode == "blocked":
            return {
                "engine": Variant("s", "blocked"),
                "defs_version": Variant("s", "2026.12.22"),
                "defs_source": Variant("s", "builtin"),
                "detection_record": Variant("s", "ok"),
                "detections": Variant("aa{sv}", []),
                "detections_total": Variant("t", 0),
                "detections_dropped": Variant("b", False),
                "not_inspected": Variant("aa{sv}", []),
                "not_inspected_dropped": Variant("b", False),
            }
        return {
            "engine": Variant("s", "ready"),
            "defs_version": Variant("s", "2026.12.22"),
            "defs_source": Variant("s", "builtin"),
            "detection_record": Variant("s", "ok"),
            "detections": Variant("aa{sv}", []),
            "detections_total": Variant("t", 0),
            "detections_dropped": Variant("b", False),
            "not_inspected": Variant("aa{sv}", [
                {
                    "time": Variant("t", 1798000000),
                    "app_id": Variant("s", "installer-app"),
                    "formats": Variant("as", ["nsis"]),
                },
                {
                    "time": Variant("t", 1797999900),
                    "app_id": Variant("s", "unknown"),
                    "formats": Variant("as", ["future-packer"]),
                },
            ]),
            "not_inspected_dropped": Variant("b", False),
            "extra_ignored_key": Variant("s", "ok"),
        }

    @dbus_signal()
    def StatusChanged(self):
        pass

async def main():
    bus = await MessageBus(bus_type=BusType.SESSION).connect()
    iface = FakeSecurity()
    bus.export("/org/wcos/Security1", iface)
    await bus.request_name("org.wcos.Security1")
    open(READY_FILE, "w").write("ready")

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    loop.add_signal_handler(signal.SIGUSR1, iface.StatusChanged)
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    await stop.wait()
    bus.disconnect()

asyncio.run(main())
"#;

#[test]
fn live_private_bus_fake_broker_lifecycle() {
    let Some((_bus, addr)) = start_private_bus() else {
        eprintln!("skipping: dbus-daemon unavailable");
        return;
    };
    let has_dbus_next = Command::new("python3")
        .args(["-c", "import dbus_next"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_dbus_next {
        eprintln!("skipping: python3 dbus_next unavailable");
        return;
    }

    let ctx = glib::MainContext::default();
    let _guard = ctx.acquire().expect("acquire main context");

    let conn = gio::DBusConnection::for_address_sync(
        &addr,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .expect("connect to private bus");

    let client: Rc<SecurityClient> = SecurityClient::connect(conn);

    // F1: no broker running -> initial login GetStatus fails and sets Unavailable.
    client.start();
    assert!(pump_until(&ctx, Duration::from_secs(5), || {
        client.state() == ClientState::Unavailable
    }));
    let dm = DisplayModel::from_state(&client.state(), 1_798_000_100);
    assert_eq!(dm.engine_line, MSG_UNAVAILABLE);

    // Start fake broker on the private bus.
    let tmp = std::env::temp_dir().join(format!("wcos-sec-bus-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let mode_file = tmp.join("mode");
    let ready_file = tmp.join("ready");
    let script_file = tmp.join("fake_broker.py");
    std::fs::write(&mode_file, "ready").unwrap();
    std::fs::write(&script_file, FAKE_BROKER_PY).unwrap();
    let _ = std::fs::remove_file(&ready_file);

    let broker = KillOnDrop(
        Command::new("python3")
            .arg(&script_file)
            .arg(&mode_file)
            .arg(&ready_file)
            .env("DBUS_SESSION_BUS_ADDRESS", &addr)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn fake broker"),
    );

    // Control + F9 + DN-0004: bus watch sees name appear -> fetches GetStatus -> Ready + not_inspected.
    assert!(pump_until(&ctx, Duration::from_secs(5), || {
        matches!(client.state(), ClientState::Loaded(s) if s.engine == EngineState::Ready)
    }));
    let dm = DisplayModel::from_state(&client.state(), 1_798_000_100);
    assert_eq!(dm.engine_line, MSG_READY);
    let ni = dm.not_inspected.expect("DN-0004 section present");
    assert_eq!(ni.entries.len(), 2);
    assert_eq!(
        ni.entries[0].note,
        "This app has packed contents we couldn't open (NSIS installer), so they weren't checked."
    );
    assert_eq!(
        ni.entries[1].note,
        "This app has packed contents we couldn't open, so they weren't checked."
    );
    assert!(!ni.entries[1].note.contains("future-packer"));

    // StatusChanged -> blocked
    std::fs::write(&mode_file, "blocked").unwrap();
    let pid = broker.0.id().to_string();
    let _ = Command::new("kill").args(["-USR1", &pid]).status();
    assert!(pump_until(&ctx, Duration::from_secs(5), || {
        matches!(client.state(), ClientState::Loaded(s) if s.engine == EngineState::Blocked)
    }));
    assert_eq!(
        DisplayModel::from_state(&client.state(), 1_798_000_100).engine_line,
        MSG_BLOCKED
    );

    // F3: AccessDenied on StatusChanged -> Unavailable
    std::fs::write(&mode_file, "denied").unwrap();
    let _ = Command::new("kill").args(["-USR1", &pid]).status();
    assert!(pump_until(&ctx, Duration::from_secs(5), || {
        client.state() == ClientState::Unavailable
    }));

    // Back to ready, then F2: broker exits -> cleared immediately to Unavailable.
    std::fs::write(&mode_file, "ready").unwrap();
    let _ = Command::new("kill").args(["-USR1", &pid]).status();
    assert!(pump_until(&ctx, Duration::from_secs(5), || {
        matches!(client.state(), ClientState::Loaded(s) if s.engine == EngineState::Ready)
    }));
    drop(broker);
    assert!(pump_until(&ctx, Duration::from_secs(5), || {
        client.state() == ClientState::Unavailable
    }));

    let _ = std::fs::remove_dir_all(&tmp);
}
