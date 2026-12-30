//! Device Bridge: ADB orchestration for Android capture — device discovery,
//! reverse tunneling, global proxy set/restore and CA installation.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How a device bridge operation failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum DeviceError {
    /// `adb` was not found on this machine.
    AdbNotFound,
    /// The user-specified adb path does not point to an executable file.
    AdbPathInvalid { path: String },
    /// The command ran but failed (non-zero exit or garbage output).
    CommandFailed { command: String, detail: String },
    /// The command exceeded its time budget.
    Timeout { command: String },
    /// The requested device is not attached.
    DeviceNotFound { serial: String },
    /// The operation needs explicit user action (e.g. CA install dialog).
    NeedsUserAction { instruction: String },
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceError::AdbNotFound => write!(f, "adb not found; install Android platform-tools or set ADB env var"),
            DeviceError::AdbPathInvalid { path } => write!(f, "adb path is invalid (no such file): {path}"),
            DeviceError::CommandFailed { command, detail } => write!(f, "adb {command} failed: {detail}"),
            DeviceError::Timeout { command } => write!(
                f,
                "adb {command} timed out (the adb server may be restarting: multiple adb versions \
                 competing for port 5037 cause constant server swaps — use ONE adb, ideally the \
                 emulator-bundled one, everywhere)"
            ),
            DeviceError::DeviceNotFound { serial } => write!(f, "device {serial} is not attached"),
            DeviceError::NeedsUserAction { instruction } => write!(f, "{instruction}"),
        }
    }
}

/// Executes adb commands. Trait-bound so tests can stub it.
pub trait AdbRunner: Send + Sync {
    fn run(&self, args: &[&str], timeout: Duration) -> Result<String, DeviceError>;
}

/// Runs the real adb binary found on this machine.
pub struct SystemAdb {
    adb_path: PathBuf,
}

impl SystemAdb {
    /// Locates adb: `ADB` env var → Android SDK default → PATH.
    pub fn detect() -> Result<Self, DeviceError> {
        if let Ok(path) = std::env::var("ADB") {
            let path = PathBuf::from(path);
            if path.is_file() {
                return Ok(Self { adb_path: path });
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let candidate =
                PathBuf::from(local).join("Android").join("Sdk").join("platform-tools").join("adb.exe");
            if candidate.is_file() {
                return Ok(Self { adb_path: candidate });
            }
        }
        let probe = Command::new("adb").arg("version").output();
        if probe.is_ok() {
            return Ok(Self { adb_path: PathBuf::from("adb") });
        }
        Err(DeviceError::AdbNotFound)
    }

    /// Uses the user-specified adb executable; fails loudly when it is missing
    /// so a typoed path never silently falls back to auto-detection.
    pub fn from_path(path: &str) -> Result<Self, DeviceError> {
        let trimmed = path.trim();
        if Path::new(trimmed).is_file() {
            Ok(Self { adb_path: PathBuf::from(trimmed) })
        } else {
            Err(DeviceError::AdbPathInvalid { path: trimmed.to_string() })
        }
    }
}

impl AdbRunner for SystemAdb {
    fn run(&self, args: &[&str], timeout: Duration) -> Result<String, DeviceError> {
        let command = format!("adb {}", args.join(" "));
        let mut child = Command::new(&self.adb_path)
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|_| DeviceError::AdbNotFound)?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let mut stdout = String::new();
                    if let Some(mut out) = child.stdout.take() {
                        let _ = out.read_to_string(&mut stdout);
                    }
                    let mut stderr = String::new();
                    if let Some(mut err) = child.stderr.take() {
                        let _ = err.read_to_string(&mut stderr);
                    }
                    if status.success() {
                        return Ok(stdout);
                    }
                    return Err(DeviceError::CommandFailed { command, detail: stderr.trim().to_string() });
                }
                Ok(None) => {
                    if std::time::Instant::now() > deadline {
                        let _ = child.kill();
                        return Err(DeviceError::Timeout { command });
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => {
                    return Err(DeviceError::CommandFailed { command, detail: error.to_string() });
                }
            }
        }
    }
}

/// One attached Android device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub serial: String,
    pub model: String,
    pub state: String,
}

/// Parses `adb devices -l` output into device records.
pub(crate) fn parse_devices(output: &str) -> Vec<DeviceInfo> {
    output
        .lines()
        .filter(|line| !line.starts_with("List of devices") && !line.trim().is_empty())
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?.to_string();
            let state = parts.next()?.to_string();
            let model = line
                .split("model:")
                .nth(1)
                .map(|rest| rest.split_whitespace().next().unwrap_or("").to_string())
                .unwrap_or_default();
            (!serial.is_empty()).then_some(DeviceInfo { serial, model, state })
        })
        .collect()
}

/// CA installation target selected by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CaInstallMode {
    /// Push to /sdcard and open the credential-install dialog (user taps through).
    UserCredential,
    /// Root/Magisk: copy into the system CA store over `su`.
    SystemStore,
}

/// Orchestrates capture on a device for one capture session.
pub struct DeviceBridge<R: AdbRunner> {
    runner: R,
    /// What we changed so disconnect can restore it exactly.
    session: Mutex<Option<ActiveSession>>,
}

struct ActiveSession {
    serial: String,
    proxy_port: u16,
}

const ADB_TIMEOUT: Duration = Duration::from_secs(10);
const PUSH_TIMEOUT: Duration = Duration::from_secs(60);

impl<R: AdbRunner> DeviceBridge<R> {
    pub fn new(runner: R) -> Self {
        Self { runner, session: Mutex::new(None) }
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceInfo>, DeviceError> {
        let output = self.runner.run(&["devices", "-l"], ADB_TIMEOUT)?;
        Ok(parse_devices(&output))
    }

    /// True while a device is wired for capture (proxy/reverse not yet restored).
    pub fn has_active_session(&self) -> bool {
        self.session.lock().expect("device session lock").is_some()
    }

    /// Wires `serial` for capture: reverse tunnel + global proxy pointing at
    /// 127.0.0.1:proxy_port (reached via adb reverse from the device).
    pub fn connect(&self, serial: &str, proxy_port: u16) -> Result<(), DeviceError> {
        self.assert_attached(serial)?;
        let _ = self.runner.run(&["-s", serial, "reverse", "--remove-all"], ADB_TIMEOUT)?;
        self.runner.run(
            &["-s", serial, "reverse", &format!("tcp:{proxy_port}"), &format!("tcp:{proxy_port}")],
            ADB_TIMEOUT,
        )?;
        self.runner
            .run(&["-s", serial, "shell", "settings", "put", "global", "http_proxy", &format!("127.0.0.1:{proxy_port}")], ADB_TIMEOUT)?;
        *self.session.lock().expect("device session lock") = Some(ActiveSession { serial: serial.to_string(), proxy_port });
        Ok(())
    }

    /// Restores the device: clears the global proxy and the reverse rule.
    ///
    /// With an active session the wired device is restored exactly. Without
    /// one (e.g. after a sidecar restart that lost the session state) this
    /// performs a best-effort cleanup of `target` — or of the single attached
    /// device — so stale proxy/reverse leftovers never strand the device.
    /// Returns the serial that was cleaned, or `None` when there was nothing
    /// to restore.
    pub fn disconnect(&self, target: Option<&str>) -> Result<Option<String>, DeviceError> {
        if let Some(session) = self.session.lock().expect("device session lock").take() {
            // Proxy must be restored even if the reverse cleanup fails.
            let proxy_result = self.runner.run(
                &["-s", &session.serial, "shell", "settings", "put", "global", "http_proxy", ":0"],
                ADB_TIMEOUT,
            );
            let reverse_result =
                self.runner.run(&["-s", &session.serial, "reverse", "--remove-all"], ADB_TIMEOUT);
            proxy_result?;
            reverse_result.map(|_| ())?;
            return Ok(Some(session.serial));
        }
        // No tracked session: fall back to a best-effort cleanup.
        let serial = match target.map(str::trim).filter(|serial| !serial.is_empty()) {
            Some(serial) => Some(serial.to_string()),
            None => {
                let devices = self.list_devices()?;
                let attached: Vec<&DeviceInfo> =
                    devices.iter().filter(|device| device.state == "device").collect();
                attached.first().map(|device| device.serial.clone())
            }
        };
        let Some(serial) = serial else { return Ok(None) };
        cleanup_stale_session(&self.runner, &serial);
        Ok(Some(serial))
    }

    /// Pushes the interception CA to the device.
    pub fn install_ca(&self, serial: &str, ca_pem: &str, mode: CaInstallMode) -> Result<(), DeviceError> {
        self.assert_attached(serial)?;
        match mode {
            CaInstallMode::UserCredential => {
                // The cert installer runs in the `platform_app` SELinux domain
                // and cannot read /sdcard on many ROMs (Permission denied → a
                // dim screen with only a toast). /data/local/tmp (shell uid)
                // is readable and keeps the flow one-tap.
                let remote = "/data/local/tmp/dbx-capture-ca.pem";
                let temp = std::env::temp_dir().join("dbx-capture-ca.pem");
                std::fs::write(&temp, ca_pem).map_err(|error| DeviceError::CommandFailed {
                    command: "write temp ca".into(),
                    detail: error.to_string(),
                })?;
                let temp_text = temp.to_string_lossy().to_string();
                self.runner.run(&["-s", serial, "push", &temp_text, remote], PUSH_TIMEOUT)?;
                let _ = self.runner.run(&["-s", serial, "shell", "chmod", "644", remote], ADB_TIMEOUT);
                // Opening the cert installer requires a tap on the device screen.
                let _ = self.runner.run(
                    &[
                        "-s",
                        serial,
                        "shell",
                        "am",
                        "start",
                        "-n",
                        "com.android.certinstaller/.CertInstallerMain",
                        "-a",
                        "android.intent.action.VIEW",
                        "-d",
                        "file:///data/local/tmp/dbx-capture-ca.pem",
                        "-t",
                        "application/x-x509-ca-cert",
                    ],
                    ADB_TIMEOUT,
                );
                Err(DeviceError::NeedsUserAction {
                    instruction: "证书已推送并在设备上打开安装界面：请按提示确认『CA 证书』安装（可能要求先设置锁屏密码）。若设备只显示暗屏无对话框，请在插件更新到最新版后重试。安装完成后用户凭据中的 CA 仅对 opt-in 应用生效。"
                        .into(),
                })
            }
            CaInstallMode::SystemStore => {
                // Root comes in two shapes: `su` (Magisk / rooted devices) or
                // an adbd already running as root (Android Studio AVDs with
                // Google-APIs images: `adb root` makes the shell uid 0 and
                // there is no `su` binary). Detect which one applies.
                let shell_is_root = self
                    .runner
                    .run(&["-s", serial, "shell", "id", "-u"], ADB_TIMEOUT)
                    .map(|output| output.trim().eq("0"))
                    .unwrap_or(false);
                let hash = certificate_hash(ca_pem);
                let remote = "/data/local/tmp/dbx-capture-ca.pem";
                let temp = std::env::temp_dir().join("dbx-capture-ca.pem");
                std::fs::write(&temp, ca_pem).map_err(|error| DeviceError::CommandFailed {
                    command: "write temp ca".into(),
                    detail: error.to_string(),
                })?;
                let temp_text = temp.to_string_lossy().to_string();
                self.runner.run(&["-s", serial, "push", &temp_text, remote], PUSH_TIMEOUT)?;
                let script = format!(
                    "mount -o rw,remount / || true; cp /data/local/tmp/dbx-capture-ca.pem /system/etc/security/cacerts/{hash}.0 && chmod 644 /system/etc/security/cacerts/{hash}.0"
                );
                let mut script_args = vec!["-s".to_string(), serial.to_string(), "shell".to_string()];
                if shell_is_root {
                    script_args.push(script);
                } else {
                    script_args.push(format!("su -c '{script}'"));
                }
                let script_refs: Vec<&str> = script_args.iter().map(String::as_str).collect();
                self.runner.run(&script_refs, PUSH_TIMEOUT)?;
                // Verify the copy actually landed; never fake success.
                let check_script = format!("ls /system/etc/security/cacerts/{hash}.0");
                let mut check_args = vec!["-s".to_string(), serial.to_string(), "shell".to_string()];
                if shell_is_root {
                    check_args.push(check_script);
                } else {
                    check_args.push(format!("su -c '{check_script}'"));
                }
                let check_refs: Vec<&str> = check_args.iter().map(String::as_str).collect();
                let check = self.runner.run(&check_refs, ADB_TIMEOUT)?;
                if check.trim().is_empty() {
                    return Err(DeviceError::CommandFailed {
                        command: "verify system ca".into(),
                        detail: "certificate did not appear in the system store (root denied or read-only mount)".into(),
                    });
                }
                Ok(())
            }
        }
    }

    fn assert_attached(&self, serial: &str) -> Result<(), DeviceError> {
        let devices = self.list_devices()?;
        if devices.iter().any(|device| device.serial == serial && device.state == "device") {
            return Ok(());
        }
        Err(DeviceError::DeviceNotFound { serial: serial.to_string() })
    }
}

/// Android system CA filename hash — reproduces `openssl x509 -subject_hash_old`
/// (`X509_NAME_hash_old`), which is what Android's trust store uses to look up
/// `/system/etc/security/cacerts/<hash>.0`.
///
/// Verified against OpenSSL's `x509_cmp.c` source (1.0.1c lines 242-261): the
/// "old" hash is an **MD5 over the raw DER encoding of the subject Name** —
/// no canonicalization, no case folding, no SET re-sorting — with the result
/// interpreted as a little-endian u32 (first 4 digest bytes reversed).
/// Confirmed against two ground truths:
/// - thawte Primary Root CA pulled from /system/etc/security/cacerts/00673b5b.0
///   → MD5(raw subject DER) = 5b3b6700..., reversed = 00673b5b ✓ (the filename)
/// - our generated CA → 745c90ad == `openssl x509 -subject_hash_old` ✓
pub(crate) fn certificate_hash(ca_pem: &str) -> String {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    for info in x509_parser::pem::Pem::iter_from_buffer(ca_pem.as_bytes()) {
        if let Ok(info) = info {
            if let Ok(cert) = info.parse_x509() {
                // Raw DER of the subject Name exactly as encoded in the
                // certificate (includes the SEQUENCE tag and length header).
                hasher.update(cert.tbs_certificate.subject.as_raw());
                break;
            }
        }
    }
    let digest = hasher.finalize();
    // Little-endian u32 display: md[3] md[2] md[1] md[0].
    format!("{:02x}{:02x}{:02x}{:02x}", digest[3], digest[2], digest[1], digest[0])
}

/// Cleanup of a possibly-stale previous session (proxy + reverse leftovers).
pub(crate) fn cleanup_stale_session<R: AdbRunner>(runner: &R, serial: &str) {
    let _ = runner.run(&["-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], ADB_TIMEOUT);
    let _ = runner.run(&["-s", serial, "reverse", "--remove-all"], ADB_TIMEOUT);
}

/// Opens a native file dialog and returns the chosen adb.exe path, or `None`
/// when the user cancels. Windows-only (IFileDialog via rfd).
#[cfg(windows)]
pub fn pick_adb_executable() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Select adb.exe / 选择 adb.exe")
        .add_filter("adb executable (adb.exe)", &["exe"])
        .set_file_name("adb.exe")
        .pick_file()
        .map(|path| path.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Stub runner: records commands and returns scripted answers.
    struct StubAdb {
        log: Mutex<Vec<String>>,
        devices_output: &'static str,
        fail_commands: &'static [&'static str],
    }

    impl StubAdb {
        fn new(devices_output: &'static str, fail_commands: &'static [&'static str]) -> Self {
            Self { log: Mutex::new(Vec::new()), devices_output, fail_commands }
        }

        fn commands(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl AdbRunner for StubAdb {
        fn run(&self, args: &[&str], _timeout: Duration) -> Result<String, DeviceError> {
            let joined = args.join(" ");
            self.log.lock().unwrap().push(joined.clone());
            if self.fail_commands.iter().any(|prefix| joined.starts_with(prefix)) {
                return Err(DeviceError::CommandFailed { command: joined, detail: "stub failure".into() });
            }
            if args.first() == Some(&"devices") {
                return Ok(self.devices_output.to_string());
            }
            if joined.contains("ls /system/etc/security") {
                return Ok("/system/etc/security/cacerts/abcd1234.0\n".to_string());
            }
            Ok(String::new())
        }
    }

    const DEVICES: &str = "List of devices attached\nSERIAL1 device model:Pixel_7 product:raven\nSERIAL2 offline\n\n";

    #[test]
    fn devices_parse_covers_models_and_states() {
        let devices = parse_devices(DEVICES);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0], DeviceInfo { serial: "SERIAL1".into(), model: "Pixel_7".into(), state: "device".into() });
        assert_eq!(devices[1].state, "offline");
    }

    #[test]
    fn connect_sets_reverse_and_proxy_disconnect_restores_both() {
        let stub = StubAdb::new(DEVICES, &[]);
        let bridge = DeviceBridge::new(stub);
        bridge.connect("SERIAL1", 8888).expect("connect");
        bridge.disconnect(None).expect("disconnect");
        let commands = bridge.runner.commands();
        assert!(commands.iter().any(|c| c.ends_with("reverse tcp:8888 tcp:8888")));
        assert!(commands.iter().any(|c| c.ends_with("settings put global http_proxy 127.0.0.1:8888")));
        // Restore order: proxy first, then reverse cleanup.
        let proxy_position = commands.iter().position(|c| c.contains("settings put global http_proxy :0")).unwrap();
        let reverse_position = commands.iter().rposition(|c| c.ends_with("reverse --remove-all")).unwrap();
        assert!(proxy_position < reverse_position, "proxy restore must precede reverse cleanup");
    }

    #[test]
    fn connect_fails_for_missing_device() {
        let stub = StubAdb::new(DEVICES, &[]);
        let bridge = DeviceBridge::new(stub);
        let error = bridge.connect("NOPE", 8888).unwrap_err();
        assert!(matches!(error, DeviceError::DeviceNotFound { .. }));
    }

    #[test]
    fn disconnect_without_session_cleans_the_single_attached_device() {
        let stub = StubAdb::new(DEVICES, &[]);
        let bridge = DeviceBridge::new(stub);
        let cleaned = bridge.disconnect(None).expect("disconnect without session");
        assert_eq!(cleaned.as_deref(), Some("SERIAL1"), "single attached device is auto-cleaned");
        let commands = bridge.runner.commands();
        assert!(commands.iter().any(|c| c.contains("settings put global http_proxy :0")));
        assert!(commands.iter().any(|c| c.ends_with("reverse --remove-all")));
    }

    #[test]
    fn disconnect_without_session_and_without_devices_is_a_noop() {
        let stub = StubAdb::new("", &[]);
        let bridge = DeviceBridge::new(stub);
        let cleaned = bridge.disconnect(Some("")).expect("disconnect with no devices");
        assert_eq!(cleaned, None);
        // Only the device listing ran; no cleanup commands were issued.
        assert!(bridge.runner.commands().iter().all(|c| c.starts_with("devices")));
    }

    #[test]
    fn failed_proxy_restore_is_reported_even_when_reverse_works() {
        // Only the *restore* proxy command fails; connect's proxy-set succeeds.
        let stub = StubAdb::new(DEVICES, &["-s SERIAL1 shell settings put global http_proxy :0"]);
        let bridge = DeviceBridge::new(stub);
        bridge.connect("SERIAL1", 8888).expect("connect");
        let error = bridge.disconnect(None).unwrap_err();
        assert!(matches!(error, DeviceError::CommandFailed { .. }), "got {error:?}");
    }

    #[test]
    fn system_ca_install_verifies_the_copy() {
        let stub = StubAdb::new(DEVICES, &[]);
        let bridge = DeviceBridge::new(stub);
        let pem = sample_ca_pem();
        let result = bridge.install_ca("SERIAL1", &pem, CaInstallMode::SystemStore);
        assert!(result.is_ok(), "system install: {result:?}");
        let commands = bridge.runner.commands();
        assert!(commands.iter().any(|c| c.contains("push")));
        assert!(commands.iter().any(|c| c.contains("cacerts/") && c.contains(".0")));
    }

    #[test]
    fn user_ca_install_reports_required_user_action() {
        let stub = StubAdb::new(DEVICES, &[]);
        let bridge = DeviceBridge::new(stub);
        let result = bridge.install_ca("SERIAL1", &sample_ca_pem(), CaInstallMode::UserCredential);
        match result {
            Err(DeviceError::NeedsUserAction { .. }) => {}
            other => panic!("expected NeedsUserAction, got {other:?}"),
        }
    }

    #[test]
    fn certificate_hash_matches_android_subject_hash_old() {
        // Ground truth from `openssl x509 -subject_hash_old` on the generated
        // CA (CN=DBX Capture Root CA) — the filename Android expects.
        let hash = certificate_hash(&sample_ca_pem());
        assert_eq!(hash, "745c90ad");
    }

    // Cross-check (outside tests): the thawte Primary Root CA pulled from
    // /system/etc/security/cacerts/00673b5b.0 hashes to 00673b5b — the actual
    // filename on the device — under the same MD5-over-raw-DER rule.

    #[test]
    fn from_path_accepts_existing_files_and_rejects_missing_ones() {
        let error = match SystemAdb::from_path("Z:\\definitely\\missing\\adb.exe") {
            Err(error) => error,
            Ok(_) => panic!("expected AdbPathInvalid"),
        };
        match error {
            DeviceError::AdbPathInvalid { path } => assert!(path.contains("adb.exe")),
            other => panic!("expected AdbPathInvalid, got {other:?}"),
        }
        let file = std::env::temp_dir().join(format!("fake-adb-{}.exe", std::process::id()));
        std::fs::write(&file, b"stub").expect("write stub");
        let adb = SystemAdb::from_path(file.to_string_lossy().as_ref()).expect("valid path");
        assert_eq!(adb.adb_path, file);
        let _ = std::fs::remove_file(&file);
    }

    fn sample_ca_pem() -> String {
        let dir = std::env::temp_dir().join(format!("dbx-capture-device-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let authority = crate::certs::CertAuthority::load_or_create(&dir).expect("authority");
        let _ = std::fs::remove_dir_all(&dir);
        authority.ca_cert_pem().to_string()
    }
}
