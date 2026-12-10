// Copyright the ClipSync contributors.
// SPDX-License-Identifier: MIT
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "macos")]
use std::process::Stdio;

use clipsync_storage::AppPaths;

use crate::{DaemonError, Result};

pub fn current_exe() -> Result<PathBuf> {
    std::env::current_exe().map_err(|e| DaemonError::Message(e.to_string()))
}

pub fn is_service_installed() -> bool {
    #[cfg(target_os = "macos")]
    {
        launch_agent_path().exists()
    }
    #[cfg(target_os = "linux")]
    {
        systemd_unit_path().map(|p| p.exists()).unwrap_or(false) || xdg_autostart_path().exists()
    }
    #[cfg(target_os = "windows")]
    {
        windows_startup_vbs().exists()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

pub fn install_and_start(paths: &AppPaths) -> Result<()> {
    let exe = stable_daemon_exe(&current_exe()?);
    #[cfg(target_os = "macos")]
    {
        install_launchd(&exe, paths)?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        install_systemd(&exe, paths)?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        install_windows(&exe, paths)?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        spawn_detached(&exe, paths)
    }
}

pub fn stop_and_uninstall() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let path = launch_agent_path();
        if path.exists() {
            let plist = path.display().to_string();
            let label = launch_label();
            launchctl_quiet(&["disable", &label]);
            launchctl_quiet(&["bootout", &label]);
            launchctl_quiet(&["unload", &plist]);
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "clipsync.service"])
            .status();
        if let Ok(path) = systemd_unit_path() {
            let _ = std::fs::remove_file(path);
        }
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let _ = std::fs::remove_file(xdg_autostart_path());
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::fs::remove_file(windows_startup_vbs());
        let _ = std::fs::remove_file(windows_startup_cmd());
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Ok(())
    }
}

pub fn restart_service(paths: &AppPaths) -> Result<()> {
    stop_and_uninstall()?;
    install_and_start(paths)
}

#[cfg(target_os = "macos")]
fn launch_agent_path() -> PathBuf {
    dirs_home().join("Library/LaunchAgents/dev.clipsync.daemon.plist")
}

#[cfg(target_os = "macos")]
fn install_launchd(exe: &PathBuf, paths: &AppPaths) -> Result<()> {
    let plist_path = launch_agent_path();
    if let Some(parent) = plist_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let log = paths.log_file();
    let home = dirs_home();
    let mut env_entries = format!(
        "    <key>HOME</key>\n    <string>{}</string>\n    <key>PATH</key>\n    <string>{}</string>\n",
        xml_escape(&home.display().to_string()),
        xml_escape(&daemon_path_env(exe)),
    );
    if let Ok(h) = std::env::var("CLIPSYNC_HOME") {
        env_entries.push_str(&format!(
            "    <key>CLIPSYNC_HOME</key>\n    <string>{}</string>\n",
            xml_escape(&h)
        ));
    }
    if let Ok(ca) = std::env::var("CLIPSYNC_CA_FILE") {
        env_entries.push_str(&format!(
            "    <key>CLIPSYNC_CA_FILE</key>\n    <string>{}</string>\n",
            xml_escape(&ca)
        ));
    }
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.clipsync.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>daemon</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>Crashed</key>
    <true/>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{}</string>
  <key>StandardErrorPath</key>
  <string>{}</string>
  <key>EnvironmentVariables</key>
  <dict>
{env_entries}  </dict>
</dict>
</plist>
"#,
        xml_escape(&exe.display().to_string()),
        xml_escape(&log.display().to_string()),
        xml_escape(&log.display().to_string()),
    );
    std::fs::write(&plist_path, plist)?;
    let label = launch_label();
    let domain = gui_domain();
    let plist_file = plist_path.display().to_string();
    // Do not `unload -w`: that disables the agent so it will not start at next login.
    launchctl_quiet(&["bootout", &label]);
    launchctl_quiet(&["enable", &label]);
    let loaded = launchctl_quiet(&["bootstrap", &domain, &plist_file])
        || launchctl_quiet(&["load", "-w", &plist_file]);
    if loaded {
        launchctl_quiet(&["kickstart", "-k", &label]);
    } else {
        spawn_detached(exe, paths)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn gui_domain() -> String {
    format!("gui/{}", user_id())
}

#[cfg(target_os = "macos")]
fn launch_label() -> String {
    format!("{}/dev.clipsync.daemon", gui_domain())
}

#[cfg(target_os = "macos")]
fn user_id() -> u32 {
    extern "C" {
        fn getuid() -> u32;
    }
    unsafe { getuid() }
}

/// Run launchctl with stdio discarded. Missing/unloaded agents are not errors.
#[cfg(target_os = "macos")]
fn launchctl_quiet(args: &[&str]) -> bool {
    Command::new("launchctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn systemd_unit_path() -> Result<PathBuf> {
    let dir = dirs_home().join(".config/systemd/user");
    Ok(dir.join("clipsync.service"))
}

#[cfg(target_os = "linux")]
fn install_systemd(exe: &PathBuf, paths: &AppPaths) -> Result<()> {
    let unit_path = systemd_unit_path()?;
    if let Some(parent) = unit_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let home = dirs_home();
    let mut env = systemd_env_line("HOME", &home.display().to_string())
        + &systemd_env_line("PATH", &daemon_path_env(exe));
    if let Ok(h) = std::env::var("CLIPSYNC_HOME") {
        env.push_str(&systemd_env_line("CLIPSYNC_HOME", &h));
    }
    if let Ok(ca) = std::env::var("CLIPSYNC_CA_FILE") {
        env.push_str(&systemd_env_line("CLIPSYNC_CA_FILE", &ca));
    }
    for key in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                env.push_str(&systemd_env_line(key, &v));
            }
        }
    }
    let unit = format!(
        "[Unit]\nDescription=ClipSync clipboard daemon\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={} daemon run\nRestart=always\nRestartSec=3\n{env}\n[Install]\nWantedBy=default.target\n",
        exe.display(),
    );
    std::fs::write(&unit_path, unit)?;
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    let status = Command::new("systemctl")
        .args(["--user", "enable", "--now", "clipsync.service"])
        .status()?;
    if !status.success() {
        spawn_detached(exe, paths)?;
    }
    write_xdg_autostart(exe)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn xdg_autostart_path() -> PathBuf {
    dirs_home().join(".config/autostart/clipsync.desktop")
}

#[cfg(target_os = "linux")]
fn write_xdg_autostart(exe: &Path) -> Result<()> {
    let path = xdg_autostart_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let desktop = format!(
        "[Desktop Entry]\nType=Application\nName=ClipSync\nComment=Encrypted clipboard sync daemon\nExec=\"{}\" daemon run\nTerminal=false\nX-GNOME-Autostart-enabled=true\nHidden=false\n",
        exe.display()
    );
    std::fs::write(path, desktop)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemd_env_line(key: &str, value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("Environment=\"{key}={escaped}\"\n")
}

#[cfg(target_os = "windows")]
fn windows_startup_dir() -> PathBuf {
    dirs_home().join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")
}

#[cfg(target_os = "windows")]
fn windows_startup_vbs() -> PathBuf {
    windows_startup_dir().join("ClipSync.vbs")
}

#[cfg(target_os = "windows")]
fn windows_startup_cmd() -> PathBuf {
    dirs_home().join("AppData/Roaming/ClipSync/clipsync-daemon.cmd")
}

#[cfg(target_os = "windows")]
fn install_windows(exe: &PathBuf, paths: &AppPaths) -> Result<()> {
    let cmd_path = windows_startup_cmd();
    if let Some(parent) = cmd_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut bat = String::from("@echo off\r\n");
    if let Ok(h) = std::env::var("CLIPSYNC_HOME") {
        bat.push_str(&format!("set CLIPSYNC_HOME={h}\r\n"));
    }
    if let Ok(ca) = std::env::var("CLIPSYNC_CA_FILE") {
        bat.push_str(&format!("set CLIPSYNC_CA_FILE={ca}\r\n"));
    }
    bat.push_str(&format!("\"{}\" daemon run\r\n", exe.display()));
    std::fs::write(&cmd_path, bat)?;

    let startup = windows_startup_dir();
    std::fs::create_dir_all(&startup)?;
    let vbs = format!(
        "Set sh = CreateObject(\"WScript.Shell\")\r\nsh.Run \"\"\"{}\"\"\", 0, False\r\n",
        cmd_path.display().to_string().replace('"', "\"\"")
    );
    std::fs::write(windows_startup_vbs(), vbs)?;
    spawn_detached(exe, paths)?;
    Ok(())
}

fn spawn_detached(exe: &PathBuf, _paths: &AppPaths) -> Result<()> {
    let mut cmd = Command::new(exe);
    cmd.args(["daemon", "run"]);
    if let Ok(home) = std::env::var("CLIPSYNC_HOME") {
        cmd.env("CLIPSYNC_HOME", home);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc_setsid();
                Ok(())
            });
        }
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    crate::spawn_isolated(&mut cmd)?;
    Ok(())
}

#[cfg(unix)]
fn libc_setsid() {
    extern "C" {
        fn setsid() -> i32;
    }
    unsafe {
        let _ = setsid();
    }
}

fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Prefer the Homebrew prefix shim over a versioned Cellar path so upgrades
/// and reboots keep working.
fn stable_daemon_exe(current: &Path) -> PathBuf {
    let s = current.to_string_lossy();
    let normalized = s.replace('\\', "/");
    if let Some(i) = normalized.find("/Cellar/clipsync/") {
        let prefix = Path::new(&s[..i]);
        let linked = prefix.join("bin").join("clipsync");
        if linked.exists() {
            return linked;
        }
        let exe = prefix.join("bin").join("clipsync.exe");
        if exe.exists() {
            return exe;
        }
    }
    current.to_path_buf()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn daemon_path_env(exe: &Path) -> String {
    let mut parts = Vec::new();
    if let Some(dir) = exe.parent() {
        parts.push(dir.display().to_string());
    }
    parts.extend(
        [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ]
        .iter()
        .map(|s| (*s).to_string()),
    );
    parts.join(":")
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn stable_exe_rewrites_cellar_when_prefix_bin_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix = tmp.path();
        let cellar = prefix.join("Cellar/clipsync/0.1.8/bin");
        fs::create_dir_all(&cellar).unwrap();
        let versioned = cellar.join("clipsync");
        fs::write(&versioned, b"").unwrap();
        let linked_dir = prefix.join("bin");
        fs::create_dir_all(&linked_dir).unwrap();
        let linked = linked_dir.join("clipsync");
        fs::write(&linked, b"").unwrap();
        assert_eq!(stable_daemon_exe(&versioned), linked);
    }

    #[test]
    fn stable_exe_keeps_non_cellar_path() {
        let p = PathBuf::from("/usr/local/bin/clipsync");
        assert_eq!(stable_daemon_exe(&p), p);
    }

    #[test]
    fn stable_exe_keeps_unlinked_cellar_and_accepts_a_windows_prefix_shim() {
        let root = tempfile::tempdir().unwrap();
        let versioned = root.path().join("Cellar/clipsync/0.1.17/bin/clipsync");
        assert_eq!(stable_daemon_exe(&versioned), versioned);
        let shim = root.path().join("bin/clipsync.exe");
        fs::create_dir_all(shim.parent().unwrap()).unwrap();
        fs::write(&shim, b"").unwrap();
        assert_eq!(stable_daemon_exe(&versioned), shim);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn failed_service_managers_fall_back_to_a_real_isolated_process_or_report_spawn_failure() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};
        const CHILD: &str = "CLIPSYNC_TEST_SERVICE_FALLBACK";
        if let Ok(case) = std::env::var(CHILD) {
            verify_service_fallback_child(&case);
            return;
        }
        for case in [
            "present",
            "optional-absent",
            "home-fallback",
            "missing-manager",
            "spawn-failed",
            "bad-parent",
        ] {
            let root = tempfile::tempdir().unwrap();
            let tools = root.path().join("tools");
            fs::create_dir(&tools).unwrap();
            if case != "missing-manager" {
                for name in ["systemctl", "launchctl"] {
                    let path = tools.join(name);
                    fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
            let daemon = root.path().join("daemon");
            fs::write(&daemon, "#!/bin/sh\nprintf '%s\\n%s' \"$*\" \"$CLIPSYNC_HOME\" > \"$CLIPSYNC_TEST_FIXTURE_ROOT/spawned.tmp\"\n/bin/mv \"$CLIPSYNC_TEST_FIXTURE_ROOT/spawned.tmp\" \"$CLIPSYNC_TEST_FIXTURE_ROOT/spawned\"\n").unwrap();
            fs::set_permissions(daemon, fs::Permissions::from_mode(0o700)).unwrap();
            let home = root.path().join("home");
            fs::create_dir(&home).unwrap();
            if case == "bad-parent" {
                #[cfg(target_os = "macos")]
                fs::write(home.join("Library"), b"preserve home file").unwrap();
                #[cfg(target_os = "linux")]
                fs::write(home.join(".config"), b"preserve home file").unwrap();
            }
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", "service::tests::failed_service_managers_fall_back_to_a_real_isolated_process_or_report_spawn_failure", "--nocapture"])
                .env(CHILD, case).env("CLIPSYNC_TEST_FIXTURE_ROOT", root.path()).env("PATH", &tools).env("HOME", &home)
                .env_remove("USERPROFILE").env_remove("CLIPSYNC_HOME").env_remove("CLIPSYNC_CA_FILE")
                .current_dir(root.path()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            if case == "present" {
                command
                    .env("CLIPSYNC_HOME", root.path().join("app-home"))
                    .env("CLIPSYNC_CA_FILE", root.path().join("root.pem"));
            }
            if case == "home-fallback" {
                command.env_remove("HOME");
            }
            let mut child = command.spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if Instant::now() > deadline {
                    child.kill().unwrap();
                    let _ = child.wait();
                    panic!("service fallback worker exceeded its deadline: {case}");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{case}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn verify_service_fallback_child(case: &str) {
        use std::time::{Duration, Instant};

        let root = PathBuf::from(std::env::var_os("CLIPSYNC_TEST_FIXTURE_ROOT").unwrap());
        let paths = AppPaths::from_root(root.join("app"));
        paths.ensure().unwrap();
        let executable = root.join(if case == "spawn-failed" {
            "missing-daemon"
        } else {
            "daemon"
        });
        #[cfg(target_os = "macos")]
        let result = install_launchd(&executable, &paths);
        #[cfg(target_os = "linux")]
        let result = install_systemd(&executable, &paths);
        if case == "spawn-failed"
            || case == "bad-parent"
            || cfg!(target_os = "linux") && case == "missing-manager"
        {
            assert!(result.is_err());
            assert!(!root.join("spawned").exists());
            return;
        }
        result.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !root.join("spawned").exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let arguments = fs::read_to_string(root.join("spawned")).unwrap();
        assert!(arguments.starts_with("daemon run\n"), "{arguments}");
        if case == "present" {
            assert!(arguments.contains("app-home"));
        }
        assert!(is_service_installed());
        stop_and_uninstall().unwrap();
        assert!(!is_service_installed());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn platform_systemd_env_quotes_session_bus() {
        let line = systemd_env_line("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1/bus");
        assert_eq!(
            line,
            "Environment=\"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1/bus\"\n"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn platform_launch_label_is_gui_domain() {
        let label = launch_label();
        assert!(label.starts_with("gui/"), "{label}");
        assert!(label.ends_with("/dev.clipsync.daemon"), "{label}");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn platform_windows_startup_paths_live_in_user_profile() {
        let vbs = windows_startup_vbs();
        let cmd = windows_startup_cmd();
        let rendered = format!("{}", vbs.display());
        assert!(
            rendered.contains("Start Menu") && rendered.ends_with("ClipSync.vbs"),
            "{rendered}"
        );
        assert!(
            format!("{}", cmd.display()).ends_with("clipsync-daemon.cmd"),
            "{}",
            cmd.display()
        );
    }
}
