// Copyright the ClipSync contributors.
// SPDX-License-Identifier: MIT
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]
mod cli;
mod duration;
mod output;
mod pairing_bg;
mod sas_prompt;

use std::io::{self, Write};

use clap::Parser;
use tracing_subscriber::EnvFilter;

use clipsync_core::{
    run_daemon, sanitize_untrusted, shown_identifier, App, CoreError, MAX_PEER_NAME_COLUMNS,
};
use clipsync_daemon::{install_and_start, restart_service, stop_and_uninstall};
use clipsync_storage::LocalStore;

use crate::cli::{Cli, Commands, ConfigCmd, DaemonCmd, RoomCmd, SyncCmd};
use crate::output::{emit, emit_err};
use crate::sas_prompt::{answer_background, background_confirmer, terminal_confirmer, SasMode};

/// Status the detached pairing worker writes to the log once the offer is live.
/// It deliberately omits the pairing code, room and expiry: the log is long-lived.
const BACKGROUND_WAITING_STATUS: &str = "background pairing: waiting for the other device to join";
/// Status the detached pairing worker writes to the log after a successful join.
const BACKGROUND_PAIRED_STATUS: &str = "background pairing: paired";

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing(cli.json);
    let code = match run(cli).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            e.exit_code()
        }
    };
    std::process::exit(code);
}

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.compact().try_init();
    }
}

async fn run(cli: Cli) -> Result<(), CoreError> {
    if let Commands::Room(RoomCmd::Create {
        background_worker: true,
        ..
    }) = &cli.command
    {
        #[cfg(unix)]
        pairing_bg::ignore_sighup();
    }
    match cli.command {
        Commands::Init { relay_url } => {
            let app = App::open()?;
            let id = app.init(relay_url)?;
            emit(
                cli.json,
                serde_json::json!({
                    "device_id": id.device_id,
                    "fingerprint": id.fingerprint(),
                }),
            );
            if !cli.json {
                println!("initialized device {}", id.device_id);
                println!("fingerprint {}", id.fingerprint());
            }
            Ok(())
        }
        Commands::Room(command) => run_room(command, cli.json, cli.yes, cli.non_interactive).await,
        Commands::Push { r#type, file } => {
            let summary = App::open()?.push(r#type.as_deref(), &file, true).await?;
            emit(
                cli.json,
                serde_json::json!({"ok": true, "summary": summary}),
            );
            if !cli.json {
                println!("{summary}");
            }
            Ok(())
        }
        Commands::Pull { copy, wait, output } => {
            let result = App::open()?.pull(copy, wait, output).await?;
            emit(
                cli.json,
                serde_json::json!({"kind": result.kind, "summary": result.summary}),
            );
            if !cli.json {
                if let Some(text) = result.text {
                    print!("{text}");
                    if !text.ends_with('\n') {
                        println!();
                    }
                } else {
                    println!("{}", result.summary);
                }
            }
            Ok(())
        }
        Commands::Watch { direction } => {
            std::env::set_var("CLIPSYNC_NO_DAEMON", "1");
            clipsync_core::run_daemon_with_direction(None, direction).await
        }
        Commands::Sync(SyncCmd::Pause) => {
            App::open()?.pause().await?;
            emit(cli.json, serde_json::json!({"paused": true}));
            Ok(())
        }
        Commands::Sync(SyncCmd::Resume) => {
            App::open()?.resume().await?;
            emit(cli.json, serde_json::json!({"paused": false}));
            Ok(())
        }
        Commands::Daemon(DaemonCmd::Start) => {
            let app = App::open()?;
            let _ = app.identity()?;
            install_and_start(&app.store.paths)?;
            emit(cli.json, serde_json::json!({"daemon": "started"}));
            Ok(())
        }
        Commands::Daemon(DaemonCmd::Stop) => {
            stop_and_uninstall()?;
            emit(cli.json, serde_json::json!({"daemon": "stopped"}));
            Ok(())
        }
        Commands::Daemon(DaemonCmd::Restart) => {
            let app = App::open()?;
            let _ = app.identity()?;
            restart_service(&app.store.paths)?;
            emit(cli.json, serde_json::json!({"daemon": "restarted"}));
            Ok(())
        }
        Commands::Daemon(DaemonCmd::Run) => run_daemon(None).await,
        Commands::Status => {
            let v = App::open()?.status().await?;
            emit(cli.json, v.clone());
            if !cli.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            Ok(())
        }
        Commands::Devices => {
            let devices = App::open()?.devices()?;
            emit(cli.json, serde_json::to_value(&devices)?);
            if !cli.json {
                for d in devices {
                    // Every field is chosen by the peer; keep them inert.
                    println!(
                        "{}  {}  {}  {}",
                        shown_identifier(d.device_id.as_str()),
                        sanitize_untrusted(&d.device_name, MAX_PEER_NAME_COLUMNS),
                        sanitize_untrusted(&d.os, MAX_PEER_NAME_COLUMNS),
                        shown_identifier(&d.fingerprint)
                    );
                }
            }
            Ok(())
        }
        Commands::Config(ConfigCmd::Get { key }) => {
            let v = App::open()?.config_get(key.as_deref())?;
            emit(cli.json, v.clone());
            if !cli.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            Ok(())
        }
        Commands::Config(ConfigCmd::Set { key, value }) => {
            App::open()?.config_set(&key, &value)?;
            emit(
                cli.json,
                serde_json::json!({"ok": true, "key": key, "value": value}),
            );
            Ok(())
        }
        Commands::Doctor => {
            let v = App::open()?.doctor().await?;
            emit(cli.json, v.clone());
            if !cli.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            Ok(())
        }
        Commands::Logs { follow } => show_logs(follow, cli.json).await,
    }
}

async fn show_logs(follow: bool, json: bool) -> Result<(), CoreError> {
    let store = LocalStore::open()?;
    let path = store.paths.log_file();
    if follow {
        let status = tokio::process::Command::new("tail")
            .args(["-n", "100", "-f"])
            .arg(&path)
            .status()
            .await?;
        if !status.success() {
            return Err(CoreError::Message(format!(
                "tail exited unsuccessfully: {status}"
            )));
        }
    } else if path.exists() {
        print!("{}", tokio::fs::read_to_string(path).await?);
    } else {
        emit_err(json, "no logs yet");
    }
    Ok(())
}

async fn run_room(
    command: RoomCmd,
    json: bool,
    global_yes: bool,
    non_interactive: bool,
) -> Result<(), CoreError> {
    match command {
        RoomCmd::Create {
            ttl,
            no_auto_sync,
            foreground,
            background: _,
            background_worker,
            insecure_skip_sas,
            accept_reduced_protection,
        } => {
            create_room(
                ttl,
                no_auto_sync,
                foreground,
                background_worker,
                SasMode {
                    json,
                    non_interactive,
                    skip: insecure_skip_sas,
                    accept_reduced: accept_reduced_protection,
                },
            )
            .await
        }
        RoomCmd::Join {
            code,
            no_auto_sync,
            insecure_skip_sas,
            accept_reduced_protection,
        } => {
            let app = App::open()?;
            let confirm = terminal_confirmer(SasMode {
                json,
                non_interactive,
                skip: insecure_skip_sas,
                accept_reduced: accept_reduced_protection,
            });
            let room = app.room_join(&code, no_auto_sync, confirm).await?;
            emit(
                json,
                serde_json::json!({"room_id": room.room_id, "role": room.role}),
            );
            if !json {
                println!("joined room {}", shown_identifier(room.room_id.as_str()));
            }
            Ok(())
        }
        RoomCmd::Confirm {
            code,
            accept_reduced_protection,
        } => {
            let app = App::open()?;
            let mode = SasMode {
                json,
                non_interactive,
                skip: false,
                accept_reduced: accept_reduced_protection,
            };
            answer_background(&app, code.as_deref(), false, mode).await
        }
        RoomCmd::Reject => {
            let app = App::open()?;
            let mode = SasMode {
                json,
                non_interactive,
                skip: false,
                accept_reduced: false,
            };
            answer_background(&app, None, true, mode).await
        }
        RoomCmd::Leave { yes } => {
            if !yes && !global_yes && !non_interactive {
                eprintln!("pass --yes to leave the current room");
                return Err(CoreError::Message("confirmation required".into()));
            }
            App::open()?.room_leave()?;
            emit(json, serde_json::json!({"ok": true}));
            Ok(())
        }
        RoomCmd::List => {
            let rooms = App::open()?.room_list()?;
            emit(json, serde_json::to_value(&rooms)?);
            if !json {
                for r in rooms {
                    println!(
                        "{}  epoch {}  {:?}  {}",
                        shown_identifier(r.room_id.as_str()),
                        r.epoch,
                        r.role,
                        if r.hybrid_pairing {
                            "SPAKE2 + ML-KEM-768"
                        } else {
                            "legacy SPAKE2"
                        }
                    );
                }
            }
            Ok(())
        }
    }
}

async fn create_room(
    ttl: Option<String>,
    no_auto_sync: bool,
    foreground: bool,
    background_worker: bool,
    mode: SasMode,
) -> Result<(), CoreError> {
    let json = mode.json;
    let insecure_skip_sas = mode.skip;
    let app = App::open()?;
    let _ = app.identity()?;
    let ttl_raw = ttl.clone();
    let dur = ttl
        .map(|s| duration::parse_duration(&s))
        .transpose()
        .map_err(|e| CoreError::Message(e.to_string()))?;
    if !foreground && !background_worker {
        return pairing_bg::spawn_background_create(
            &app,
            ttl_raw.as_deref(),
            no_auto_sync,
            insecure_skip_sas,
            json,
        )
        .await;
    }
    let confirm = if background_worker {
        background_confirmer(app.store.clone(), insecure_skip_sas)
    } else {
        terminal_confirmer(mode)
    };
    let offer = app
        .room_create(
            dur,
            no_auto_sync,
            json,
            |offer| {
                if background_worker {
                    // This stdout is the shared log file. The foreground
                    // parent shows the code from pairing.json; never
                    // persist it here.
                    println!("{BACKGROUND_WAITING_STATUS}");
                } else if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "event": "pairing_code",
                            "pairing_code": offer.pairing_code,
                            "room_id": offer.room_id,
                            "expires_at": offer.expires_at,
                        })
                    );
                } else {
                    println!("pairing code: {}", shown_identifier(&offer.pairing_code));
                    println!("room: {}", shown_identifier(offer.room_id.as_str()));
                    println!("expires: {}", offer.expires_at);
                    println!("waiting for the other device to join…");
                }
                let _ = io::stdout().flush();
            },
            confirm,
        )
        .await?;
    if background_worker {
        println!("{BACKGROUND_PAIRED_STATUS}");
        return Ok(());
    }
    emit(
        json,
        serde_json::json!({
            "ok": true,
            "pairing_code": offer.pairing_code,
            "room_id": offer.room_id,
        }),
    );
    if !json {
        println!("paired");
    }
    Ok(())
}
