// Copyright the ClipSync contributors.
// SPDX-License-Identifier: MIT
use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// ClipSync — end-to-end encrypted clipboard sync
#[derive(Debug, Parser)]
#[command(name = "clipsync", version, about, propagate_version = true)]
pub struct Cli {
    /// Emit machine-readable JSON
    #[arg(long, global = true)]
    pub json: bool,
    /// Confirm destructive actions
    #[arg(long, global = true)]
    pub yes: bool,
    /// Never prompt
    #[arg(long, global = true)]
    pub non_interactive: bool,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Create local device identity (also runs automatically on first use)
    Init {
        #[arg(long)]
        relay_url: Option<String>,
    },
    /// Manage pairing rooms
    #[command(subcommand)]
    Room(RoomCmd),
    /// Send stdin, clipboard, or files
    Push {
        #[arg(long, value_parser = ["auto", "text", "image", "files"])]
        r#type: Option<String>,
        #[arg(long)]
        file: Vec<PathBuf>,
    },
    /// Receive the latest item
    Pull {
        #[arg(long)]
        copy: bool,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run clipboard sync in the foreground
    Watch {
        /// Override sync.direction for this run (both, send-only, receive-only)
        #[arg(long)]
        direction: Option<clipsync_protocol::SyncDirection>,
    },
    #[command(subcommand)]
    Sync(SyncCmd),
    #[command(subcommand)]
    Daemon(DaemonCmd),
    /// Connection, room, and daemon status
    Status,
    /// Paired devices
    Devices,
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Inspect adapters, relay, and crypto
    Doctor,
    /// Show daemon logs
    Logs {
        #[arg(long)]
        follow: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RoomCmd {
    /// Create a pairing room and print a 6-digit join code (waits in the background;
    /// confirm the verification code with `clipsync room confirm`)
    Create {
        /// Room default TTL (e.g. 2m). Pairing codes always expire after 120 seconds
        #[arg(long)]
        ttl: Option<String>,
        /// Do not start the sync daemon after pairing
        #[arg(long)]
        no_auto_sync: bool,
        /// Wait in this terminal until the other device joins
        #[arg(long, visible_alias = "wait", conflicts_with = "background")]
        foreground: bool,
        /// Kept for compatibility; background wait is the default
        #[arg(short = 'b', long, visible_alias = "detach", hide = true)]
        background: bool,
        /// Internal worker used by background room create
        #[arg(long, hide = true)]
        background_worker: bool,
        /// Pair without comparing the verification code. This removes the
        /// protection against a malicious relay or a guessed pairing code;
        /// use it only for scripted setups on a network and relay you trust.
        #[arg(long)]
        insecure_skip_sas: bool,
        /// Accept a matching verification code when this device shows
        /// `protection: REDUCED` (no commitment round) and the answer does
        /// not come from a person at a terminal that just showed that line.
        /// A malicious relay can then search for matching codes; use it only
        /// with a relay you trust. `pairing.require_commitment` still refuses.
        /// Background mode answers with `room confirm`, so pass it there.
        #[arg(long, requires = "foreground")]
        accept_reduced_protection: bool,
    },
    /// Join with a 6-digit code, then confirm the verification code both devices show
    Join {
        code: String,
        #[arg(long)]
        no_auto_sync: bool,
        /// Pair without comparing the verification code. This removes the
        /// protection against a malicious relay or a guessed pairing code;
        /// use it only for scripted setups on a network and relay you trust.
        #[arg(long)]
        insecure_skip_sas: bool,
        /// Accept a matching verification code when this device shows
        /// `protection: REDUCED` (no commitment round) and the answer does
        /// not come from a person at a terminal that just showed that line.
        /// A malicious relay can then search for matching codes; use it only
        /// with a relay you trust. `pairing.require_commitment` still refuses.
        #[arg(long)]
        accept_reduced_protection: bool,
    },
    /// Confirm the verification code of a background `room create`
    Confirm {
        /// The 6 digits shown on the other device, checked against this
        /// device's code ("yes" is not accepted here). Omit it to see this
        /// device's code and answer at a prompt.
        code: Option<String>,
        /// Accept a matching verification code when this device shows
        /// `protection: REDUCED` (no commitment round) and the answer does
        /// not come from a person at a terminal that just showed that line.
        /// A malicious relay can then search for matching codes; use it only
        /// with a relay you trust. `pairing.require_commitment` still refuses.
        #[arg(long)]
        accept_reduced_protection: bool,
    },
    /// Reject a background `room create` whose verification code does not match
    Reject,
    Leave {
        #[arg(long)]
        yes: bool,
    },
    List,
}

#[derive(Debug, Subcommand)]
pub enum SyncCmd {
    Pause,
    Resume,
}

#[derive(Debug, Subcommand)]
pub enum DaemonCmd {
    Start,
    Stop,
    Restart,
    /// Internal: run the daemon in the foreground
    Run,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    Get { key: Option<String> },
    Set { key: String, value: String },
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn watch_keeps_the_saved_direction_unless_overridden() {
        use clipsync_protocol::SyncDirection;
        for (value, expected) in [
            (None, None),
            (Some("both"), Some(SyncDirection::Both)),
            (Some("send-only"), Some(SyncDirection::SendOnly)),
            (Some("receive_only"), Some(SyncDirection::ReceiveOnly)),
        ] {
            let mut args = vec!["clipsync", "watch"];
            if let Some(value) = value {
                args.extend(["--direction", value]);
            }
            let Commands::Watch { direction } = Cli::try_parse_from(args).unwrap().command else {
                unreachable!()
            };
            assert_eq!(direction, expected);
        }
    }

    #[test]
    fn watch_rejects_unknown_directions_before_starting_sync() {
        let error =
            Cli::try_parse_from(["clipsync", "watch", "--direction", "recieve-only"]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }
}
