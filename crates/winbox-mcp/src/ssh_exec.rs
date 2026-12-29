use russh::client::AuthResult;
use russh::{ChannelMsg, Disconnect};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{timeout, Instant};

pub struct SshResult {
    pub exit_status: u32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct SshError {
    pub kind: &'static str,
    pub message: String,
}

struct Handler;

impl russh::client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // RouterOS devices commonly use self-signed host keys in ISP environments.
        // Host-key pinning is documented as a hardening option.
        Ok(true)
    }
}

const MAX_CAPTURE_BYTES: usize = 512 * 1024;

pub async fn run_command(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    command: &str,
    total_timeout: Duration,
) -> std::result::Result<SshResult, SshError> {
    let cfg = Arc::new(russh::client::Config::default());
    let connect_res = timeout(
        total_timeout.min(Duration::from_secs(12)),
        russh::client::connect(cfg, (host, port), Handler),
    )
    .await;
    let mut session = match connect_res {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            return Err(SshError {
                kind: "connection",
                message: format!("SSH connection to {host}:{port} failed: {e}"),
            })
        }
        Err(_) => {
            return Err(SshError {
                kind: "timeout",
                message: format!("SSH connect to {host}:{port} timed out; verify SSH service is enabled"),
            })
        }
    };

    match timeout(total_timeout.min(Duration::from_secs(10)), session.authenticate_password(username.to_string(), password.to_string())).await {
        Ok(Ok(AuthResult::Success)) => {}
        Ok(Ok(AuthResult::Failure { .. })) => {
            let _ = session.disconnect(Disconnect::ByApplication, "auth failed", "en").await;
            return Err(SshError {
                kind: "authentication",
                message: format!("SSH password authentication rejected for user '{username}' (check credentials or SSH password-auth policy)"),
            });
        }
        Ok(Err(e)) => {
            return Err(SshError {
                kind: "permission",
                message: format!("SSH authentication error for '{username}': {e}"),
            })
        }
        Err(_) => {
            return Err(SshError {
                kind: "timeout",
                message: "SSH authentication timed out".into(),
            })
        }
    };

    let mut channel = timeout(Duration::from_secs(8), session.channel_open_session())
        .await
        .map_err(|_| SshError { kind: "timeout", message: "opening SSH session channel timed out".into() })?
        .map_err(|e| SshError { kind: "connection", message: format!("SSH channel open failed: {e}") })?;

    channel
        .exec(true, command.as_bytes().to_vec())
        .await
        .map_err(|e| SshError { kind: "permission", message: format!("SSH exec request failed: {e}") })?;

    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let mut exit_status: Option<u32> = None;
    let mut truncated = false;
    let deadline = Instant::now() + total_timeout;
    let mut timed_out = false;

    loop {
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            let _ = channel.close().await;
            break;
        }
        match timeout(deadline - now, channel.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                if stdout.len() < MAX_CAPTURE_BYTES {
                    let room = MAX_CAPTURE_BYTES - stdout.len();
                    let take = data.len().min(room);
                    stdout.extend_from_slice(&data[..take]);
                    if take < data.len() {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                if stderr.len() < MAX_CAPTURE_BYTES {
                    let room = MAX_CAPTURE_BYTES - stderr.len();
                    stderr.extend_from_slice(&data[..data.len().min(room)]);
                }
                if stderr.len() >= MAX_CAPTURE_BYTES {
                    truncated = true;
                }
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status: code })) => {
                exit_status = Some(code);
            }
            Ok(Some(ChannelMsg::Eof)) => {
                if exit_status.is_some() {
                    let _ = channel.close().await;
                    break;
                }
            }
            Ok(Some(ChannelMsg::Close)) | Ok(None) => break,
            Ok(Some(_)) => {}
            Err(_) => {
                timed_out = true;
                let _ = channel.close().await;
                break;
            }
        }
    }

    let _ = session.disconnect(Disconnect::ByApplication, "winbox-mcp done", "en").await;

    Ok(SshResult {
        exit_status: exit_status.unwrap_or(if timed_out { 124 } else { 0 }),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        timed_out,
        truncated,
    })
}
