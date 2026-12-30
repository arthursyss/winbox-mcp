use crate::router::RouterManager;
use russh::client::AuthResult;
use russh::{ChannelMsg, Disconnect};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

const MAX_QUEUED_INPUT: usize = 256 * 1024;
const MAX_PENDING_ESCAPE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TermKind {
    Shell,
    LiveLog,
}

#[derive(Clone, Debug)]
pub enum TermEvent {
    Output {
        profile: String,
        kind: TermKind,
        text: String,
    },
    Status {
        profile: String,
        kind: TermKind,
        connected: bool,
        message: String,
    },
    Closed {
        profile: String,
        kind: TermKind,
        reason: String,
    },
}

#[derive(Default)]
pub struct StreamCleaner {
    pending: Vec<u8>,
}

impl StreamCleaner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, input: &str) -> String {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(input.as_bytes());
        let mut out = String::with_capacity(input.len());
        let mut i = 0;
        while i < buf.len() {
            let b = buf[i];
            if b == 0x1b {
                if i + 1 >= buf.len() {
                    self.save_pending(&buf[i..]);
                    break;
                }
                match buf[i + 1] {
                    b'[' => {
                        let mut j = i + 2;
                        while j < buf.len() && (0x20..=0x3f).contains(&buf[j]) {
                            j += 1;
                        }
                        if j >= buf.len() {
                            self.save_pending(&buf[i..]);
                            break;
                        }
                        if (0x40..=0x7e).contains(&buf[j]) {
                            i = j + 1;
                            continue;
                        }
                        i = j + 1;
                        continue;
                    }
                    b']' => {
                        let mut j = i + 2;
                        let mut closed = false;
                        while j < buf.len() {
                            if buf[j] == 0x07 {
                                j += 1;
                                closed = true;
                                break;
                            }
                            if buf[j] == 0x1b {
                                if j + 1 >= buf.len() {
                                    break;
                                }
                                if buf[j + 1] == b'\\' {
                                    j += 2;
                                    closed = true;
                                    break;
                                }
                            }
                            j += 1;
                        }
                        if !closed {
                            self.save_pending(&buf[i..]);
                            break;
                        }
                        i = j;
                        continue;
                    }
                    _ => {
                        let mut j = i + 1;
                        while j < buf.len() && (0x20..=0x2f).contains(&buf[j]) {
                            j += 1;
                        }
                        if j >= buf.len() {
                            self.save_pending(&buf[i..]);
                            break;
                        }
                        i = j + 1;
                        continue;
                    }
                }
            }
            if b == b'\r' {
                if i + 1 >= buf.len() {
                    self.save_pending(&buf[i..]);
                    break;
                }
                if buf[i + 1] == b'\n' {
                    out.push('\n');
                    i += 2;
                } else {
                    out.push('\n');
                    i += 1;
                }
                continue;
            }
            if b == 0x08 || b == 0x7f {
                out.pop();
                i += 1;
                continue;
            }
            if b == b'\n' || b == b'\t' {
                out.push(b as char);
                i += 1;
                continue;
            }
            if b < 0x20 || b == 0x7f {
                i += 1;
                continue;
            }
            let s = std::str::from_utf8(&buf[i..]).unwrap_or("");
            if let Some(ch) = s.chars().next() {
                if b < 0x80 {
                    out.push(ch);
                    i += 1;
                } else {
                    let len = ch.len_utf8().min(buf.len() - i);
                    if i + len <= buf.len() {
                        if let Ok(part) = std::str::from_utf8(&buf[i..i + len]) {
                            out.push_str(part);
                        }
                    }
                    i += len;
                }
            } else {
                break;
            }
        }
        out
    }

    pub fn flush_pending(&mut self) -> String {
        let pending = std::mem::take(&mut self.pending);
        if pending.is_empty() {
            return String::new();
        }
        String::from_utf8_lossy(&pending)
            .chars()
            .filter(|c| *c == '\n' || *c == '\t' || (!c.is_control() && *c != '\u{1b}'))
            .collect()
    }

    fn save_pending(&mut self, tail: &[u8]) {
        if tail.len() <= MAX_PENDING_ESCAPE {
            self.pending = tail.to_vec();
        }
    }
}

struct SessionEntry {
    id: u64,
    tx: mpsc::Sender<String>,
    cancel: watch::Sender<bool>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
}

struct Inner {
    runtime: tokio::runtime::Handle,
    next_id: AtomicU64,
    sessions: Mutex<HashMap<(String, TermKind), SessionEntry>>,
}

#[derive(Clone)]
pub struct TermSessionManager {
    inner: Arc<Inner>,
}

impl TermSessionManager {
    pub fn new(runtime_handle: tokio::runtime::Handle) -> Self {
        Self {
            inner: Arc::new(Inner {
                runtime: runtime_handle,
                next_id: AtomicU64::new(1),
                sessions: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn ensure_session(
        &self,
        manager: Arc<RouterManager>,
        profile: String,
        kind: TermKind,
        events: mpsc::UnboundedSender<TermEvent>,
    ) {
        let mut map = match self.inner.sessions.lock() {
            Ok(m) => m,
            Err(_) => return,
        };
        if let Some(entry) = map.get(&(profile.clone(), kind)) {
            if !entry.tx.is_closed() {
                return;
            }
        }
        self.spawn_locked(&mut map, manager, profile, kind, events);
    }

    pub fn send_input(
        &self,
        manager: Arc<RouterManager>,
        profile: String,
        kind: TermKind,
        data: String,
        events: mpsc::UnboundedSender<TermEvent>,
    ) -> Result<(), String> {
        let mut map = self
            .inner
            .sessions
            .lock()
            .map_err(|_| "session lock poisoned".to_string())?;
        let key = (profile.clone(), kind);
        let need_spawn = match map.get(&key) {
            Some(entry) if !entry.tx.is_closed() => false,
            Some(_) => {
                map.remove(&key);
                true
            }
            None => true,
        };
        if need_spawn {
            self.spawn_locked(&mut map, manager, profile, kind, events);
        }
        if let Some(entry) = map.get(&key) {
            let len = data.len();
            if len > MAX_QUEUED_INPUT
                || entry.queued_bytes.load(Ordering::Relaxed) + len > MAX_QUEUED_INPUT
            {
                return Err("terminal input queue is full".into());
            }
            entry
                .tx
                .try_send(data)
                .map_err(|_| "terminal session is not accepting input".to_string())?;
            entry.queued_bytes.fetch_add(len, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn close_session(&self, profile: &str, kind: TermKind) {
        if let Ok(mut map) = self.inner.sessions.lock() {
            if let Some(entry) = map.remove(&(profile.to_string(), kind)) {
                let _ = entry.cancel.send(true);
                drop(entry);
            }
        }
    }

    pub fn is_active(&self, profile: &str, kind: TermKind) -> bool {
        if let Ok(map) = self.inner.sessions.lock() {
            if let Some(entry) = map.get(&(profile.to_string(), kind)) {
                return !entry.tx.is_closed() && !*entry.cancel.borrow();
            }
        }
        false
    }

    fn spawn_locked(
        &self,
        map: &mut HashMap<(String, TermKind), SessionEntry>,
        manager: Arc<RouterManager>,
        profile: String,
        kind: TermKind,
        events: mpsc::UnboundedSender<TermEvent>,
    ) {
        let (tx, rx) = mpsc::channel::<String>(64);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let queued_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        map.insert(
            (profile.clone(), kind),
            SessionEntry {
                id,
                tx,
                cancel: cancel_tx,
                queued_bytes: queued_bytes.clone(),
            },
        );
        let inner = Arc::downgrade(&self.inner);
        self.inner.runtime.spawn(run_session(
            inner,
            id,
            manager,
            profile,
            kind,
            events,
            rx,
            cancel_rx,
            queued_bytes,
        ));
    }
}

struct Handler;

impl russh::client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn emit_status(
    events: &mpsc::UnboundedSender<TermEvent>,
    profile: &str,
    kind: TermKind,
    connected: bool,
    message: impl Into<String>,
) {
    let _ = events.send(TermEvent::Status {
        profile: profile.to_string(),
        kind,
        connected,
        message: message.into(),
    });
}

fn emit_closed(
    events: &mpsc::UnboundedSender<TermEvent>,
    profile: &str,
    kind: TermKind,
    reason: impl Into<String>,
) {
    let reason = reason.into();
    emit_status(events, profile, kind, false, reason.clone());
    let _ = events.send(TermEvent::Closed {
        profile: profile.to_string(),
        kind,
        reason,
    });
}

async fn run_session(
    inner: Weak<Inner>,
    id: u64,
    manager: Arc<RouterManager>,
    profile: String,
    kind: TermKind,
    events: mpsc::UnboundedSender<TermEvent>,
    mut input_rx: mpsc::Receiver<String>,
    mut cancel_rx: watch::Receiver<bool>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
) {
    let reason = match connect_and_run(
        &manager,
        &profile,
        kind,
        &events,
        &mut input_rx,
        &mut cancel_rx,
        &queued_bytes,
    )
    .await
    {
        Ok(msg) => msg,
        Err(e) => e,
    };

    if let Some(inner) = inner.upgrade() {
        if let Ok(mut map) = inner.sessions.lock() {
            if map.get(&(profile.clone(), kind)).map(|e| e.id) == Some(id) {
                map.remove(&(profile.clone(), kind));
            }
        }
    }
    emit_closed(&events, &profile, kind, reason);
}

async fn connect_and_run(
    manager: &Arc<RouterManager>,
    profile: &str,
    kind: TermKind,
    events: &mpsc::UnboundedSender<TermEvent>,
    input_rx: &mut mpsc::Receiver<String>,
    cancel_rx: &mut watch::Receiver<bool>,
    queued_bytes: &Arc<std::sync::atomic::AtomicUsize>,
) -> Result<String, String> {
    let (_, cfg) = manager
        .resolve_profile(Some(profile))
        .map_err(|e| format!("profile error: {}", e.message))?;
    if !cfg.shell_allowed() {
        return Err(format!(
            "Shell execution is disabled for profile '{profile}'"
        ));
    }
    let password = cfg.resolve_password()?;
    let host = cfg.effective_ssh_host();
    let port = cfg.effective_ssh_port();
    let user = cfg.effective_ssh_username();
    let ssh_cfg = Arc::new(russh::client::Config::default());

    let mut session = timeout(
        Duration::from_secs(12),
        russh::client::connect(ssh_cfg, (host.as_str(), port), Handler),
    )
    .await
    .map_err(|_| "SSH connect timed out".to_string())?
    .map_err(|e| format!("SSH connect failed: {e}"))?;

    match timeout(
        Duration::from_secs(10),
        session.authenticate_password(user.clone(), password),
    )
    .await
    {
        Ok(Ok(AuthResult::Success)) => {}
        Ok(Ok(AuthResult::Failure { .. })) => {
            let _ = session
                .disconnect(Disconnect::ByApplication, "auth failed", "en")
                .await;
            return Err(format!("SSH authentication rejected for user '{user}'"));
        }
        Ok(Err(e)) => return Err(format!("SSH auth error: {e}")),
        Err(_) => return Err("SSH auth timed out".into()),
    }

    if kind == TermKind::Shell {
        return run_shell_exec_pool(
            Arc::new(session),
            input_rx,
            cancel_rx,
            events,
            profile,
            queued_bytes,
        )
        .await;
    }

    let channel = timeout(Duration::from_secs(8), session.channel_open_session())
        .await
        .map_err(|_| "opening SSH channel timed out".to_string())?
        .map_err(|e| format!("opening SSH channel failed: {e}"))?;

    channel
        .exec(true, b"/log print follow".to_vec())
        .await
        .map_err(|e| format!("log follow exec failed: {e}"))?;
    emit_status(
        events,
        profile,
        kind,
        true,
        "Live log streaming (press Stop Live to halt)",
    );

    let (mut read_half, write_half) = channel.split();
    let mut cleaner = StreamCleaner::new();
    let close_reason = loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                break "Closed by user".to_string();
            }
            input = input_rx.recv() => {
                match input {
                    Some(data) => {
                        queued_bytes.fetch_sub(data.len(), Ordering::Relaxed);
                        if write_half.data_bytes(data.into_bytes()).await.is_err() {
                            break "SSH channel write failed".to_string();
                        }
                    }
                    None => break "Input channel closed".to_string(),
                }
            }
            msg = read_half.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let text = cleaner.push(&String::from_utf8_lossy(&data));
                        if !text.is_empty() {
                            let _ = events.send(TermEvent::Output {
                                profile: profile.to_string(),
                                kind,
                                text,
                            });
                        }
                    }
                    Some(ChannelMsg::Eof) => break "Remote closed channel (EOF)".to_string(),
                    Some(ChannelMsg::Close) | None => break "SSH channel closed".to_string(),
                    Some(_) => {}
                }
            }
        }
    };

    let tail = cleaner.flush_pending();
    if !tail.is_empty() {
        let _ = events.send(TermEvent::Output {
            profile: profile.to_string(),
            kind,
            text: tail,
        });
    }
    let _ = timeout(Duration::from_secs(2), write_half.close()).await;
    let _ = timeout(
        Duration::from_secs(3),
        session.disconnect(Disconnect::ByApplication, "terminal session closed", "en"),
    )
    .await;
    Ok(close_reason)
}

async fn run_shell_exec_pool(
    session: Arc<russh::client::Handle<Handler>>,
    input_rx: &mut mpsc::Receiver<String>,
    cancel_rx: &mut watch::Receiver<bool>,
    events: &mpsc::UnboundedSender<TermEvent>,
    profile: &str,
    queued_bytes: &Arc<std::sync::atomic::AtomicUsize>,
) -> Result<String, String> {
    let mut tasks = tokio::task::JoinSet::new();
    let (stop_tx, _stop_rx) = watch::channel(0u64);
    emit_status(
        events,
        profile,
        TermKind::Shell,
        true,
        "Terminal SSH persistente pronto (conexao reutilizada)",
    );

    let close_reason = loop {
        tokio::select! {
            _ = cancel_rx.changed() => break "Closed by user".to_string(),
            input = input_rx.recv() => {
                let Some(data) = input else { break "Input channel closed".to_string(); };
                queued_bytes.fetch_sub(data.len(), Ordering::Relaxed);
                if data.contains('\x03') {
                    let n = tasks.len();
                    let next_gen = *stop_tx.borrow() + 1;
                    let _ = stop_tx.send(next_gen);
                    let drain = async { while tasks.join_next().await.is_some() {} };
                    if timeout(Duration::from_millis(2000), drain).await.is_err() {
                        tasks.abort_all();
                        while tasks.try_join_next().is_some() {}
                    }
                    let msg = if n > 0 {
                        "\n[^C processo(s) interrompido(s) - terminal continua ativo]\n".to_string()
                    } else {
                        "\n[^C]\n".to_string()
                    };
                    let _ = events.send(TermEvent::Output {
                        profile: profile.to_string(),
                        kind: TermKind::Shell,
                        text: msg,
                    });
                    emit_status(events, profile, TermKind::Shell, true, "Conectado - Ctrl+C enviado, sessao ativa");
                    continue;
                }
                let cmd = data.trim().to_string();
                if cmd.is_empty() { continue; }
                while tasks.try_join_next().is_some() {}

                let channel_res = timeout(Duration::from_secs(8), session.channel_open_session()).await;
                let channel = match channel_res {
                    Ok(Ok(ch)) => ch,
                    Ok(Err(e)) => {
                        return Err(format!("SSH channel open failed (reconnect on next command): {e}"));
                    }
                    Err(_) => {
                        return Err("SSH channel open timed out (reconnect on next command)".into());
                    }
                };
                let channel = channel;
                if let Err(e) = channel.exec(true, cmd.clone().into_bytes()).await {
                    let _ = events.send(TermEvent::Output {
                        profile: profile.to_string(),
                        kind: TermKind::Shell,
                        text: format!("\n[erro ao executar comando: {e}]\n"),
                    });
                    continue;
                }

                let (mut read_half, write_half) = channel.split();
                let mut stop_rx_task = stop_tx.subscribe();
                let ev_tx = events.clone();
                let prof = profile.to_string();
                let _ = events.send(TermEvent::Output {
                    profile: profile.to_string(),
                    kind: TermKind::Shell,
                    text: format!("\n> {cmd}\n"),
                });
                emit_status(events, profile, TermKind::Shell, true, "Conectado - comando em execucao (streaming)");
                tasks.spawn(async move {
                    let mut cleaner = StreamCleaner::new();
                    loop {
                        tokio::select! {
                            _ = stop_rx_task.changed() => {
                                let _ = timeout(Duration::from_millis(1200), write_half.close()).await;
                                break;
                            }
                            msg = read_half.wait() => {
                                match msg {
                                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                                        let text = cleaner.push(&String::from_utf8_lossy(&data));
                                        if !text.is_empty() {
                                            let _ = ev_tx.send(TermEvent::Output {
                                                profile: prof.clone(),
                                                kind: TermKind::Shell,
                                                text,
                                            });
                                        }
                                    }
                                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                                    Some(_) => {}
                                }
                            }
                        }
                    }
                    let tail = cleaner.flush_pending();
                    if !tail.is_empty() {
                        let _ = ev_tx.send(TermEvent::Output {
                            profile: prof.clone(),
                            kind: TermKind::Shell,
                            text: tail,
                        });
                    }
                    let _ = timeout(Duration::from_secs(1), write_half.close()).await;
                    emit_status(&ev_tx, &prof, TermKind::Shell, true, "Conectado - pronto para proximo comando");
                });
            }
            res = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(join_err)) = res {
                    if !join_err.is_cancelled() {
                        let _ = join_err;
                    }
                }
            }
        }
    };

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = timeout(
        Duration::from_secs(3),
        session.disconnect(Disconnect::ByApplication, "terminal session closed", "en"),
    )
    .await;
    Ok(close_reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_colors_stripped() {
        let mut c = StreamCleaner::new();
        assert_eq!(c.push("\x1b[31mred\x1b[0m plain"), "red plain");
    }

    #[test]
    fn csi_split_across_pushes() {
        let mut c = StreamCleaner::new();
        assert_eq!(c.push("before\x1b["), "before");
        assert_eq!(c.push("38;5;42mAFTER"), "AFTER");
    }

    #[test]
    fn osc_terminated_by_bel_and_esc_backslash() {
        let mut c = StreamCleaner::new();
        assert_eq!(c.push("\x1b]0;window title\x07visible"), "visible");
        assert_eq!(c.push("\x1b]8;;http://example\x1b"), "");
        assert_eq!(c.push("\\link\x1b]8;;\x1b\\!"), "link!");
    }

    #[test]
    fn crlf_lone_cr_and_backspace() {
        let mut c = StreamCleaner::new();
        assert_eq!(c.push("one\r\ntwo\r"), "one\ntwo");
        assert_eq!(c.push("three"), "\nthree");
        assert_eq!(c.push("xy\x08Z"), "xZ");
        assert_eq!(c.push("ab\x7f"), "a");
        assert_eq!(c.push("a\tb\x00\x07"), "a\tb");
    }

    #[test]
    fn plain_text_preserved() {
        let mut c = StreamCleaner::new();
        let s = "name: CHR\n 0   running  ether1\n[admin@CHR] > ";
        assert_eq!(c.push(s), s);
    }

    #[test]
    fn pending_buffer_is_bounded() {
        let mut c = StreamCleaner::new();
        assert_eq!(c.push("\x1b]0;"), "");
        let junk = "a".repeat(600);
        let _ = c.push(&junk);
        assert!(c.pending.len() <= MAX_PENDING_ESCAPE);
        assert_eq!(c.push("\x07done"), "done");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn live_lab_chr_terminal_and_log() {
        let manager = Arc::new(crate::router::RouterManager::new(
            crate::config::default_config_path(),
        ));
        let terms = TermSessionManager::new(tokio::runtime::Handle::current());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let profile = "lab_chr".to_string();

        terms.ensure_session(
            manager.clone(),
            profile.clone(),
            TermKind::Shell,
            tx.clone(),
        );
        terms
            .send_input(
                manager.clone(),
                profile.clone(),
                TermKind::Shell,
                "/system identity print\n".into(),
                tx.clone(),
            )
            .unwrap();

        let mut shell_text = String::new();
        let connected = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(ev) = rx.recv().await {
                match ev {
                    TermEvent::Status {
                        kind: TermKind::Shell,
                        connected: true,
                        ..
                    } => {
                        if shell_text.to_ascii_lowercase().contains("chr") {
                            return true;
                        }
                    }
                    TermEvent::Output {
                        kind: TermKind::Shell,
                        text,
                        ..
                    } => {
                        shell_text.push_str(&text);
                        if shell_text.to_ascii_lowercase().contains("chr") {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            false
        })
        .await
        .expect("shell timed out");
        assert!(connected, "expected identity CHR in {shell_text:?}");
        println!(
            "shell excerpt: {}",
            shell_text.chars().take(300).collect::<String>()
        );
        assert!(terms.is_active(&profile, TermKind::Shell));

        terms
            .send_input(
                manager.clone(),
                profile.clone(),
                TermKind::Shell,
                "/system resource print\n".into(),
                tx.clone(),
            )
            .unwrap();
        terms
            .send_input(
                manager.clone(),
                profile.clone(),
                TermKind::Shell,
                "/system clock print\n".into(),
                tx.clone(),
            )
            .unwrap();
        let before = shell_text.len();
        tokio::time::timeout(Duration::from_secs(10), async {
            while shell_text.len() < before + 120 {
                if let Ok(Some(TermEvent::Output {
                    kind: TermKind::Shell,
                    text,
                    ..
                })) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await
                {
                    shell_text.push_str(&text);
                }
            }
        })
        .await
        .expect("follow-up shell commands timed out");
        assert!(terms.is_active(&profile, TermKind::Shell));

        terms
            .send_input(
                manager.clone(),
                profile.clone(),
                TermKind::Shell,
                "\x03".into(),
                tx.clone(),
            )
            .unwrap();
        terms.close_session(&profile, TermKind::Shell);
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(ev) = rx.recv().await {
                if matches!(
                    ev,
                    TermEvent::Closed {
                        kind: TermKind::Shell,
                        ..
                    }
                ) {
                    break;
                }
            }
        })
        .await
        .expect("shell close timed out");
        assert!(!terms.is_active(&profile, TermKind::Shell));

        let (ltx, mut lrx) = mpsc::unbounded_channel();
        terms.ensure_session(manager, profile.clone(), TermKind::LiveLog, ltx);
        let mut log_text = String::new();
        tokio::time::timeout(Duration::from_secs(15), async {
            while log_text.len() < 200 {
                if let Some(TermEvent::Output {
                    kind: TermKind::LiveLog,
                    text,
                    ..
                }) = lrx.recv().await
                {
                    log_text.push_str(&text);
                }
            }
        })
        .await
        .expect("live log timed out");
        assert!(
            !log_text.contains("syntax error"),
            "log follow syntax error: {log_text}"
        );
        println!(
            "log excerpt: {}",
            log_text.chars().take(300).collect::<String>()
        );
        assert!(terms.is_active(&profile, TermKind::LiveLog));
        terms.close_session(&profile, TermKind::LiveLog);
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(ev) = lrx.recv().await {
                if matches!(
                    ev,
                    TermEvent::Closed {
                        kind: TermKind::LiveLog,
                        ..
                    }
                ) {
                    break;
                }
            }
        })
        .await
        .expect("live log close timed out");
        assert!(!terms.is_active(&profile, TermKind::LiveLog));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn live_lab_chr_ping_streams_and_ctrl_c_keeps_shell() {
        let manager = Arc::new(crate::router::RouterManager::new(crate::config::default_config_path()));
        let terms = TermSessionManager::new(tokio::runtime::Handle::current());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let profile = "lab_chr".to_string();
        terms.send_input(manager.clone(), profile.clone(), TermKind::Shell, "/ping 192.168.23.2\n".into(), tx.clone()).unwrap();

        let mut ping_out = String::new();
        let mut batch_times: Vec<std::time::Instant> = Vec::new();
        let mut closed = false;
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(6) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await {
                match ev {
                    TermEvent::Output { text, kind: TermKind::Shell, .. } => {
                        let is_cmd_echo = text.starts_with("\n> ");
                        if !is_cmd_echo && (text.contains("192.168.23.2") || text.contains("SEQ") || text.contains("time")) {
                            batch_times.push(std::time::Instant::now());
                        }
                        ping_out.push_str(&text);
                    }
                    TermEvent::Closed { kind: TermKind::Shell, .. } => closed = true,
                    _ => {}
                }
            }
        }
        assert!(!closed, "SSH session closed while ping should still stream: {ping_out}");
        assert!(batch_times.len() >= 3, "expected multiple streamed ping batches, got {} (out={})", batch_times.len(), ping_out);
        let span = batch_times.last().unwrap().duration_since(*batch_times.first().unwrap()).as_secs_f32();
        assert!(span >= 1.5, "ping batches were not spread over continuous execution (span={span}s)");

        terms.send_input(manager.clone(), profile.clone(), TermKind::Shell, "\x03".into(), tx.clone()).unwrap();
        let mut seen_marker = false;
        let mut post_marker = String::new();
        let stop_wait_start = std::time::Instant::now();
        while stop_wait_start.elapsed() < Duration::from_secs(6) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await {
                if let TermEvent::Output { text, .. } = ev {
                    if !seen_marker && text.contains("[^C") { seen_marker = true; continue; }
                    if seen_marker { post_marker.push_str(&text); }
                }
            }
            if seen_marker && stop_wait_start.elapsed() > Duration::from_millis(3500) { break; }
        }
        assert!(seen_marker, "never received ^C marker");
        assert!(!post_marker.contains("ms"), "ping rows kept streaming AFTER ^C marker: {post_marker:?}");
        let mut post = String::new();
        terms.send_input(manager.clone(), profile.clone(), TermKind::Shell, "/system identity print\n".into(), tx.clone()).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while !post.to_ascii_lowercase().contains("chr") {
                match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                    Ok(Some(TermEvent::Output { text, kind: TermKind::Shell, .. })) => post.push_str(&text),
                    Ok(Some(TermEvent::Closed { .. })) => break,
                    _ => {}
                }
            }
        }).await;
        assert!(post.to_ascii_lowercase().contains("chr"), "SSH session not usable after Ctrl+C: {post}");
        assert!(terms.is_active(&profile, TermKind::Shell));
        println!("POOL PING OK: batches={} span={:.1}s; Ctrl+C kept session; post identity reply {:?}", batch_times.len(), span, post.chars().take(160).collect::<String>());
        terms.close_session(&profile, TermKind::Shell);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}
