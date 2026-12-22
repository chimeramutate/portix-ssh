use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::{
    env,
    path::{Path, PathBuf},
};

use russh::client;
use russh::keys::agent::client::AgentClient;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{interval, timeout};

use crate::domain::errors::{PortixError, Result};
use crate::domain::profile::SshProfile;
use crate::infrastructure::host_keys::{
    default_known_hosts_path, forget_pending_host_key, verify_host_key,
};
use crate::infrastructure::keyboard_interactive;

pub enum SshCommand {
    Input(Vec<u8>),
    Resize {
        cols: u32,
        rows: u32,
    },
    Exec {
        command: String,
        response_tx: oneshot::Sender<Result<String>>,
    },
    Disconnect,
}

/// An authenticated session with its PTY and shell (or command) started.
pub struct SshRuntime {
    profile: SshProfile,
    known_hosts: PathBuf,
    session: client::Handle<Client>,
    channel: russh::Channel<client::Msg>,
    /// Output that arrived before the shell request was answered.
    early_output: Vec<Vec<u8>>,
}

pub(crate) struct Client {
    host: String,
    port: u16,
    known_hosts: PathBuf,
    /// Jump host session the connection is tunnelled through; owned here so
    /// it lives exactly as long as this session.
    _jump: Option<Arc<client::Handle<Client>>>,
    /// Where connections to a remote forward (`ssh -R`) go, as seen from
    /// this machine. None refuses them.
    forward_to: Option<(String, u16)>,
    /// Accept the server's agent channels (`ssh -A`), see [SshProfile].
    forward_agent: bool,
}

type ExecRequest = (String, Option<String>, oneshot::Sender<Result<String>>);

/// Seconds: reaching the server, signing in, one SFTP command. Set by [set_timeouts].
static TIMEOUTS: [AtomicU64; 3] = [AtomicU64::new(15), AtomicU64::new(15), AtomicU64::new(10)];

/// For every connection opened after this; 0 keeps a value as it is.
pub fn set_timeouts(connect: u64, auth: u64, sftp: u64) {
    for (t, v) in TIMEOUTS.iter().zip([connect, auth, sftp]) {
        if v > 0 {
            t.store(v, Ordering::Relaxed);
        }
    }
}

fn secs(i: usize) -> Duration {
    Duration::from_secs(TIMEOUTS[i].load(Ordering::Relaxed))
}

pub(crate) fn sftp_timeout() -> u64 {
    TIMEOUTS[2].load(Ordering::Relaxed)
}
const MIN_COLS: u32 = 20;
const MIN_ROWS: u32 = 5;
const MAX_COLS: u32 = 512;
const MAX_ROWS: u32 = 256;

/// How often to send an SSH keepalive request to the server.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// How long to wait for a keepalive reply; a timeout is not fatal. Kept at
/// 1 s so keepalive I/O never stalls the select! loop.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(1);

impl client::Handler for Client {
    // PortixError (not russh::Error) so host key failures reach the caller of
    // `client::connect` with their details instead of a generic UnknownKey.
    type Error = PortixError;

    async fn check_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // A host certificate is checked by the key it certifies: no
        // @cert-authority support, same as OpenSSH without a trusted CA.
        let key = server_key.public_key();
        verify_host_key(&self.host, self.port, &key, &self.known_hosts)?;
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        // Without a target the reply is dropped, which rejects the channel.
        let Some((host, port)) = self.forward_to.clone() else {
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let Ok(mut target) = tokio::net::TcpStream::connect((host.as_str(), port)).await else {
                return;
            };
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        // Never asked for (or not wanted): drop the reply to refuse it.
        if !self.forward_agent {
            return Ok(());
        }
        reply.accept().await;
        tokio::spawn(async move {
            let Ok(mut agent) = agent_stream().await else {
                return;
            };
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut agent).await;
        });
        Ok(())
    }
}

impl SshRuntime {
    /// Connects, authenticates, opens the PTY and starts the shell (or the
    /// profile's command); fails if the server refuses any of it.
    pub async fn open(
        profile: SshProfile,
        known_hosts: PathBuf,
        cols: u32,
        rows: u32,
    ) -> Result<Self> {
        let session = connect_with_known_hosts(&profile, &known_hosts).await?;
        let mut channel = session.channel_open_session().await?;
        let mut early_output = Vec::new();
        let (cols, rows) = normalize_terminal_size(cols, rows);
        timeout(secs(0), async {
            channel
                .request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
                .await?;
            wait_reply(&mut channel, &mut early_output, "PTY").await?;
            if profile.forward_agent {
                channel.agent_forward(false).await?;
            }
            match &profile.command {
                Some(command) => channel.exec(true, command.as_bytes()).await?,
                None => channel.request_shell(true).await?,
            }
            wait_reply(&mut channel, &mut early_output, "shell").await
        })
        .await
        .map_err(|_| PortixError::ConnectionTimeout)??;
        Ok(Self {
            profile,
            known_hosts,
            session,
            channel,
            early_output,
        })
    }

    /// Pumps terminal I/O until the remote side ends or [SshCommand::Disconnect].
    /// `output_tx.send().await` blocks on a full queue, so a slow reader
    /// slows the server down instead of losing bytes.
    pub async fn run(
        self,
        mut command_rx: mpsc::Receiver<SshCommand>,
        output_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        let Self {
            profile,
            known_hosts,
            session,
            mut channel,
            early_output,
        } = self;
        for data in early_output {
            if output_tx.send(data).await.is_err() {
                return Ok(());
            }
        }
        let (exec_tx, exec_rx) = mpsc::channel::<ExecRequest>(64);
        tokio::spawn(run_exec_worker(profile, known_hosts, exec_rx));

        let mut keepalive_tick = interval(KEEPALIVE_INTERVAL);
        keepalive_tick.tick().await; // consume the immediate first tick

        loop {
            tokio::select! {
                command = command_rx.recv() => {
                    match command {
                        Some(SshCommand::Input(data)) => channel.data(&data[..]).await?,
                        Some(SshCommand::Resize { cols, rows }) => {
                            let (cols, rows) = normalize_terminal_size(cols, rows);
                            channel.window_change(cols, rows, 0, 0).await?
                        },
                        Some(SshCommand::Exec { command, response_tx }) => {
                            // The worker only stops when exec_tx drops, so this can't fail.
                            let _ = exec_tx.send((command, None, response_tx)).await;
                        }
                        Some(SshCommand::Disconnect) | None => break,
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                            // Receiver gone: nobody is watching, so hang up.
                            let Ok(()) = output_tx.send(data.to_vec()).await else {
                                break;
                            };
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => return Ok(()),
                        Some(ChannelMsg::ExitStatus { .. }) => return Ok(()),
                        _ => {}
                    }
                }
                _ = keepalive_tick.tick() => {
                    // Non-fatal with a 1 s timeout: a fatal 7 s one stalled SFTP commands and
                    // caused false disconnects. A dead connection still surfaces via channel
                    // close, the next channel op, or the 30 s inactivity_timeout.
                    let _ = timeout(
                        KEEPALIVE_TIMEOUT,
                        session.send_keepalive(false),
                    )
                    .await;
                }
            }
        }
        channel.eof().await.ok();
        channel.close().await.ok();
        session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await
            .ok();
        Ok(())
    }
}

/// Waits for the server's answer to a `want_reply` channel request, keeping
/// any output that arrives first.
async fn wait_reply(
    channel: &mut russh::Channel<client::Msg>,
    early_output: &mut Vec<Vec<u8>>,
    what: &str,
) -> Result<()> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                early_output.push(data.to_vec())
            }
            Some(ChannelMsg::Failure) => {
                return Err(PortixError::InvalidRequest(format!(
                    "server refused the {what} request"
                )));
            }
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                return Err(PortixError::InvalidRequest(format!(
                    "server closed the channel during the {what} request"
                )));
            }
            Some(_) => {}
        }
    }
}

/// Runs `command`, feeding it `input` on stdin: unlike the command line,
/// stdin doesn't show up in the server's process list.
async fn run_exec(
    session: &client::Handle<Client>,
    command: String,
    input: Option<String>,
) -> Result<String> {
    let mut channel = session.channel_open_session().await?;
    channel.exec(true, command).await?;
    if let Some(input) = input {
        channel.data(input.as_bytes()).await?;
        channel.eof().await?;
    }
    let mut output = Vec::new();
    let mut exit_status = None;

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                output.extend_from_slice(&data);
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            ChannelMsg::ExitStatus {
                exit_status: status,
            } => {
                exit_status = Some(status);
            }
            _ => {}
        }
    }

    channel.close().await.ok();
    let output = String::from_utf8_lossy(&output).to_string();
    if let Some(status) = exit_status
        && status != 0
    {
        let detail = output
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(str::trim)
            .unwrap_or("remote command failed");
        return Err(PortixError::InvalidRequest(format!(
            "remote command exited with {status}: {detail}"
        )));
    }
    Ok(output)
}

/// Exec connections for callers without a terminal session (the Kubernetes
/// view), one worker per profile so repeated commands reuse one login.
// ponytail: keyed by the whole profile and never closed, so an edited
// profile leaves its old idle connection until restart; evict if that bites.
static PROFILE_EXEC: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, mpsc::Sender<ExecRequest>>>,
> = std::sync::LazyLock::new(Default::default);

pub(crate) async fn exec_on_profile(
    profile: SshProfile,
    command: String,
    input: Option<String>,
) -> Result<String> {
    let known_hosts = default_known_hosts_path(home_dir())?;
    let worker = PROFILE_EXEC
        .lock()
        .unwrap()
        .entry(format!("{profile:?}"))
        .or_insert_with(|| {
            let (tx, rx) = mpsc::channel::<ExecRequest>(16);
            tokio::spawn(run_exec_worker(profile, known_hosts, rx));
            tx
        })
        .clone();
    let (response_tx, response_rx) = oneshot::channel();
    worker
        .send((command, input, response_tx))
        .await
        .map_err(|_| PortixError::ConnectionTimeout)?;
    response_rx
        .await
        .map_err(|_| PortixError::ConnectionTimeout)?
}

async fn run_exec_worker(
    profile: SshProfile,
    known_hosts: PathBuf,
    mut rx: mpsc::Receiver<ExecRequest>,
) {
    // KnownOnly: the interactive session has already recorded the host key, and
    // this worker reconnects silently in the background, so a key that is not
    // already trusted must never be accepted here.
    let connect = || connect_with_known_hosts(&profile, &known_hosts);
    // Connect lazily on the first exec request: an eager login here doubles
    // every terminal's logins and fails on OTP hosts it cannot answer.
    let mut session: Option<Arc<client::Handle<Client>>> = None;
    // Each request runs on its own channel of the one connection, so requests
    // sent together (a log per pod) run together rather than one after another.
    // ponytail: no cap here; sshd's MaxSessions (10 by default) refuses more,
    // and callers send at most 8 at once.
    let mut running = tokio::task::JoinSet::new();
    let run = |handle: Arc<client::Handle<Client>>, command: String, input: Option<String>, response_tx: oneshot::Sender<Result<String>>, retried: bool| async move {
        let result = run_exec(&handle, command.clone(), input.clone()).await;
        (handle, command, input, response_tx, retried, result)
    };

    // This exec connection is idle between SFTP commands, so without keepalives
    // the server reaps it. Keep it warm; if it died anyway, reconnect and retry once.
    let mut keepalive = interval(KEEPALIVE_INTERVAL);
    keepalive.tick().await; // consume the immediate first tick

    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((command, input, response_tx)) = msg else {
                    // Channel closed: no more exec requests will arrive.
                    break;
                };

                // Connect if there's no connection yet, with one retry.
                if session.is_none() {
                    let mut connected = connect().await;
                    if connected.is_err() {
                        // Retry once after a brief delay.
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        connected = connect().await;
                    }
                    match connected {
                        Ok(handle) => session = Some(Arc::new(handle)),
                        Err(err) => {
                            let _ = response_tx.send(Err(err));
                            continue;
                        }
                    }
                }
                if let Some(handle) = &session {
                    running.spawn(run(handle.clone(), command, input, response_tx, false));
                }
            }
            Some(Ok((handle, command, input, response_tx, retried, result))) = running.join_next(), if !running.is_empty() => {
                // A command that ran and exited non-zero is the answer; only a
                // broken connection is worth reconnecting (and re-running) for.
                if retried || !matches!(&result, Err(e) if !matches!(e, PortixError::InvalidRequest(_))) {
                    let _ = response_tx.send(result);
                    continue;
                }
                // Dropped between pings: reconnect once for every request that was
                // on it, and retry so the caller never sees the transient failure.
                if session.as_ref().is_some_and(|s| Arc::ptr_eq(s, &handle)) {
                    match connect().await {
                        Ok(new_handle) => session = Some(Arc::new(new_handle)),
                        // Why we can't get back in (host key, auth, network) says
                        // more than the dead channel's "Channel send error".
                        Err(err) => {
                            session = None;
                            let _ = response_tx.send(Err(err));
                            continue;
                        }
                    }
                }
                match &session {
                    Some(handle) => drop(running.spawn(run(handle.clone(), command, input, response_tx, true))),
                    None => drop(response_tx.send(Err(PortixError::ConnectionTimeout))),
                }
            }
            _ = keepalive.tick() => {
                if let Some(handle) = session.as_ref() {
                    // Ignore the result and keep the session: slow-but-alive servers miss the
                    // 1 s timeout, and a dead one fails the next run_exec, which reconnects.
                    let _ = timeout(
                        KEEPALIVE_TIMEOUT,
                        handle.send_keepalive(false),
                    )
                    .await;
                }
            }
        }
    }

    if let Some(handle) = session {
        handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await
            .ok();
    }
}

pub(crate) async fn connect_and_authenticate_profile(
    profile: &SshProfile,
) -> Result<client::Handle<Client>> {
    connect_with_known_hosts(profile, &default_known_hosts_path(home_dir())?).await
}

/// Like [`connect_and_authenticate_profile`], for a remote forward: what
/// the server forwards back is connected to `forward_to` from here.
pub(crate) async fn connect_for_remote_forward(
    profile: &SshProfile,
    forward_to: (String, u16),
) -> Result<client::Handle<Client>> {
    connect_forwarding_to(
        profile,
        &default_known_hosts_path(home_dir())?,
        Some(forward_to),
    )
    .await
}

pub(crate) async fn connect_with_known_hosts(
    profile: &SshProfile,
    known_hosts: &Path,
) -> Result<client::Handle<Client>> {
    connect_forwarding_to(profile, known_hosts, None).await
}

async fn connect_forwarding_to(
    profile: &SshProfile,
    known_hosts: &Path,
    forward_to: Option<(String, u16)>,
) -> Result<client::Handle<Client>> {
    forget_pending_host_key(&profile.host, profile.port);
    let jump = match profile.jump_host.as_deref() {
        Some(jump) => Some(Arc::new(
            Box::pin(connect_with_known_hosts(jump, known_hosts)).await?,
        )),
        None => None,
    };
    let handler = Client {
        host: profile.host.clone(),
        port: profile.port,
        known_hosts: known_hosts.to_path_buf(),
        _jump: jump.clone(),
        forward_to,
        forward_agent: profile.forward_agent,
    };
    let config = Arc::new(client::Config {
        // If the TCP connection goes silent for longer than this, russh closes
        // the session automatically. This catches dead VPN / network drops where
        // the TCP stack never sends a RST/FIN.
        inactivity_timeout: Some(Duration::from_secs(30)),
        // Keepalives count as activity, so an idle but healthy connection
        // (an SFTP browser, a quiet tunnel) is never closed by the timeout
        // above; a dead peer still is, after 3 unanswered probes.
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        ..Default::default()
    });
    let connecting = async {
        match &jump {
            // The target's host key is still checked against known_hosts as
            // usual; the jump host only carries the bytes.
            Some(jump) => {
                let channel = jump
                    .channel_open_direct_tcpip(
                        profile.host.clone(),
                        profile.port.into(),
                        "127.0.0.1",
                        0,
                    )
                    .await?;
                client::connect_stream(config, channel.into_stream(), handler).await
            }
            None => client::connect(config, profile.socket_addr(), handler).await,
        }
    };
    let mut session = timeout(secs(0), connecting)
        .await
        .map_err(|_| PortixError::ConnectionTimeout)??;

    let key_pair = match profile.private_key_path.as_deref() {
        Some(path) => Some(load_private_key(
            &expand_user_path(path),
            profile.key_passphrase.as_deref(),
        )?),
        None => None,
    };
    // Set when the password method was skipped for keyboard-interactive.
    let mut password_deferred = false;
    // Cleared when a refusal shows the server does not offer keyboard-
    // interactive: asking anyway fails with a send error, not a refusal.
    let mut kbd_offered = true;
    let primary = timeout(secs(1), async {
        let result = if let Some(key_pair) = key_pair {
            session
                .authenticate_publickey(
                    profile.username.clone(),
                    PrivateKeyWithHashAlg::new(
                        Arc::new(key_pair),
                        session.best_supported_rsa_hash().await?.flatten(),
                    ),
                )
                .await?
        } else if let Some(password) = profile.password.clone() {
            // Like OpenSSH, prefer keyboard-interactive when offered: it fills the
            // "Password:" prompt and also serves PAM OTP stacks, where the
            // password method always fails. Either way the password is sent once
            // (a resend would cost a second failed login: fail2ban, faillock).
            let probe = session.authenticate_none(profile.username.clone()).await?;
            if probe.success() {
                probe
            } else if offers_keyboard_interactive(&probe) {
                password_deferred = true;
                return Ok(false);
            } else {
                session
                    .authenticate_password(profile.username.clone(), password)
                    .await?
            }
        } else {
            let mut agent = connect_agent().await?;
            return authenticate_with_agent(&mut session, &profile.username, &mut agent).await;
        };
        kbd_offered = offers_keyboard_interactive(&result);
        Ok(result.success())
    })
    .await
    .map_err(|_| PortixError::AuthenticationTimeout)?;

    // A refused or partial (publickey + OTP) login, or no agent keys, may
    // still pass with keyboard-interactive.
    let authenticated = match primary {
        Ok(true) => true,
        Ok(false) if !kbd_offered => false,
        Ok(false) => {
            let (accepted, password_sent) =
                keyboard_interactive::authenticate(&mut session, profile, secs(1)).await?;
            match profile.password.clone() {
                // keyboard-interactive never asked for it (e.g. sshd with
                // UsePAM no): the password method gets its single try.
                Some(password) if !accepted && password_deferred && !password_sent => {
                    timeout(
                        secs(1),
                        session.authenticate_password(profile.username.clone(), password),
                    )
                    .await
                    .map_err(|_| PortixError::AuthenticationTimeout)??
                    .success()
                }
                _ => accepted,
            }
        }
        Err(error @ PortixError::SshAgent(_)) => {
            if !keyboard_interactive::authenticate(&mut session, profile, secs(1))
                .await?
                .0
            {
                return Err(error);
            }
            true
        }
        Err(error) => return Err(error),
    };

    if !authenticated {
        return Err(auth_failed(profile));
    }
    Ok(session)
}

fn auth_failed(profile: &SshProfile) -> PortixError {
    PortixError::AuthenticationFailed {
        host: profile.host.clone(),
        port: profile.port,
    }
}

fn offers_keyboard_interactive(result: &russh::client::AuthResult) -> bool {
    matches!(
        result,
        russh::client::AuthResult::Failure { remaining_methods, .. }
            if remaining_methods.iter().any(|m| matches!(m, russh::MethodKind::KeyboardInteractive))
    )
}

fn agent_error(error: russh::keys::Error) -> PortixError {
    PortixError::SshAgent(error.to_string())
}

/// The running ssh-agent: `SSH_AUTH_SOCK` on Unix, OpenSSH's named pipe on
/// Windows.
#[cfg(unix)]
async fn connect_agent() -> Result<AgentClient<tokio::net::UnixStream>> {
    AgentClient::connect_env().await.map_err(agent_error)
}

#[cfg(windows)]
async fn connect_agent() -> Result<AgentClient<tokio::net::windows::named_pipe::NamedPipeClient>> {
    AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
        .await
        .map_err(agent_error)
}

/// A raw connection to the local ssh-agent, for a forwarded agent channel.
#[cfg(unix)]
async fn agent_stream() -> std::io::Result<tokio::net::UnixStream> {
    let socket = env::var_os("SSH_AUTH_SOCK")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "SSH_AUTH_SOCK"))?;
    tokio::net::UnixStream::connect(socket).await
}

#[cfg(windows)]
async fn agent_stream() -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    tokio::net::windows::named_pipe::ClientOptions::new().open(r"\\.\pipe\openssh-ssh-agent")
}

/// Tries each key [agent] offers until the server accepts one.
async fn authenticate_with_agent<S>(
    session: &mut client::Handle<Client>,
    username: &str,
    agent: &mut AgentClient<S>,
) -> Result<bool>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let identities = agent.request_identities().await.map_err(agent_error)?;
    if identities.is_empty() {
        return Err(PortixError::SshAgent(
            "no keys loaded (add one with ssh-add)".to_owned(),
        ));
    }
    for identity in identities {
        let hash_alg = session.best_supported_rsa_hash().await?.flatten();
        let result = session
            .authenticate_publickey_with(
                username,
                identity.public_key().into_owned(),
                hash_alg,
                agent,
            )
            .await
            .map_err(|error| PortixError::SshAgent(error.to_string()))?;
        if result.success() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn normalize_terminal_size(cols: u32, rows: u32) -> (u32, u32) {
    (
        cols.clamp(MIN_COLS, MAX_COLS),
        rows.clamp(MIN_ROWS, MAX_ROWS),
    )
}

/// Loads a private key, turning "encrypted" and "wrong passphrase" into
/// errors the UI can act on (ask for the passphrase, or ask again).
fn load_private_key(path: &Path, passphrase: Option<&str>) -> Result<PrivateKey> {
    let shown = path.display().to_string();
    load_secret_key(path, passphrase).map_err(|error| match error {
        russh::keys::Error::KeyIsEncrypted => PortixError::KeyPassphraseRequired(shown),
        russh::keys::Error::SshKey(russh::keys::ssh_key::Error::Crypto) => {
            PortixError::KeyPassphraseIncorrect(shown)
        }
        other => PortixError::Russh(other.into()),
    })
}

/// Returns the user's home directory, supporting both Unix (HOME) and Windows (USERPROFILE).
pub(crate) fn home_dir() -> Option<PathBuf> {
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .ok()
        .map(PathBuf::from)
}

fn expand_user_path(path: &str) -> PathBuf {
    // Normalize forward slashes on Windows so PathBuf joins work correctly.
    let normalized = if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    };

    if normalized == "~" || normalized == "~\\" {
        if let Some(home) = home_dir() {
            return home;
        }
    }

    if let Some(rest) = normalized
        .strip_prefix("~/")
        .or_else(|| normalized.strip_prefix("~\\"))
    {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }

    PathBuf::from(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn keyboard_interactive_preferred_only_when_offered() {
        use russh::client::AuthResult;
        use russh::{MethodKind, MethodSet};
        let fail = |m: &[MethodKind]| AuthResult::Failure {
            remaining_methods: MethodSet::from(m),
            partial_success: false,
        };
        assert!(offers_keyboard_interactive(&fail(&[
            MethodKind::Password,
            MethodKind::KeyboardInteractive
        ])));
        // Password-only server: use the password method, once.
        assert!(!offers_keyboard_interactive(&fail(&[MethodKind::Password])));
        assert!(!offers_keyboard_interactive(&AuthResult::Success));
    }

    // normalize_terminal_size

    #[test]
    fn normalize_terminal_size_clamps_tiny_values() {
        assert_eq!(normalize_terminal_size(1, 1), (MIN_COLS, MIN_ROWS));
    }

    #[test]
    fn normalize_terminal_size_clamps_large_values() {
        assert_eq!(normalize_terminal_size(999, 999), (MAX_COLS, MAX_ROWS));
    }

    #[test]
    fn normalize_terminal_size_zero_input() {
        assert_eq!(normalize_terminal_size(0, 0), (MIN_COLS, MIN_ROWS));
    }

    #[test]
    fn normalize_terminal_size_passes_normal_values() {
        assert_eq!(normalize_terminal_size(80, 24), (80, 24));
    }

    #[test]
    fn normalize_terminal_size_passes_max_boundary() {
        assert_eq!(
            normalize_terminal_size(MAX_COLS, MAX_ROWS),
            (MAX_COLS, MAX_ROWS)
        );
    }

    #[test]
    fn normalize_terminal_size_passes_min_boundary() {
        assert_eq!(
            normalize_terminal_size(MIN_COLS, MIN_ROWS),
            (MIN_COLS, MIN_ROWS)
        );
    }

    #[test]
    fn normalize_terminal_size_one_above_max_cols() {
        let (cols, _) = normalize_terminal_size(MAX_COLS + 1, 24);
        assert_eq!(cols, MAX_COLS);
    }

    #[test]
    fn normalize_terminal_size_one_below_min_rows() {
        let (_, rows) = normalize_terminal_size(80, MIN_ROWS - 1);
        assert_eq!(rows, MIN_ROWS);
    }

    #[test]
    fn normalize_terminal_size_large_cols_small_rows() {
        let (cols, rows) = normalize_terminal_size(9999, 1);
        assert_eq!(cols, MAX_COLS);
        assert_eq!(rows, MIN_ROWS);
    }

    // expand_user_path

    #[test]
    fn expand_user_path_tilde_slash_expands_to_home() {
        let orig = env::var("HOME").ok();
        // SAFETY: single-threaded test, no other threads read HOME concurrently.
        unsafe {
            env::set_var("HOME", "/test/home");
        }
        let expanded = expand_user_path("~/projects");
        assert_eq!(expanded.to_str().unwrap(), "/test/home/projects");
        match orig {
            Some(h) => unsafe {
                env::set_var("HOME", h);
            },
            None => unsafe {
                env::remove_var("HOME");
            },
        }
    }

    #[test]
    fn expand_user_path_tilde_alone_expands_to_home() {
        let orig = env::var("HOME").ok();
        // SAFETY: single-threaded test.
        unsafe {
            env::set_var("HOME", "/test/home");
        }
        let expanded = expand_user_path("~");
        assert_eq!(expanded.to_str().unwrap(), "/test/home");
        match orig {
            Some(h) => unsafe {
                env::set_var("HOME", h);
            },
            None => unsafe {
                env::remove_var("HOME");
            },
        }
    }

    #[test]
    fn expand_user_path_absolute_not_changed() {
        let path = "/etc/ssh/sshd_config";
        assert_eq!(expand_user_path(path).to_str().unwrap(), path);
    }

    #[test]
    fn expand_user_path_relative_not_changed() {
        let path = "relative/key";
        assert_eq!(expand_user_path(path).to_str().unwrap(), path);
    }

    #[test]
    fn expand_user_path_nested_tilde() {
        let orig = env::var("HOME").ok();
        // SAFETY: single-threaded test.
        unsafe {
            env::set_var("HOME", "/home/deploy");
        }
        let expanded = expand_user_path("~/.ssh/id_ed25519");
        assert_eq!(expanded.to_str().unwrap(), "/home/deploy/.ssh/id_ed25519");
        match orig {
            Some(h) => unsafe {
                env::set_var("HOME", h);
            },
            None => unsafe {
                env::remove_var("HOME");
            },
        }
    }
}

#[cfg(test)]
mod key_loading_tests {
    use super::*;

    // Portix's Flutter app matches these messages (key_passphrase_dialog.dart).
    #[test]
    fn encrypted_key_errors_carry_the_messages_the_ui_matches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_enc");
        let path_str = path.to_string_lossy().into_owned();
        crate::api::ssh::generate_ed25519_key(path_str, String::new(), Some("right".into()))
            .unwrap();

        let missing = load_private_key(&path, None).unwrap_err();
        assert!(matches!(missing, PortixError::KeyPassphraseRequired(_)));
        assert!(missing.to_string().contains("a passphrase is required"));

        let wrong = load_private_key(&path, Some("wrong")).unwrap_err();
        assert!(matches!(wrong, PortixError::KeyPassphraseIncorrect(_)));
        assert!(wrong.to_string().contains("wrong passphrase for SSH key"));

        assert!(load_private_key(&path, Some("right")).is_ok());
    }
}

// Unix only: the agent test serves the agent on a Unix socket.
#[cfg(all(test, unix))]
#[path = "ssh_client_e2e_tests.rs"]
mod e2e_tests;
