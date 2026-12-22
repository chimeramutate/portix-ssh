//! End-to-end checks against an in-process russh server: jump hosts,
//! ssh-agent authentication and SFTP (served by the system's OpenSSH
//! `sftp-server`) over real SSH handshakes on loopback.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::net::{TcpListener, TcpStream, UnixListener};

use super::*;

struct TestServer {
    forwards: Arc<AtomicUsize>,
    /// Folder the `sftp` subsystem starts in; None refuses the subsystem.
    sftp_root: Option<PathBuf>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// Keyboard-interactive rounds answered so far (password, then OTP).
    kbd_step: u8,
    /// Password-method attempts seen, to prove a password is sent once.
    password_tries: Arc<AtomicUsize>,
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _: &str,
        password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        self.password_tries.fetch_add(1, Ordering::SeqCst);
        Ok(if password == "pw" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    /// PAM-like: "Password:" (kbd-pw), then "Verification code:" (123456).
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        response: Option<server::Response<'a>>,
    ) -> std::result::Result<Auth, Self::Error> {
        let answer = response.and_then(|mut r| r.next());
        let expected: &[u8] = match self.kbd_step {
            0 => b"",
            1 => b"kbd-pw",
            _ => b"123456",
        };
        // A plain account: its password through PAM, no second factor.
        if self.kbd_step == 1 && answer.as_deref() == Some(&b"pw"[..]) {
            return Ok(Auth::Accept);
        }
        if self.kbd_step > 0 && answer.as_deref() != Some(expected) {
            return Ok(Auth::reject());
        }
        self.kbd_step += 1;
        let prompt = match self.kbd_step {
            1 => "Password: ",
            2 => "Verification code: ",
            _ => return Ok(Auth::Accept),
        };
        Ok(Auth::Partial {
            name: "".into(),
            instructions: "".into(),
            prompts: vec![(prompt.into(), false)].into(),
        })
    }

    /// `ssh -A`: open an agent channel back to the client right away and
    /// record how many keys the forwarded agent lists.
    async fn agent_request(
        &mut self,
        _: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let handle = session.handle();
        tokio::spawn(async move {
            let Ok(channel) = handle.channel_open_agent().await else {
                return;
            };
            let mut agent = AgentClient::connect(channel.into_stream());
            if let Ok(keys) = agent.request_identities().await {
                FORWARDED_AGENT_KEYS.store(keys.len() + 1, Ordering::SeqCst);
            }
        });
        Ok(true)
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: russh::server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        // Reached only after the client proved it holds the key.
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(id)
    }

    /// Greets with [SHELL_GREETING] and stays open until the client closes.
    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let Some(mut channel) = self.channels.remove(&id) else {
            return session.channel_failure(id);
        };
        session.channel_success(id)?;
        tokio::spawn(async move {
            let _ = channel.data(SHELL_GREETING).await;
            while channel.wait().await.is_some() {}
        });
        Ok(())
    }

    /// `cat` echoes stdin back until the client's EOF; `pattern` writes
    /// [pattern] of [PATTERN_LEN] bytes, then exits; `exit0` just exits;
    /// `sleep` exits after 400 ms.
    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let Some(channel) = self.channels.remove(&id) else {
            return session.channel_failure(id);
        };
        let output = match command {
            b"cat" => None,
            b"pattern" => Some(pattern(PATTERN_LEN)),
            b"exit0" | b"sleep" => Some(Vec::new()),
            _ => return session.channel_failure(id),
        };
        let slow = command == b"sleep";
        session.channel_success(id)?;
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if slow {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            let Some(output) = output else {
                let (mut from_client, mut to_client) = tokio::io::split(channel.into_stream());
                let _ = tokio::io::copy(&mut from_client, &mut to_client).await;
                let _ = to_client.shutdown().await;
                return;
            };
            let _ = channel.data(&output[..]).await;
            let _ = channel.exit_status(0).await;
            let _ = channel.eof().await;
            let _ = channel.close().await;
        });
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let (Some(root), Some(channel), "sftp") =
            (self.sftp_root.clone(), self.channels.remove(&id), name)
        else {
            return Ok(session.channel_failure(id)?);
        };
        let mut server = tokio::process::Command::new(SFTP_SERVER)
            .current_dir(root)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        session.channel_success(id)?;
        tokio::spawn(async move {
            let (mut from_client, mut to_client) = tokio::io::split(channel.into_stream());
            let mut stdin = server.stdin.take().unwrap();
            let mut stdout = server.stdout.take().unwrap();
            tokio::select! {
                _ = tokio::io::copy(&mut from_client, &mut stdin) => {}
                _ = tokio::io::copy(&mut stdout, &mut to_client) => {}
            }
            let _ = server.kill().await;
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let mut target = TcpStream::connect((host, port as u16)).await?;
        reply.accept().await;
        self.forwards.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
        });
        Ok(())
    }

    /// `ssh -R`: listens on loopback and opens a forwarded-tcpip channel
    /// back to the client for each connection.
    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let listener = TcpListener::bind(("127.0.0.1", *port as u16)).await?;
        let bound = listener.local_addr()?.port();
        *port = bound.into();
        let handle = session.handle();
        let address = address.to_owned();
        tokio::spawn(async move {
            while let Ok((mut socket, peer)) = listener.accept().await {
                let Ok(channel) = handle
                    .channel_open_forwarded_tcpip(
                        address.clone(),
                        bound.into(),
                        peer.ip().to_string(),
                        peer.port().into(),
                    )
                    .await
                else {
                    return;
                };
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                });
            }
        });
        Ok(true)
    }
}

/// Keys seen through a forwarded agent, plus one (0 = never reached).
static FORWARDED_AGENT_KEYS: AtomicUsize = AtomicUsize::new(0);

const SFTP_SERVER: &str = "/usr/libexec/sftp-server";

const SHELL_GREETING: &[u8] = b"welcome to the test shell\r\n";
const PATTERN_LEN: usize = 50 * 1024 * 1024;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Starts a server on 127.0.0.1 and returns its port and host key.
async fn start_server(forwards: Arc<AtomicUsize>) -> (u16, PrivateKey) {
    start_server_with(forwards, None).await
}

async fn start_server_with(
    forwards: Arc<AtomicUsize>,
    sftp_root: Option<PathBuf>,
) -> (u16, PrivateKey) {
    serve(forwards, sftp_root, None, Arc::default()).await
}

/// A server offering only `methods` (e.g. no keyboard-interactive).
async fn serve(
    forwards: Arc<AtomicUsize>,
    sftp_root: Option<PathBuf>,
    methods: Option<russh::MethodSet>,
    password_tries: Arc<AtomicUsize>,
) -> (u16, PrivateKey) {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut config = server::Config {
        keys: vec![key.clone()],
        auth_rejection_time: Duration::from_millis(1),
        ..Default::default()
    };
    if let Some(methods) = methods {
        config.methods = methods;
    }
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = TestServer {
                forwards: forwards.clone(),
                sftp_root: sftp_root.clone(),
                channels: HashMap::new(),
                kbd_step: 0,
                password_tries: password_tries.clone(),
            };
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(config, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    (port, key)
}

fn trust(known_hosts: &Path, port: u16, key: &PrivateKey) {
    russh::keys::known_hosts::learn_known_hosts_path(
        "127.0.0.1",
        port,
        key.public_key(),
        known_hosts,
    )
    .unwrap();
}

fn profile(port: u16) -> SshProfile {
    SshProfile {
        id: format!("p{port}"),
        name: format!("p{port}"),
        host: "127.0.0.1".to_owned(),
        port,
        username: "u".to_owned(),
        password: Some("pw".to_owned()),
        private_key_path: None,
        key_passphrase: None,
        jump_host: None,
        forward_agent: false,
        command: None,
    }
}

#[tokio::test]
async fn connects_to_the_target_through_the_jump_host() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let jump_forwards = Arc::new(AtomicUsize::new(0));
    let (jump_port, jump_key) = start_server(jump_forwards.clone()).await;
    let (target_port, target_key) = start_server(Arc::default()).await;
    trust(&known_hosts, jump_port, &jump_key);
    trust(&known_hosts, target_port, &target_key);

    let mut target = profile(target_port);
    target.jump_host = Some(Box::new(profile(jump_port)));
    let session = connect_with_known_hosts(&target, &known_hosts)
        .await
        .unwrap();

    assert_eq!(
        jump_forwards.load(Ordering::SeqCst),
        1,
        "went through the jump host"
    );
    let channel = session.channel_open_session().await.unwrap();
    channel.close().await.unwrap();
}

#[tokio::test]
async fn target_host_key_is_still_verified_behind_a_jump_host() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (jump_port, jump_key) = start_server(Arc::default()).await;
    let (target_port, _) = start_server(Arc::default()).await;
    trust(&known_hosts, jump_port, &jump_key);

    let mut target = profile(target_port);
    target.jump_host = Some(Box::new(profile(jump_port)));
    let error = connect_with_known_hosts(&target, &known_hosts)
        .await
        .err()
        .unwrap();

    assert!(matches!(error, PortixError::HostKeyUnknown { port, .. } if port == target_port));
}

#[tokio::test]
async fn keyboard_interactive_fills_the_password_and_asks_for_the_code() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (port, key) = start_server(Arc::default()).await;
    trust(&known_hosts, port, &key);
    let mut target = profile(port);
    // keyboard-interactive is preferred: the saved password fills "Password:",
    // then the server asks for its PAM second factor.
    target.password = Some("kbd-pw".to_owned());

    let error = connect_with_known_hosts(&target, &known_hosts)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error,
        PortixError::KeyboardInteractiveRequired { .. }
    ));
    let pending = keyboard_interactive::pending_prompts("127.0.0.1", port).unwrap();
    assert_eq!(
        pending.prompts,
        vec![("Verification code: ".to_owned(), false)]
    );

    keyboard_interactive::answer_pending("127.0.0.1", port, vec!["000000".to_owned()]);
    let error = connect_with_known_hosts(&target, &known_hosts)
        .await
        .err()
        .unwrap();
    assert!(matches!(error, PortixError::AuthenticationFailed { .. }));

    keyboard_interactive::answer_pending("127.0.0.1", port, vec!["123456".to_owned()]);
    connect_with_known_hosts(&target, &known_hosts)
        .await
        .unwrap();
}

#[tokio::test]
async fn authenticates_with_a_key_held_by_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (port, key) = start_server(Arc::default()).await;
    trust(&known_hosts, port, &key);

    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    tokio::spawn(russh::keys::agent::server::serve(Box::pin(incoming), ()));
    let mut agent = AgentClient::connect_uds(&socket).await.unwrap();

    let handler = Client {
        host: "127.0.0.1".to_owned(),
        port,
        known_hosts: known_hosts.clone(),
        _jump: None,
        forward_to: None,
        forward_agent: false,
    };
    let mut session = client::connect(Arc::default(), ("127.0.0.1", port), handler)
        .await
        .unwrap();

    let empty = authenticate_with_agent(&mut session, "u", &mut agent).await;
    assert!(
        matches!(empty, Err(PortixError::SshAgent(_))),
        "no keys loaded yet"
    );

    let user_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    agent.add_identity(&user_key, &[]).await.unwrap();
    assert!(
        authenticate_with_agent(&mut session, "u", &mut agent)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn forwards_the_local_agent_to_the_server_when_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (port, key) = start_server(Arc::default()).await;
    trust(&known_hosts, port, &key);

    let socket = dir.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    tokio::spawn(russh::keys::agent::server::serve(Box::pin(incoming), ()));
    let user_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    AgentClient::connect_uds(&socket)
        .await
        .unwrap()
        .add_identity(&user_key, &[])
        .await
        .unwrap();
    // SAFETY: no other test reads SSH_AUTH_SOCK (their profiles use passwords).
    unsafe { env::set_var("SSH_AUTH_SOCK", &socket) };

    let mut target = profile(port);
    target.forward_agent = true;
    let session = connect_with_known_hosts(&target, &known_hosts)
        .await
        .unwrap();
    let channel = session.channel_open_session().await.unwrap();
    channel.agent_forward(false).await.unwrap();

    for _ in 0..100 {
        if FORWARDED_AGENT_KEYS.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(FORWARDED_AGENT_KEYS.load(Ordering::SeqCst), 2, "one key");
}

mod sftp {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::domain::sftp::TransferProgress;
    use crate::infrastructure::sftp_client::{PART_SUFFIX, SftpConnection};

    /// An SFTP connection whose login folder is [root].
    async fn open(root: &Path, known_hosts: &Path) -> SftpConnection {
        let (port, key) = start_server_with(Arc::default(), Some(root.to_path_buf())).await;
        trust(known_hosts, port, &key);
        let ssh = connect_with_known_hosts(&profile(port), known_hosts)
            .await
            .unwrap();
        SftpConnection::over(ssh).await.unwrap()
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test]
    async fn file_operations_round_trip() {
        if !Path::new(SFTP_SERVER).exists() {
            return eprintln!("skipped: no {SFTP_SERVER}");
        }
        let root = tempfile::tempdir().unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let sftp = open(&root_path, &root.path().join("known_hosts")).await;

        assert_eq!(
            sftp.resolve("~").await.unwrap(),
            root_path.to_string_lossy()
        );
        sftp.create_dir("~/docs").await.unwrap();
        sftp.write("docs/a.txt", b"hello").await.unwrap();
        sftp.create_file("~/empty").await.unwrap();
        assert!(sftp.create_file("~/empty").await.is_err(), "never clobbers");
        sftp.chmod("docs/a.txt", 0o750).await.unwrap();
        sftp.copy("docs", "docs-copy").await.unwrap();
        sftp.rename("docs-copy/a.txt", "docs-copy/b.txt")
            .await
            .unwrap();

        let names: Vec<_> = sftp
            .list("~")
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.is_directory))
            .collect();
        assert_eq!(
            names,
            [
                ("docs".into(), true),
                ("docs-copy".into(), true),
                ("empty".into(), false),
                ("known_hosts".into(), false)
            ]
        );
        let copied = &sftp.list("docs-copy").await.unwrap()[0];
        assert_eq!(
            (copied.name.as_str(), copied.size_bytes, copied.mode),
            ("b.txt", 5, 0o750)
        );
        assert_eq!(sftp.read("~/docs-copy/b.txt").await.unwrap(), b"hello");

        sftp.remove("docs-copy").await.unwrap();
        assert!(!root_path.join("docs-copy").exists());
        assert!(sftp.remove("/").await.is_err());
    }

    #[tokio::test]
    async fn write_replaces_whole_and_keeps_mode() {
        if !Path::new(SFTP_SERVER).exists() {
            return eprintln!("skipped: no {SFTP_SERVER}");
        }
        let root = tempfile::tempdir().unwrap();
        let r = root.path().canonicalize().unwrap();
        std::fs::write(r.join("conf"), "old contents, longer").unwrap();
        std::fs::set_permissions(r.join("conf"), std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(r.join("real"), "a").unwrap();
        std::os::unix::fs::symlink(r.join("real"), r.join("link")).unwrap();
        let sftp = open(&r, &r.join("known_hosts")).await;

        sftp.write("conf", b"new").await.unwrap();
        assert_eq!(std::fs::read(r.join("conf")).unwrap(), b"new");
        let mode = std::fs::metadata(r.join("conf")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);

        sftp.write("link", b"through").await.unwrap();
        assert!(std::fs::symlink_metadata(r.join("link")).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(r.join("real")).unwrap(), b"through");

        sftp.write("fresh", b"x").await.unwrap();
        assert_eq!(std::fs::read(r.join("fresh")).unwrap(), b"x");

        let st = sftp.stat("conf").await.unwrap();
        assert_eq!((st.name.as_str(), st.size_bytes, st.mode), ("conf", 3, 0o640));

        let left: Vec<_> = std::fs::read_dir(&r)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("portix-save"))
            .collect();
        assert!(left.is_empty(), "no temp files left: {left:?}");
    }

    #[tokio::test]
    async fn interrupted_download_resumes_from_the_part_file() {
        if !Path::new(SFTP_SERVER).exists() {
            return eprintln!("skipped: no {SFTP_SERVER}");
        }
        let root = tempfile::tempdir().unwrap();
        let content = data(1_000_000);
        std::fs::write(root.path().join("big.bin"), &content).unwrap();
        let sftp = open(root.path(), &root.path().join("known_hosts")).await;
        let local = root.path().join("local.bin");
        let part = root.path().join(format!("local.bin{PART_SUFFIX}"));

        // Cancel after the first chunk: the part file stays behind.
        let mut chunks = 0;
        let cancelled = sftp
            .download("big.bin", &local, |_| {
                chunks += 1;
                chunks < 3
            })
            .await;
        assert!(matches!(cancelled, Err(PortixError::TransferCancelled)));
        let kept = std::fs::metadata(&part).unwrap().len();
        assert!(kept > 0 && kept < content.len() as u64);

        let mut first = None;
        sftp.download("big.bin", &local, |p| {
            first.get_or_insert(p);
            true
        })
        .await
        .unwrap();
        assert_eq!(
            first,
            Some(TransferProgress {
                done: kept,
                total: content.len() as u64
            })
        );
        assert_eq!(std::fs::read(&local).unwrap(), content);
        assert!(!part.exists());
    }

    #[tokio::test]
    async fn interrupted_upload_resumes_and_keeps_the_replaced_files_mode() {
        if !Path::new(SFTP_SERVER).exists() {
            return eprintln!("skipped: no {SFTP_SERVER}");
        }
        let root = tempfile::tempdir().unwrap();
        let remote_dir = root.path().join("remote");
        std::fs::create_dir(&remote_dir).unwrap();
        let target = remote_dir.join("run.sh");
        std::fs::write(&target, b"old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let content = data(700_000);
        let local = root.path().join("run.sh");
        std::fs::write(&local, &content).unwrap();
        let sftp = open(&remote_dir, &root.path().join("known_hosts")).await;

        let mut chunks = 0;
        let cancelled = sftp
            .upload(&local, "~/run.sh", |_| {
                chunks += 1;
                chunks < 2
            })
            .await;
        assert!(matches!(cancelled, Err(PortixError::TransferCancelled)));
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"old",
            "untouched until complete"
        );
        let kept = std::fs::metadata(remote_dir.join(format!("run.sh{PART_SUFFIX}")))
            .unwrap()
            .len();

        let mut first = None;
        sftp.upload(&local, "~/run.sh", |p| {
            first.get_or_insert(p);
            true
        })
        .await
        .unwrap();
        assert_eq!(first.unwrap().done, kept);
        assert_eq!(std::fs::read(&target).unwrap(), content);
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        assert!(!remote_dir.join(format!("run.sh{PART_SUFFIX}")).exists());
    }
}

#[tokio::test]
async fn socks_proxy_reaches_a_target_through_the_ssh_server() {
    use crate::infrastructure::port_forward::{Destination, serve};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Target: echoes one message back.
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut buf = [0u8; 5];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let forwards = Arc::new(AtomicUsize::new(0));
    let (port, key) = start_server(forwards.clone()).await;
    trust(&known_hosts, port, &key);
    let ssh = connect_with_known_hosts(&profile(port), &known_hosts)
        .await
        .unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    tokio::spawn(serve(proxy, Arc::new(ssh), Destination::Socks));

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut choice = [0u8; 2];
    client.read_exact(&mut choice).await.unwrap();
    assert_eq!(choice, [5, 0]);
    let mut request = vec![5, 1, 0, 3, 9];
    request.extend_from_slice(b"127.0.0.1");
    request.extend_from_slice(&target_port.to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "SOCKS succeeded");

    client.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");
    assert_eq!(forwards.load(Ordering::SeqCst), 1, "went through SSH");
}

#[tokio::test]
async fn exec_input_reaches_the_command_on_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (port, key) = start_server(Arc::new(AtomicUsize::new(0))).await;
    trust(&known_hosts, port, &key);
    let ssh = connect_forwarding_to(&profile(port), &known_hosts, None)
        .await
        .unwrap();

    let manifest = "kind: Secret\ndata:\n  password: \"it's\"\n";
    let output = run_exec(&ssh, "cat".to_owned(), Some(manifest.to_owned()))
        .await
        .unwrap();

    assert_eq!(output, manifest);
}

#[tokio::test]
async fn exec_requests_sent_together_run_together() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (port, key) = start_server(Arc::new(AtomicUsize::new(0))).await;
    trust(&known_hosts, port, &key);
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(run_exec_worker(profile(port), known_hosts, rx));
    // The first one logs in, so the timing counts only the four after it.
    let (first, done) = oneshot::channel();
    tx.send(("exit0".to_owned(), None, first)).await.unwrap();
    done.await.unwrap().unwrap();

    let started = std::time::Instant::now();
    let mut answers = Vec::new();
    for _ in 0..4 {
        let (response_tx, response_rx) = oneshot::channel();
        tx.send(("sleep".to_owned(), None, response_tx)).await.unwrap();
        answers.push(response_rx);
    }
    for answer in answers {
        answer.await.unwrap().unwrap();
    }

    // One after another would take 1.6 s.
    assert!(started.elapsed() < Duration::from_millis(1000), "took {:?}", started.elapsed());
}

#[tokio::test]
async fn remote_forward_brings_server_connections_back_to_a_local_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Local service the server side should reach: echoes one message.
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = local.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = local.accept().await.unwrap();
        let mut buf = [0u8; 5];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let (port, key) = start_server(Arc::new(AtomicUsize::new(0))).await;
    trust(&known_hosts, port, &key);
    let ssh = connect_forwarding_to(
        &profile(port),
        &known_hosts,
        Some(("127.0.0.1".to_owned(), local_port)),
    )
    .await
    .unwrap();
    let server_port = ssh.tcpip_forward("localhost", 0).await.unwrap();
    assert_ne!(server_port, 0, "server reports the port it picked");

    // A client on the server's side connects to the forwarded port.
    let mut client = TcpStream::connect(("127.0.0.1", server_port as u16))
        .await
        .unwrap();
    client.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");
}

mod typed_connect {
    use super::*;
    use crate::application::session_manager::SessionManager;
    use crate::domain::session::ConnectionStatus;

    async fn trusted_server(known_hosts: &Path) -> u16 {
        let (port, key) = start_server(Arc::default()).await;
        trust(known_hosts, port, &key);
        port
    }

    #[tokio::test]
    async fn connect_returns_after_shell_and_streams_output() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let port = trusted_server(&known_hosts).await;
        let manager = SessionManager::with_known_hosts(known_hosts);

        let (info, mut io) = manager.connect(profile(port), 80, 24).await.unwrap();
        assert!(matches!(info.status, ConnectionStatus::Connected));

        let mut seen = Vec::new();
        while seen.len() < SHELL_GREETING.len() {
            let chunk = timeout(Duration::from_secs(5), io.output.recv())
                .await
                .unwrap()
                .unwrap();
            seen.extend_from_slice(&chunk);
        }
        assert_eq!(seen, SHELL_GREETING);
        manager.disconnect(info.id).await.unwrap();
    }

    #[tokio::test]
    async fn connect_to_unknown_host_is_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        let (port, _) = start_server(Arc::default()).await;
        let manager = SessionManager::with_known_hosts(dir.path().join("known_hosts"));

        let error = manager.connect(profile(port), 80, 24).await.err().unwrap();

        assert!(
            matches!(&error, PortixError::HostKeyUnknown { host, port: p, .. }
                if host == "127.0.0.1" && *p == port),
            "{error}"
        );
        assert_eq!(manager.session_count().await, 0);
    }

    #[tokio::test]
    async fn unknown_jump_host_names_the_jump() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let (jump_port, _) = start_server(Arc::default()).await;
        let target_port = trusted_server(&known_hosts).await;
        let mut target = profile(target_port);
        target.jump_host = Some(Box::new(profile(jump_port)));
        let manager = SessionManager::with_known_hosts(known_hosts);

        let error = manager.connect(target, 80, 24).await.err().unwrap();

        assert!(
            matches!(&error, PortixError::HostKeyUnknown { host, port, .. }
                if host == "127.0.0.1" && *port == jump_port),
            "{error}"
        );
        assert_eq!(manager.session_count().await, 0);
    }

    #[tokio::test]
    async fn refused_shell_fails_connect_and_registers_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let port = trusted_server(&known_hosts).await;
        let mut target = profile(port);
        target.command = Some("no-such-command".to_owned());
        let manager = SessionManager::with_known_hosts(known_hosts);

        assert!(manager.connect(target, 80, 24).await.is_err());
        assert_eq!(manager.session_count().await, 0);
    }

    #[tokio::test]
    async fn output_is_lossless_under_slow_consumer() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let port = trusted_server(&known_hosts).await;
        let mut target = profile(port);
        target.command = Some("pattern".to_owned());
        let manager = SessionManager::with_known_hosts(known_hosts);

        let (_, mut io) = manager.connect(target, 80, 24).await.unwrap();
        // Stall first so the queue really fills: without it the reader keeps
        // up and a lossy sender would pass too.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let expected = pattern(PATTERN_LEN);
        let mut received = 0;
        let mut chunks = 0u64;
        while let Some(chunk) = io.output.recv().await {
            assert!(received + chunk.len() <= PATTERN_LEN, "too many bytes");
            assert!(
                chunk == expected[received..received + chunk.len()],
                "bytes differ near offset {received}"
            );
            received += chunk.len();
            chunks += 1;
            if chunks.is_multiple_of(64) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        assert_eq!(received, PATTERN_LEN);
    }

    #[tokio::test]
    async fn closed_reports_clean_end() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join("known_hosts");
        let port = trusted_server(&known_hosts).await;
        let mut target = profile(port);
        target.command = Some("exit0".to_owned());
        let manager = SessionManager::with_known_hosts(known_hosts);

        let (_, mut io) = manager.connect(target, 80, 24).await.unwrap();
        let ended = timeout(Duration::from_secs(5), async {
            while io.output.recv().await.is_some() {}
        })
        .await;
        assert!(ended.is_ok(), "output closes");
        let closed = timeout(Duration::from_secs(5), io.closed).await.unwrap();
        assert_eq!(closed, Ok(None));
        assert_eq!(manager.session_count().await, 0);
    }
}

#[tokio::test]
async fn password_only_server_gets_the_password_once() {
    use russh::{MethodKind, MethodSet};
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let tries = Arc::new(AtomicUsize::new(0));
    let methods = MethodSet::from(&[MethodKind::Password][..]);
    let (port, key) = serve(Arc::default(), None, Some(methods), tries.clone()).await;
    trust(&known_hosts, port, &key);

    let mut target = profile(port);
    target.password = Some("wrong".to_owned());
    let error = connect_with_known_hosts(&target, &known_hosts).await.err().unwrap();
    assert!(matches!(error, PortixError::AuthenticationFailed { .. }));
    assert_eq!(tries.load(Ordering::SeqCst), 1, "a wrong password is sent once");

    target.password = Some("pw".to_owned());
    connect_with_known_hosts(&target, &known_hosts).await.unwrap();
}

#[tokio::test]
async fn wrong_password_is_not_resent_after_keyboard_interactive() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let tries = Arc::new(AtomicUsize::new(0));
    let (port, key) = serve(Arc::default(), None, None, tries.clone()).await;
    trust(&known_hosts, port, &key);

    let mut target = profile(port);
    target.password = Some("wrong".to_owned());
    let error = connect_with_known_hosts(&target, &known_hosts).await.err().unwrap();
    assert!(matches!(error, PortixError::AuthenticationFailed { .. }));
    assert_eq!(tries.load(Ordering::SeqCst), 0, "kbd-int used the password; no resend");
}

#[tokio::test]
async fn a_set_connect_timeout_is_used() {
    // Accepts, then never speaks SSH.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _held = tokio::spawn(async move {
        let _s = listener.accept().await;
        std::future::pending::<()>().await
    });
    let dir = tempfile::tempdir().unwrap();
    set_timeouts(1, 0, 0);
    let started = std::time::Instant::now();
    let r = connect_with_known_hosts(&profile(port), &dir.path().join("known_hosts")).await;
    set_timeouts(15, 0, 0);
    assert!(matches!(r, Err(PortixError::ConnectionTimeout)), "{:?}", r.err());
    assert!(started.elapsed() < std::time::Duration::from_secs(3), "took {:?}", started.elapsed());
}
