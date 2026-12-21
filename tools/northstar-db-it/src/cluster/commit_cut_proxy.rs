//! A loopback PostgreSQL wire proxy that cuts one connection at its next
//! simple-query `COMMIT`: either before the server receives it, or after the
//! server committed but before the client reads the result. The client sees
//! the same I/O error in both cases; only the database knows the outcome.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CommitCut {
    /// The `COMMIT` never reaches the server; the backend sees the client
    /// disconnect and aborts the open transaction.
    BeforeServer,
    /// The server commits; its `CommandComplete` and `ReadyForQuery` are
    /// discarded and the client connection is closed.
    AfterServer,
}

struct Armed {
    cut: CommitCut,
    done: tokio::sync::oneshot::Sender<()>,
}

pub(super) struct CommitCutProxy {
    address: SocketAddr,
    armed: Arc<Mutex<Option<Armed>>>,
    task: tokio::task::JoinHandle<()>,
}

impl CommitCutProxy {
    pub(super) async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let armed = Arc::new(Mutex::new(None));
        let task = tokio::spawn({
            let armed = Arc::clone(&armed);
            async move {
                while let Ok((client, _)) = listener.accept().await {
                    let server = TcpStream::connect(upstream).await.unwrap();
                    tokio::spawn(relay(client, server, Arc::clone(&armed)));
                }
            }
        });
        Self {
            address,
            armed,
            task,
        }
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Cut the next `COMMIT` on any proxied connection; the receiver fires
    /// once the cut has happened.
    pub(super) fn arm(&self, cut: CommitCut) -> tokio::sync::oneshot::Receiver<()> {
        let (done, receiver) = tokio::sync::oneshot::channel();
        let previous = self.armed.lock().unwrap().replace(Armed { cut, done });
        assert!(previous.is_none(), "one COMMIT cut at a time");
        receiver
    }
}

impl Drop for CommitCutProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_exact_or_eof(stream: &mut (impl AsyncReadExt + Unpin), buffer: &mut [u8]) -> bool {
    stream.read_exact(buffer).await.is_ok()
}

/// One frontend message: the untyped startup packet, or a typed message.
async fn read_frontend(
    client: &mut (impl AsyncReadExt + Unpin),
    started: bool,
) -> Option<(Option<u8>, Vec<u8>)> {
    let tag = if started {
        let mut tag = [0_u8; 1];
        if !read_exact_or_eof(client, &mut tag).await {
            return None;
        }
        Some(tag[0])
    } else {
        None
    };
    let mut length = [0_u8; 4];
    if !read_exact_or_eof(client, &mut length).await {
        return None;
    }
    let length = u32::from_be_bytes(length) as usize;
    assert!((4..=64 * 1024 * 1024).contains(&length));
    let mut body = vec![0_u8; length - 4];
    if !read_exact_or_eof(client, &mut body).await {
        return None;
    }
    let mut message = Vec::with_capacity(length + 1);
    message.extend(tag);
    message.extend_from_slice(&(length as u32).to_be_bytes());
    message.extend_from_slice(&body);
    Some((tag, message))
}

fn is_commit_query(tag: Option<u8>, message: &[u8]) -> bool {
    tag == Some(b'Q') && message.get(5..).is_some_and(|query| query == b"COMMIT\0")
}

/// One backend message; with `sslmode=disable` every one is typed.
async fn read_backend(server: &mut (impl AsyncReadExt + Unpin)) -> Option<(u8, Vec<u8>)> {
    let mut header = [0_u8; 5];
    if !read_exact_or_eof(server, &mut header).await {
        return None;
    }
    let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    assert!((4..=64 * 1024 * 1024).contains(&length));
    let mut message = header.to_vec();
    message.resize(length + 1, 0);
    if !read_exact_or_eof(server, &mut message[5..]).await {
        return None;
    }
    Some((header[0], message))
}

/// What the frontend half tells the backend half after it saw `COMMIT`.
enum Cut {
    CloseClient(tokio::sync::oneshot::Sender<()>),
    SwallowThroughReady(tokio::sync::oneshot::Sender<()>),
}

async fn relay(client: TcpStream, server: TcpStream, armed: Arc<Mutex<Option<Armed>>>) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let (cut_sender, mut cut_receiver) = tokio::sync::mpsc::unbounded_channel::<Cut>();

    let frontend = tokio::spawn(async move {
        let mut started = false;
        while let Some((tag, message)) = read_frontend(&mut client_read, started).await {
            if !started {
                // sslmode=disable: the first packet is the startup message.
                let code = u32::from_be_bytes(message[4..8].try_into().unwrap());
                assert!(
                    code >> 16 == 3,
                    "the proxy needs a plaintext startup (sslmode=disable)"
                );
                started = true;
            } else if is_commit_query(tag, &message) {
                let taken = armed.lock().unwrap().take();
                if let Some(Armed { cut, done }) = taken {
                    match cut {
                        CommitCut::BeforeServer => {
                            let _ = cut_sender.send(Cut::CloseClient(done));
                            // Dropping the write half sends FIN: the backend
                            // reads end of input inside its transaction.
                            let _ = server_write.shutdown().await;
                            return;
                        }
                        CommitCut::AfterServer => {
                            let _ = cut_sender.send(Cut::SwallowThroughReady(done));
                        }
                    }
                }
            }
            if server_write.write_all(&message).await.is_err() {
                return;
            }
        }
        let _ = server_write.shutdown().await;
    });

    let mut swallowing = None;
    let mut frontend_open = true;
    loop {
        tokio::select! {
            // A cut is sent before its COMMIT is forwarded, so it is always
            // seen before the reply to that COMMIT.
            biased;
            cut = cut_receiver.recv(), if frontend_open && swallowing.is_none() => match cut {
                Some(Cut::CloseClient(done)) => {
                    let _ = client_write.shutdown().await;
                    let _ = done.send(());
                    break;
                }
                Some(Cut::SwallowThroughReady(done)) => swallowing = Some(done),
                None => frontend_open = false,
            },
            message = read_backend(&mut server_read) => {
                let Some((tag, message)) = message else { break };
                if let Some(done) = swallowing.take() {
                    if tag == b'Z' {
                        // The server finished COMMIT; the client never
                        // learns its result.
                        let _ = client_write.shutdown().await;
                        let _ = done.send(());
                        break;
                    }
                    swallowing = Some(done);
                    continue;
                }
                if client_write.write_all(&message).await.is_err() {
                    break;
                }
            }
        }
    }
    frontend.abort();
}
