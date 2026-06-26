use proxy_core::{Message, Protocol, ProxyError, ServerConfig, read_message, write_message};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::process;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, oneshot};

#[allow(dead_code)]
struct UdpSession {
    target_socket: Arc<UdpSocket>,
    client_udp_addr: Option<SocketAddr>,
    expected_client_ip: std::net::IpAddr,
    target_addr_str: String,
    shutdown_tx: oneshot::Sender<()>,
}

type UdpSessionRegistry = Arc<Mutex<HashMap<u32, UdpSession>>>;

struct UdpSessionGuard {
    session_id: u32,
    registry: UdpSessionRegistry,
}

impl Drop for UdpSessionGuard {
    fn drop(&mut self) {
        let registry = self.registry.clone();
        let session_id = self.session_id;
        tokio::spawn(async move {
            let mut reg = registry.lock().await;
            if reg.remove(&session_id).is_some() {
                println!("UDP session {} cleaned up via drop guard", session_id);
            }
        });
    }
}

async fn run_global_udp_receiver(
    server_udp_socket: Arc<UdpSocket>,
    registry: UdpSessionRegistry,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        match server_udp_socket.recv_from(&mut buf).await {
            Ok((n, client_addr)) => {
                if n < 4 {
                    continue;
                }
                let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let is_keepalive = n == 4;
                let payload = &buf[4..n];

                let target_socket = {
                    let mut reg = registry.lock().await;
                    if let Some(session) = reg.get_mut(&session_id) {
                        if client_addr.ip() == session.expected_client_ip {
                            session.client_udp_addr = Some(client_addr);
                            if is_keepalive {
                                None
                            } else {
                                Some(session.target_socket.clone())
                            }
                        } else {
                            eprintln!(
                                "Rejected UDP packet for session {} due to IP mismatch: expected {}, got {}",
                                session_id, session.expected_client_ip, client_addr.ip()
                            );
                            None
                        }
                    } else {
                        None
                    }
                };

                if let Some(socket) = target_socket {
                    if let Err(e) = socket.send(payload).await {
                        eprintln!(
                            "Failed to send UDP payload to target for session {}: {:?}",
                            session_id, e
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("Error reading from global UDP socket: {:?}", e);
                break;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Parse configuration path from CLI argument
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <config.toml>", args[0]);
        process::exit(1);
    }
    let config_path = &args[1];

    // Load server configuration
    let config = ServerConfig::from_file(config_path)?;
    println!(
        "Server configuration loaded successfully. Binding to {}...",
        config.bind_addrport
    );

    // Bind TCP listener
    let listener = TcpListener::bind(&config.bind_addrport).await?;
    println!("Listening on {}", config.bind_addrport);

    // Bind global UDP socket on same address
    let server_udp_socket = Arc::new(UdpSocket::bind(&config.bind_addrport).await?);
    println!("UDP socket bound on {}", config.bind_addrport);

    let udp_registry: UdpSessionRegistry = Arc::new(Mutex::new(HashMap::new()));

    // Spawn global UDP receiver task
    let server_udp_socket_clone = server_udp_socket.clone();
    let udp_registry_clone = udp_registry.clone();
    tokio::spawn(async move {
        run_global_udp_receiver(server_udp_socket_clone, udp_registry_clone).await;
    });

    loop {
        match listener.accept().await {
            Ok((socket, peer_addr)) => {
                println!("Accepted connection from {}", peer_addr);
                let config = config.clone();
                let server_udp_socket = server_udp_socket.clone();
                let udp_registry = udp_registry.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_connection(socket, config, server_udp_socket, udp_registry).await
                    {
                        eprintln!("Error handling connection from {}: {:?}", peer_addr, e);
                    }
                });
            }
            Err(e) => {
                eprintln!("Error accepting connection: {:?}", e);
            }
        }
    }
}

/// Handles an incoming connection from a proxy client.
async fn handle_connection(
    mut client_socket: TcpStream,
    config: ServerConfig,
    server_udp_socket: Arc<UdpSocket>,
    udp_registry: UdpSessionRegistry,
) -> Result<(), ProxyError> {
    // 1. Read message from client
    let msg = read_message(&mut client_socket).await?;

    // 2. Expect NewStream message
    let (username, key, target_addr, target_port, protocol) = match msg {
        Message::NewStream {
            username,
            key,
            target_addr,
            target_port,
            protocol,
        } => (username, key, target_addr, target_port, protocol),
        _ => {
            let resp = Message::Response {
                success: false,
                message: "Expected NewStream handshake message".to_string(),
            };
            let _ = write_message(&mut client_socket, &resp).await;
            return Err(ProxyError::InvalidHandshake);
        }
    };

    // 3. Authenticate user credentials
    let auth_success = match config.users.get(&username) {
        Some(user_conf) => user_conf.key == key,
        None => false,
    };

    if !auth_success {
        let err_msg = "Invalid username or authentication key".to_string();
        let resp = Message::Response {
            success: false,
            message: err_msg.clone(),
        };
        let _ = write_message(&mut client_socket, &resp).await;
        return Err(ProxyError::AuthenticationFailed(err_msg));
    }

    match protocol {
        Protocol::Tcp => {
            // 4. Open TCP connection to target server
            let target_addr_str = format!("{}:{}", target_addr, target_port);
            let mut target_socket = match TcpStream::connect(&target_addr_str).await {
                Ok(stream) => stream,
                Err(e) => {
                    let err_msg = format!("Failed to connect to target {}: {}", target_addr_str, e);
                    let resp = Message::Response {
                        success: false,
                        message: err_msg.clone(),
                    };
                    let _ = write_message(&mut client_socket, &resp).await;
                    return Err(ProxyError::TargetConnectionFailed(err_msg));
                }
            };

            // 5. Send success response to client
            let resp = Message::Response {
                success: true,
                message: "Connection established".to_string(),
            };
            write_message(&mut client_socket, &resp).await?;

            // 6. Start forwarding packets for both streams using copy_bidirectional
            println!(
                "Start bidirectional forwarding between client and {}",
                target_addr_str
            );
            match tokio::io::copy_bidirectional(&mut client_socket, &mut target_socket).await {
                Ok((bytes_sent, bytes_received)) => {
                    println!(
                        "Connection closed. Forwarded {} bytes client->target, {} bytes target->client",
                        bytes_sent, bytes_received
                    );
                }
                Err(e) => {
                    eprintln!("Error during copying bidirectional: {:?}", e);
                    return Err(ProxyError::Io(e));
                }
            }
        }
        Protocol::Udp => {
            let peer_ip = client_socket.peer_addr().map(|addr| addr.ip()).unwrap_or_else(|_| {
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
            });

            // 4. Open UDP connection to target server
            let target_addr_str = format!("{}:{}", target_addr, target_port);
            let target_socket = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(socket) => socket,
                Err(e) => {
                    let err_msg = format!("Failed to bind target UDP socket: {}", e);
                    let resp = Message::Response {
                        success: false,
                        message: err_msg.clone(),
                    };
                    let _ = write_message(&mut client_socket, &resp).await;
                    return Err(ProxyError::TargetConnectionFailed(err_msg));
                }
            };
            if let Err(e) = target_socket.connect(&target_addr_str).await {
                let err_msg = format!(
                    "Failed to connect target UDP socket to {}: {}",
                    target_addr_str, e
                );
                let resp = Message::Response {
                    success: false,
                    message: err_msg.clone(),
                };
                let _ = write_message(&mut client_socket, &resp).await;
                return Err(ProxyError::TargetConnectionFailed(err_msg));
            }

            let session_id = rand::random::<u32>();
            let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

            let target_socket = Arc::new(target_socket);
            let session = UdpSession {
                target_socket: target_socket.clone(),
                client_udp_addr: None,
                expected_client_ip: peer_ip,
                target_addr_str: target_addr_str.clone(),
                shutdown_tx,
            };

            // Register session
            {
                let mut reg = udp_registry.lock().await;
                reg.insert(session_id, session);
            }

            // Define session guard for RAII cleanup
            let _guard = UdpSessionGuard {
                session_id,
                registry: udp_registry.clone(),
            };

            // 5. Send success response with session_id to client
            let resp = Message::Response {
                success: true,
                message: session_id.to_string(),
            };
            write_message(&mut client_socket, &resp).await?;

            // Spawn target receiver task to forward target UDP responses back to client
            let target_socket_clone = target_socket.clone();
            let server_udp_socket_clone = server_udp_socket.clone();
            let udp_registry_clone = udp_registry.clone();

            tokio::spawn(async move {
                let mut target_buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        res = target_socket_clone.recv(&mut target_buf) => {
                            match res {
                                Ok(n) => {
                                    let client_addr_opt = {
                                        let reg = udp_registry_clone.lock().await;
                                        reg.get(&session_id).and_then(|s| s.client_udp_addr)
                                    };

                                    if let Some(client_addr) = client_addr_opt {
                                        let mut encap_pkt = Vec::with_capacity(4 + n);
                                        encap_pkt.extend_from_slice(&session_id.to_be_bytes());
                                        encap_pkt.extend_from_slice(&target_buf[..n]);

                                        if let Err(e) = server_udp_socket_clone.send_to(&encap_pkt, client_addr).await {
                                            eprintln!("Failed to send target UDP response to client {}: {:?}", client_addr, e);
                                        }
                                    }
                                }
                                Err(e) => {
                                    eprintln!("Error receiving from target UDP socket for session {}: {:?}", session_id, e);
                                    if e.kind() == std::io::ErrorKind::NotConnected || e.kind() == std::io::ErrorKind::BrokenPipe {
                                        break;
                                    }
                                    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                                }
                            }
                        }
                        _ = &mut shutdown_rx => {
                            break;
                        }
                    }
                }
            });

            // 6. Monitor TCP control connection for closure
            let mut buf = [0u8; 1024];
            loop {
                match client_socket.read(&mut buf).await {
                    Ok(0) => break,  // EOF
                    Ok(_) => {}      // Ignore
                    Err(_) => break, // Error
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::UserConfig;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_proxy_server_success() {
        // 1. Start mock target server
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello");
            socket.write_all(b"world").await.unwrap();
        });

        // 2. Prepare mock config
        let mut users = HashMap::new();
        users.insert(
            "alice".to_string(),
            UserConfig {
                key: "secret".to_string(),
            },
        );
        let server_config = ServerConfig {
            bind_addrport: "127.0.0.1:0".to_string(),
            users,
        };

        // 3. Start proxy server handler on a mock listener
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let server_config_clone = server_config.clone();
        tokio::spawn(async move {
            let (socket, _) = proxy_listener.accept().await.unwrap();
            let dummy_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let dummy_registry = Arc::new(Mutex::new(HashMap::new()));
            let _ = handle_connection(socket, server_config_clone, dummy_udp, dummy_registry).await;
        });

        // 4. Client connects to proxy
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        // 5. Send NewStream message
        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "secret".to_string(),
            target_addr: target_addr.ip().to_string(),
            target_port: target_addr.port(),
            protocol: Protocol::Tcp,
        };
        write_message(&mut client, &handshake).await.unwrap();

        // 6. Read Response
        let resp = read_message(&mut client).await.unwrap();
        match resp {
            Message::Response { success, message } => {
                assert!(success, "Handshake failed: {}", message);
            }
            _ => panic!("Expected Message::Response"),
        }

        // 7. Test data forwarding
        client.write_all(b"hello").await.unwrap();
        let mut response_buf = [0u8; 1024];
        let n = client.read(&mut response_buf).await.unwrap();
        assert_eq!(&response_buf[..n], b"world");
    }

    #[tokio::test]
    async fn test_proxy_server_auth_failure() {
        // Prepare mock config
        let mut users = HashMap::new();
        users.insert(
            "alice".to_string(),
            UserConfig {
                key: "secret".to_string(),
            },
        );
        let server_config = ServerConfig {
            bind_addrport: "127.0.0.1:0".to_string(),
            users,
        };

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let server_config_clone = server_config.clone();
        tokio::spawn(async move {
            let (socket, _) = proxy_listener.accept().await.unwrap();
            let dummy_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let dummy_registry = Arc::new(Mutex::new(HashMap::new()));
            let res = handle_connection(socket, server_config_clone, dummy_udp, dummy_registry).await;
            assert!(matches!(res, Err(ProxyError::AuthenticationFailed(_))));
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "wrong_secret".to_string(),
            target_addr: "127.0.0.1".to_string(),
            target_port: 9999,
            protocol: Protocol::Tcp,
        };
        write_message(&mut client, &handshake).await.unwrap();

        let resp = read_message(&mut client).await.unwrap();
        match resp {
            Message::Response { success, message } => {
                assert!(!success);
                assert!(message.contains("Invalid username or authentication key"));
            }
            _ => panic!("Expected Message::Response"),
        }
    }

    #[tokio::test]
    async fn test_proxy_server_target_connect_failure() {
        // Prepare mock config
        let mut users = HashMap::new();
        users.insert(
            "alice".to_string(),
            UserConfig {
                key: "secret".to_string(),
            },
        );
        let server_config = ServerConfig {
            bind_addrport: "127.0.0.1:0".to_string(),
            users,
        };

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let server_config_clone = server_config.clone();
        tokio::spawn(async move {
            let (socket, _) = proxy_listener.accept().await.unwrap();
            let dummy_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let dummy_registry = Arc::new(Mutex::new(HashMap::new()));
            let res = handle_connection(socket, server_config_clone, dummy_udp, dummy_registry).await;
            assert!(matches!(res, Err(ProxyError::TargetConnectionFailed(_))));
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "secret".to_string(),
            target_addr: "127.0.0.1".to_string(),
            target_port: 9999,
            protocol: Protocol::Tcp,
        };
        write_message(&mut client, &handshake).await.unwrap();

        let resp = read_message(&mut client).await.unwrap();
        match resp {
            Message::Response { success, message } => {
                assert!(!success);
                assert!(message.contains("Failed to connect to target"));
            }
            _ => panic!("Expected Message::Response"),
        }
    }

    #[tokio::test]
    async fn test_proxy_server_udp_success() {
        // 1. Start mock UDP target server
        let target_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_socket.local_addr().unwrap();
        let packets_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let packets_received_clone = packets_received.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = target_socket.recv_from(&mut buf).await {
                packets_received_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(&buf[..n], b"hello udp");
                target_socket.send_to(b"world udp", peer).await.unwrap();
            }
        });

        // 2. Prepare mock config
        let mut users = HashMap::new();
        users.insert(
            "alice".to_string(),
            UserConfig {
                key: "secret".to_string(),
            },
        );
        let server_config = ServerConfig {
            bind_addrport: "127.0.0.1:0".to_string(),
            users,
        };

        // 3. Start proxy server handler on a mock listener
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let server_udp_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_udp_addr = server_udp_socket.local_addr().unwrap();
        let udp_registry: UdpSessionRegistry = Arc::new(Mutex::new(HashMap::new()));

        let server_config_clone = server_config.clone();
        let server_udp_socket_clone = server_udp_socket.clone();
        let udp_registry_clone = udp_registry.clone();
        tokio::spawn(async move {
            let (socket, _) = proxy_listener.accept().await.unwrap();
            let _ = handle_connection(
                socket,
                server_config_clone,
                server_udp_socket_clone,
                udp_registry_clone,
            )
            .await;
        });

        // Spawn global UDP receiver task for test
        let server_udp_socket_clone2 = server_udp_socket.clone();
        let udp_registry_clone2 = udp_registry.clone();
        tokio::spawn(async move {
            run_global_udp_receiver(server_udp_socket_clone2, udp_registry_clone2).await;
        });

        // 4. Client connects to proxy control port
        let mut client_tcp = TcpStream::connect(proxy_addr).await.unwrap();

        // 5. Send NewStream message (UDP protocol)
        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "secret".to_string(),
            target_addr: target_addr.ip().to_string(),
            target_port: target_addr.port(),
            protocol: Protocol::Udp,
        };
        write_message(&mut client_tcp, &handshake).await.unwrap();

        // 6. Read Response to get session ID
        let resp = read_message(&mut client_tcp).await.unwrap();
        let session_id = match resp {
            Message::Response { success: true, message } => message.parse::<u32>().unwrap(),
            _ => panic!("Expected successful Message::Response with session ID"),
        };

        // 7. Client sends UDP packet to server_udp_addr
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"hello udp";
        let mut encap_pkt = Vec::with_capacity(4 + payload.len());
        encap_pkt.extend_from_slice(&session_id.to_be_bytes());
        encap_pkt.extend_from_slice(payload);

        client_udp.send_to(&encap_pkt, server_udp_addr).await.unwrap();

        // 8. Client receives UDP response
        let mut resp_buf = [0u8; 1024];
        let (n, _) = client_udp.recv_from(&mut resp_buf).await.unwrap();
        assert!(n >= 4);
        let resp_session_id = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
        assert_eq!(resp_session_id, session_id);
        assert_eq!(&resp_buf[4..n], b"world udp");

        // 9. Client sends UDP keepalive packet (4 bytes, only session_id)
        let keepalive_pkt = session_id.to_be_bytes().to_vec();
        client_udp.send_to(&keepalive_pkt, server_udp_addr).await.unwrap();

        // 10. Wait a bit and check that target server did not receive any new packets (still 1 received)
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        assert_eq!(packets_received.load(std::sync::atomic::Ordering::Relaxed), 1);

        // 11. Check that client_udp_addr in registry is updated and set to client_udp's local address
        let reg = udp_registry.lock().await;
        let session = reg.get(&session_id).unwrap();
        assert_eq!(session.client_udp_addr.unwrap().port(), client_udp.local_addr().unwrap().port());
    }
}
