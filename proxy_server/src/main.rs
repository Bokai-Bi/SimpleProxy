#![deny(unsafe_code)]

use proxy_core::{Message, ProxyError, ServerConfig, read_message, write_message};
use std::env;
use std::process;
use tokio::net::{TcpListener, TcpStream};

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

    loop {
        match listener.accept().await {
            Ok((socket, peer_addr)) => {
                println!("Accepted connection from {}", peer_addr);
                let config = config.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(socket, config).await {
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
) -> Result<(), ProxyError> {
    // 1. Read message from client
    let msg = read_message(&mut client_socket).await?;

    // 2. Expect NewStream message
    let (username, key, target_addr, target_port) = match msg {
        Message::NewStream {
            username,
            key,
            target_addr,
            target_port,
        } => (username, key, target_addr, target_port),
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
            let _ = handle_connection(socket, server_config_clone).await;
        });

        // 4. Client connects to proxy
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        // 5. Send NewStream message
        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "secret".to_string(),
            target_addr: target_addr.ip().to_string(),
            target_port: target_addr.port(),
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
            let res = handle_connection(socket, server_config_clone).await;
            assert!(matches!(res, Err(ProxyError::AuthenticationFailed(_))));
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "wrong_secret".to_string(),
            target_addr: "127.0.0.1".to_string(),
            target_port: 9999,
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
            let res = handle_connection(socket, server_config_clone).await;
            assert!(matches!(res, Err(ProxyError::TargetConnectionFailed(_))));
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        // Let's use an address/port that is highly likely to fail connection quickly (e.g. 127.0.0.1:9999).
        // Since we are not listening on port 9999 on localhost, TcpStream::connect will fail.
        let handshake = Message::NewStream {
            username: "alice".to_string(),
            key: "secret".to_string(),
            target_addr: "127.0.0.1".to_string(),
            target_port: 9999,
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
}
