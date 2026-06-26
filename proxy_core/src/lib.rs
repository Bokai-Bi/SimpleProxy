#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Represents all protocol messages transferred over the control connection.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Client initiates connection requesting transparent forwarding.
    NewStream {
        username: String,
        key: String,
        target_addr: String,
        target_port: u16,
        protocol: Protocol,
    },
    /// Server handshake response indicating success or failure.
    Response { success: bool, message: String },
    /// Optional structured data frame, retained for future extensions (e.g., multiplexing).
    Data(Vec<u8>),
}

/// Custom error types for proxy connection, parsing, and framing.
#[derive(Error, Debug)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization/Deserialization error: {0}")]
    Serialization(#[from] postcard::Error),

    #[error("Message too large: {0} bytes")]
    MessageTooLarge(usize),

    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("Target connection failed: {0}")]
    TargetConnectionFailed(String),

    #[error("Invalid handshake message received")]
    InvalidHandshake,
}

/// Writes a serialized message prefixed by its length (u32, big-endian) to the writer.
pub async fn write_message<W>(writer: &mut W, msg: &Message) -> Result<(), ProxyError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = postcard::to_stdvec(msg)?;
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a message from the reader, expecting a 4-byte big-endian length prefix.
/// Limits message size to 10 MB to prevent resource exhaustion attacks.
pub async fn read_message<R>(reader: &mut R) -> Result<Message, ProxyError>
where
    R: AsyncRead + Unpin,
{
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;

    const MAX_MESSAGE_SIZE: usize = 10 * 1024; // 10 KB
    if len > MAX_MESSAGE_SIZE {
        return Err(ProxyError::MessageTooLarge(len));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let msg = postcard::from_bytes(&buf)?;
    Ok(msg)
}

/// Server configuration containing binding address and user credentials.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub bind_addrport: String,
    pub users: HashMap<String, UserConfig>,
}

/// User credentials representation inside server settings.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct UserConfig {
    pub key: String,
}

/// Client configuration containing proxy server address, credentials, and target settings.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub server_addr: String,
    pub username: String,
    pub key: String,
    pub target_addr: String,
    pub target_port: u16,
}

impl ServerConfig {
    /// Loads ServerConfig from a TOML file.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, std::io::Error> {
        let content = fs::read_to_string(path)?;
        toml::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

impl ClientConfig {
    /// Loads ClientConfig from a TOML file.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, std::io::Error> {
        let content = fs::read_to_string(path)?;
        toml::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_message_roundtrip() {
        let msg = Message::NewStream {
            username: "alice".to_string(),
            key: "secret_key".to_string(),
            target_addr: "127.0.0.1".to_string(),
            target_port: 8080,
            protocol: Protocol::Tcp,
        };

        let mut buffer = Vec::new();
        write_message(&mut buffer, &msg).await.unwrap();

        let mut reader = Cursor::new(buffer);
        let decoded = read_message(&mut reader).await.unwrap();

        assert_eq!(msg, decoded);
    }

    #[tokio::test]
    async fn test_response_roundtrip() {
        let msg = Message::Response {
            success: true,
            message: "Authentication successful".to_string(),
        };

        let mut buffer = Vec::new();
        write_message(&mut buffer, &msg).await.unwrap();

        let mut reader = Cursor::new(buffer);
        let decoded = read_message(&mut reader).await.unwrap();

        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_server_config_parse() {
        let toml_content = r#"
            bind_addrport = "127.0.0.1:8080"
            
            [users.alice]
            key = "alice_secret"
            
            [users.bob]
            key = "bob_secret"
        "#;
        let config: ServerConfig = toml::from_str(toml_content).unwrap();
        assert_eq!(config.bind_addrport, "127.0.0.1:8080");
        assert_eq!(config.users.get("alice").unwrap().key, "alice_secret");
        assert_eq!(config.users.get("bob").unwrap().key, "bob_secret");
    }

    #[test]
    fn test_client_config_parse() {
        let toml_content = r#"
            server_addr = "127.0.0.1:8080"
            username = "alice"
            key = "alice_secret"
            target_addr = "example.com"
            target_port = 443
        "#;
        let config: ClientConfig = toml::from_str(toml_content).unwrap();
        assert_eq!(config.server_addr, "127.0.0.1:8080");
        assert_eq!(config.username, "alice");
        assert_eq!(config.key, "alice_secret");
        assert_eq!(config.target_addr, "example.com");
        assert_eq!(config.target_port, 443);
    }
}
