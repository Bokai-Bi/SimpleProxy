use proxy_core::{ClientConfig, Message, Protocol, ProxyError, read_message, write_message};
use std::collections::HashMap;
use std::env;
use std::net::{Ipv4Addr, SocketAddr};
use std::process;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::sync::mpsc;
use tun_rs::DeviceBuilder;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FiveTuple {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    protocol: Protocol,
}

struct Registry {
    tcp_streams: HashMap<FiveTuple, mpsc::Sender<Vec<u8>>>,
    udp_streams: HashMap<FiveTuple, mpsc::Sender<Vec<u8>>>,
    udp_tuple_to_id: HashMap<FiveTuple, u32>,
    udp_id_to_tuple: HashMap<u32, (FiveTuple, Arc<Mutex<tokio::time::Instant>>)>,
}

/// Represents the registry for tracking active streams.
type StreamRegistry = Arc<Mutex<Registry>>;

enum ParsedPacket {
    Tcp {
        five_tuple: FiveTuple,
        syn: bool,
    },
    Udp {
        five_tuple: FiveTuple,
        payload: Vec<u8>,
    },
}

fn parse_packet(buf: &[u8]) -> Option<ParsedPacket> {
    let sliced = etherparse::SlicedPacket::from_ip(buf).ok()?;

    let ip_header = match sliced.net? {
        etherparse::InternetSlice::Ipv4(ipv4) => ipv4,
        _ => return None, // Only handle IPv4
    };

    let src_ip = ip_header.header().source_addr().octets();
    let dst_ip = ip_header.header().destination_addr().octets();

    match sliced.transport? {
        etherparse::TransportSlice::Tcp(tcp) => {
            let src_port = tcp.source_port();
            let dst_port = tcp.destination_port();
            let syn = tcp.syn();
            Some(ParsedPacket::Tcp {
                five_tuple: FiveTuple {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol: Protocol::Tcp,
                },
                syn,
            })
        }
        etherparse::TransportSlice::Udp(udp) => {
            let src_port = udp.source_port();
            let dst_port = udp.destination_port();
            Some(ParsedPacket::Udp {
                five_tuple: FiveTuple {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol: Protocol::Udp,
                },
                payload: udp.payload().to_vec(),
            })
        }
        _ => None,
    }
}

fn build_tcp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    rst: bool,
    fin: bool,
    psh: bool,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_header = etherparse::TcpHeader {
        source_port: src_port,
        destination_port: dst_port,
        sequence_number: seq,
        acknowledgment_number: ack,
        syn,
        ack: ack_flag,
        rst,
        fin,
        psh,
        window_size: 64240,
        ..Default::default()
    };

    let builder = etherparse::PacketBuilder::ipv4(src_ip, dst_ip, 64)
        .tcp_header(tcp_header);

    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, payload).unwrap();
    buf
}

async fn establish_proxy_connection(
    config: &ClientConfig,
    target_addr: &str,
    target_port: u16,
    protocol: Protocol,
) -> Result<(TcpStream, String), ProxyError> {
    let mut stream = TcpStream::connect(&config.server_addr).await?;
    let msg = Message::NewStream {
        username: config.username.clone(),
        key: config.key.clone(),
        target_addr: target_addr.to_string(),
        target_port,
        protocol,
    };
    write_message(&mut stream, &msg).await?;
    let resp = read_message(&mut stream).await?;
    match resp {
        Message::Response { success: true, message } => Ok((stream, message)),
        Message::Response {
            success: false,
            message,
        } => Err(ProxyError::AuthenticationFailed(message)),
        _ => Err(ProxyError::InvalidHandshake),
    }
}

async fn handle_stream(
    dev: Arc<tun_rs::AsyncDevice>,
    five_tuple: FiveTuple,
    mut rx: mpsc::Receiver<Vec<u8>>,
    config: ClientConfig,
    registry: StreamRegistry,
) {
    let src_ip = five_tuple.src_ip;
    let dst_ip = five_tuple.dst_ip;
    let src_port = five_tuple.src_port;
    let dst_port = five_tuple.dst_port;

    // 1. Wait for SYN packet from the channel to initialize
    let first_packet = match rx.recv().await {
        Some(p) => p,
        None => return,
    };

    let sliced = match etherparse::SlicedPacket::from_ip(&first_packet) {
        Ok(s) => s,
        Err(_) => {
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
    };

    let tcp_slice = match sliced.transport.and_then(|t| match t {
        etherparse::TransportSlice::Tcp(tcp) => Some(tcp),
        _ => None,
    }) {
        Some(tcp) => tcp,
        None => {
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
    };

    if !tcp_slice.syn() {
        // Not a SYN packet, ignore and abort
        remove_from_registry(&registry, &five_tuple).await;
        return;
    }

    let host_seq = tcp_slice.sequence_number();
    let mut our_seq = rand::random::<u32>(); // Random initial sequence number
    let mut expected_host_seq = host_seq.wrapping_add(1);

    // Reply with SYN-ACK packet back to the host (swap src and dst IPs/ports)
    let syn_ack = build_tcp_packet(
        dst_ip,
        src_ip,
        dst_port,
        src_port,
        our_seq,
        expected_host_seq,
        true,  // syn
        true,  // ack
        false, // rst
        false, // fin
        false, // psh
        &[],
    );

    if let Err(e) = dev.send(&syn_ack).await {
        eprintln!("Failed to send SYN-ACK: {:?}", e);
        remove_from_registry(&registry, &five_tuple).await;
        return;
    }
    our_seq = our_seq.wrapping_add(1);

    // 2. Connect to the proxy server
    // If target IP matches the local TUN IP (e.g. 10.0.0.1), use the configured target address from TOML
    let target_ip_str = format!("{}.{}.{}.{}", dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]);
    let (target_addr, target_port) = if target_ip_str == "10.0.0.1" {
        (config.target_addr.clone(), config.target_port)
    } else {
        (target_ip_str, dst_port)
    };

    println!(
        "Connecting to proxy for target {}:{}...",
        target_addr, target_port
    );
    let (proxy_stream, _) = match establish_proxy_connection(&config, &target_addr, target_port, Protocol::Tcp).await {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Failed to establish proxy connection: {:?}", e);
            // Send RST packet to host to reject the connection
            let rst = build_tcp_packet(
                dst_ip,
                src_ip,
                dst_port,
                src_port,
                our_seq,
                expected_host_seq,
                false, // syn
                true,  // ack
                true,  // rst
                false, // fin
                false, // psh
                &[],
            );
            let _ = dev.send(&rst).await;
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
    };

    // 3. Wait for host ACK packet to complete the handshake
    let mut handshake_completed = false;
    let mut early_data_buffer = Vec::new();

    while let Some(packet_bytes) = rx.recv().await {
        let sliced = match etherparse::SlicedPacket::from_ip(&packet_bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let tcp_slice = match sliced.transport.and_then(|t| match t {
            etherparse::TransportSlice::Tcp(tcp) => Some(tcp),
            _ => None,
        }) {
            Some(tcp) => tcp,
            None => continue,
        };

        if tcp_slice.rst() {
            // RST received
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
        if tcp_slice.ack() && tcp_slice.acknowledgment_number() == our_seq && tcp_slice.sequence_number() == expected_host_seq {
            handshake_completed = true;
            let payload = tcp_slice.payload();
            // If the handshake ACK has payload, buffer it
            if !payload.is_empty() {
                early_data_buffer.extend_from_slice(payload);
                expected_host_seq = expected_host_seq.wrapping_add(payload.len() as u32);
            }
            break;
        }
    }

    if !handshake_completed {
        remove_from_registry(&registry, &five_tuple).await;
        return;
    }

    println!(
        "TCP connection established locally and proxied to {}:{}",
        target_addr, target_port
    );

    // 4. Split proxy stream and forward bidirectional
    let (proxy_reader, proxy_writer) = proxy_stream.into_split();

    // We wrap the write side in a BufWriter to optimize write operations
    let mut proxy_writer = tokio::io::BufWriter::new(proxy_writer);

    // Write any early data buffered during handshake setup
    if !early_data_buffer.is_empty() {
        if let Err(e) = proxy_writer.write_all(&early_data_buffer).await {
            eprintln!("Failed to write early buffered data to proxy: {:?}", e);
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
        if let Err(e) = proxy_writer.flush().await {
            eprintln!("Failed to flush early buffered data to proxy: {:?}", e);
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
    }

    let dev_clone = dev.clone();
    let registry_clone = registry.clone();

    // Task A: Host to Proxy
    let host_to_proxy = async move {
        while let Some(packet_bytes) = rx.recv().await {
            let sliced = match etherparse::SlicedPacket::from_ip(&packet_bytes) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let tcp_slice = match sliced.transport.and_then(|t| match t {
                etherparse::TransportSlice::Tcp(tcp) => Some(tcp),
                _ => None,
            }) {
                Some(tcp) => tcp,
                None => continue,
            };

            if tcp_slice.rst() {
                // RST received
                break;
            }
            if tcp_slice.fin() {
                // FIN received
                expected_host_seq = expected_host_seq.wrapping_add(1);
                // Send FIN-ACK back
                let fin_ack = build_tcp_packet(
                    dst_ip,
                    src_ip,
                    dst_port,
                    src_port,
                    our_seq,
                    expected_host_seq,
                    false, // syn
                    true,  // ack
                    false, // rst
                    true,  // fin
                    false, // psh
                    &[],
                );
                let _ = dev_clone.send(&fin_ack).await;
                let _ = proxy_writer.shutdown().await;
                break;
            }
            let payload = tcp_slice.payload();
            if !payload.is_empty() {
                if tcp_slice.sequence_number() == expected_host_seq {
                    if let Err(e) = proxy_writer.write_all(payload).await {
                        eprintln!("Failed to write to proxy socket: {:?}", e);
                        break;
                    }
                    if let Err(e) = proxy_writer.flush().await {
                        eprintln!("Failed to flush proxy socket: {:?}", e);
                        break;
                    }
                    expected_host_seq = expected_host_seq.wrapping_add(payload.len() as u32);

                    // Send TCP ACK back to host
                    let ack_pkt = build_tcp_packet(
                        dst_ip,
                        src_ip,
                        dst_port,
                        src_port,
                        our_seq,
                        expected_host_seq,
                        false, // syn
                        true,  // ack
                        false, // rst
                        false, // fin
                        false, // psh
                        &[],
                    );
                    if let Err(e) = dev_clone.send(&ack_pkt).await {
                        eprintln!("Failed to send ACK packet: {:?}", e);
                        break;
                    }
                }
            }
        }
    };

    // Task B: Proxy to Host
    let proxy_to_host = async move {
        let mut buf = vec![0u8; 1400];
        let mut proxy_reader = tokio::io::BufReader::new(proxy_reader); // Buffer read operations
        loop {
            match proxy_reader.read(&mut buf).await {
                Ok(0) => {
                    // EOF from proxy: send FIN to host
                    let fin = build_tcp_packet(
                        dst_ip,
                        src_ip,
                        dst_port,
                        src_port,
                        our_seq,
                        expected_host_seq,
                        false, // syn
                        true,  // ack
                        false, // rst
                        true,  // fin
                        false, // psh
                        &[],
                    );
                    let _ = dev.send(&fin).await;
                    break;
                }
                Ok(n) => {
                    let data = &buf[..n];
                    let pkt = build_tcp_packet(
                        dst_ip,
                        src_ip,
                        dst_port,
                        src_port,
                        our_seq,
                        expected_host_seq,
                        false, // syn
                        true,  // ack
                        false, // rst
                        false, // fin
                        true,  // psh
                        data,
                    );
                    if let Err(e) = dev.send(&pkt).await {
                        eprintln!("Failed to send data packet to host: {:?}", e);
                        break;
                    }
                    our_seq = our_seq.wrapping_add(n as u32);
                }
                Err(e) => {
                    eprintln!("Error reading from proxy stream: {:?}", e);
                    break;
                }
            }
        }
    };

    tokio::join!(host_to_proxy, proxy_to_host);

    remove_from_registry(&registry_clone, &five_tuple).await;
    println!(
        "Stream closed: {}:{} -> {}:{}",
        format!("{}.{}.{}.{}", src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
        src_port,
        target_addr,
        target_port
    );
}

async fn remove_from_registry(registry: &StreamRegistry, five_tuple: &FiveTuple) {
    let mut reg = registry.lock().await;
    reg.tcp_streams.remove(five_tuple);
}

async fn remove_udp_from_registry(
    registry: &StreamRegistry,
    five_tuple: &FiveTuple,
    session_id: u32,
) {
    let mut reg = registry.lock().await;
    reg.udp_streams.remove(five_tuple);
    reg.udp_tuple_to_id.remove(five_tuple);
    if session_id != 0 {
        reg.udp_id_to_tuple.remove(&session_id);
    }
}

struct UdpClientSessionGuard {
    five_tuple: FiveTuple,
    session_id: u32,
    registry: StreamRegistry,
}

impl Drop for UdpClientSessionGuard {
    fn drop(&mut self) {
        let registry = self.registry.clone();
        let five_tuple = self.five_tuple;
        let session_id = self.session_id;
        tokio::spawn(async move {
            remove_udp_from_registry(&registry, &five_tuple, session_id).await;
        });
    }
}

fn build_udp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let builder = etherparse::PacketBuilder::ipv4(src_ip, dst_ip, 64)
        .udp(src_port, dst_port);
    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, payload).unwrap();
    buf
}
async fn handle_udp_stream(
    _dev: Arc<tun_rs::AsyncDevice>,
    five_tuple: FiveTuple,
    mut rx: mpsc::Receiver<Vec<u8>>,
    config: ClientConfig,
    registry: StreamRegistry,
    client_udp_socket: Arc<UdpSocket>,
    server_udp_addr: SocketAddr,
) {
    let src_ip = five_tuple.src_ip;
    let dst_ip = five_tuple.dst_ip;
    let src_port = five_tuple.src_port;
    let dst_port = five_tuple.dst_port;

    let target_ip_str = format!("{}.{}.{}.{}", dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]);
    let (target_addr, target_port) = if target_ip_str == "10.0.0.1" {
        (config.target_addr.clone(), config.target_port)
    } else {
        (target_ip_str, dst_port)
    };

    println!(
        "Connecting to proxy for target UDP {}:{}...",
        target_addr, target_port
    );
    let (mut tcp_stream, session_id_str) = match establish_proxy_connection(&config, &target_addr, target_port, Protocol::Udp).await {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Failed to establish UDP proxy connection: {:?}", e);
            remove_udp_from_registry(&registry, &five_tuple, 0).await;
            return;
        }
    };

    let session_id = match session_id_str.parse::<u32>() {
        Ok(id) => id,
        Err(e) => {
            eprintln!("Failed to parse session ID '{}': {:?}", session_id_str, e);
            remove_udp_from_registry(&registry, &five_tuple, 0).await;
            return;
        }
    };

    println!(
        "UDP session established with ID {} for {}:{}",
        session_id, target_addr, target_port
    );

    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));

    // Register session mappings
    {
        let mut reg = registry.lock().await;
        reg.udp_tuple_to_id.insert(five_tuple, session_id);
        reg.udp_id_to_tuple.insert(session_id, (five_tuple, last_activity.clone()));
    }

    // Initialize drop guard for automatic session cleanup
    let _guard = UdpClientSessionGuard {
        five_tuple,
        session_id,
        registry: registry.clone(),
    };

    let mut check_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    let mut keepalive_interval = tokio::time::interval(tokio::time::Duration::from_secs(15));
    let mut dummy_buf = [0u8; 1];

    loop {
        tokio::select! {
            // Receive UDP payload from host (via channel)
            payload_opt = rx.recv() => {
                match payload_opt {
                    Some(payload) => {
                        {
                            let mut lock = last_activity.lock().await;
                            *lock = tokio::time::Instant::now();
                        }
                        let mut encap_pkt = Vec::with_capacity(4 + payload.len());
                        encap_pkt.extend_from_slice(&session_id.to_be_bytes());
                        encap_pkt.extend_from_slice(&payload);

                        if let Err(e) = client_udp_socket.send_to(&encap_pkt, server_udp_addr).await {
                            eprintln!("Failed to send UDP payload to proxy server: {:?}", e);
                            break;
                        }
                    }
                    None => {
                        break;
                    }
                }
            }
            // Monitor TCP control connection
            res = tcp_stream.read(&mut dummy_buf) => {
                match res {
                    Ok(0) => {
                        println!("TCP control connection closed by proxy server");
                        break;
                    }
                    Err(e) => {
                        eprintln!("TCP control connection error: {:?}", e);
                        break;
                    }
                    _ => {}
                }
            }
            // UDP NAT Keepalive
            _ = keepalive_interval.tick() => {
                let last = { *last_activity.lock().await };
                if last.elapsed() >= tokio::time::Duration::from_secs(15) {
                    let encap_pkt = session_id.to_be_bytes().to_vec();
                    if let Err(e) = client_udp_socket.send_to(&encap_pkt, server_udp_addr).await {
                        eprintln!("Failed to send UDP keepalive packet: {:?}", e);
                    }
                }
            }
            // Inactivity check
            _ = check_interval.tick() => {
                let last = { *last_activity.lock().await };
                if last.elapsed() >= tokio::time::Duration::from_secs(60) {
                    println!("UDP session {} timed out due to inactivity", session_id);
                    break;
                }
            }
        }
    }

    println!(
        "UDP session closed: {}:{} -> {}:{}",
        format!("{}.{}.{}.{}", src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
        src_port,
        target_addr,
        target_port
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <config.toml>", args[0]);
        process::exit(1);
    }
    let config_path = &args[1];

    let config = ClientConfig::from_file(config_path)?;
    println!(
        "Client configuration loaded. Server: {}",
        config.server_addr
    );

    // Resolve server's UDP address
    let server_udp_addrs = tokio::net::lookup_host(&config.server_addr)
        .await?
        .collect::<Vec<_>>();
    let server_udp_addr = server_udp_addrs.first().copied().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "Could not resolve server address",
        )
    })?;

    // Create the TUN interface. Assigning 10.0.0.1 with subnet mask prefix /24.
    let dev = DeviceBuilder::new()
        .name("ProxyTUN")
        .ipv4(Ipv4Addr::new(10, 0, 0, 1), 24, None)
        .build_async()?;

    let dev = Arc::new(dev);
    println!("TUN device 'ProxyTUN' created successfully with IP 10.0.0.1");

    let registry: StreamRegistry = Arc::new(Mutex::new(Registry {
        tcp_streams: HashMap::new(),
        udp_streams: HashMap::new(),
        udp_tuple_to_id: HashMap::new(),
        udp_id_to_tuple: HashMap::new(),
    }));

    // Bind client global UDP socket
    let client_udp_socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    println!("Client UDP socket bound to {}", client_udp_socket.local_addr()?);

    // Spawn client global UDP socket receiver task
    let client_udp_socket_clone = client_udp_socket.clone();
    let registry_clone = registry.clone();
    let dev_clone = dev.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match client_udp_socket_clone.recv_from(&mut buf).await {
                Ok((n, from_addr)) => {
                    if from_addr != server_udp_addr {
                        continue; // Ignore packets from unauthorized sources
                    }
                    if n < 4 {
                        continue;
                    }
                    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let payload = &buf[4..n];

                    let five_tuple_opt = {
                        let reg = registry_clone.lock().await;
                        if let Some((five_tuple, last_activity)) = reg.udp_id_to_tuple.get(&session_id) {
                            {
                                let mut lock = last_activity.lock().await;
                                *lock = tokio::time::Instant::now();
                            }
                            Some(*five_tuple)
                        } else {
                            None
                        }
                    };

                    if let Some(five_tuple) = five_tuple_opt {
                        let pkt = build_udp_packet(
                            five_tuple.dst_ip,
                            five_tuple.src_ip,
                            five_tuple.dst_port,
                            five_tuple.src_port,
                            payload,
                        );
                        if let Err(e) = dev_clone.send(&pkt).await {
                            eprintln!("Failed to send UDP packet to TUN device: {:?}", e);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error reading from client UDP socket: {:?}", e);
                    break;
                }
            }
        }
    });

    let mut buf = vec![0u8; 2048];
    loop {
        match dev.recv(&mut buf).await {
            Ok(n) => {
                let packet_bytes = &buf[..n];
                if let Some(parsed) = parse_packet(packet_bytes) {
                    match parsed {
                        ParsedPacket::Tcp { five_tuple, syn } => {
                            let mut reg = registry.lock().await;
                            if let Some(tx) = reg.tcp_streams.get(&five_tuple) {
                                if tx.send(packet_bytes.to_vec()).await.is_err() {
                                    reg.tcp_streams.remove(&five_tuple);
                                }
                            } else if syn {
                                let (tx, rx) = mpsc::channel(100);
                                reg.tcp_streams.insert(five_tuple, tx.clone());
                                let _ = tx.send(packet_bytes.to_vec()).await;

                                tokio::spawn(handle_stream(
                                    dev.clone(),
                                    five_tuple,
                                    rx,
                                    config.clone(),
                                    registry.clone(),
                                ));
                            }
                        }
                        ParsedPacket::Udp { five_tuple, payload } => {
                            let mut reg = registry.lock().await;
                            let mut has_sender = false;
                            if let Some(tx) = reg.udp_streams.get(&five_tuple) {
                                if tx.send(payload.clone()).await.is_ok() {
                                    has_sender = true;
                                } else {
                                    reg.udp_streams.remove(&five_tuple);
                                }
                            }

                            if !has_sender {
                                let (tx, rx) = mpsc::channel(100);
                                reg.udp_streams.insert(five_tuple, tx.clone());
                                let _ = tx.send(payload).await;

                                tokio::spawn(handle_udp_stream(
                                    dev.clone(),
                                    five_tuple,
                                    rx,
                                    config.clone(),
                                    registry.clone(),
                                    client_udp_socket.clone(),
                                    server_udp_addr,
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("Error receiving packet from TUN device: {:?}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_building_and_parsing() {
        let src_ip = [10, 0, 0, 2];
        let dst_ip = [10, 0, 0, 1];
        let src_port = 12345;
        let dst_port = 80;
        let seq = 100;
        let ack = 200;
        let payload = b"hello world";

        let packet = build_tcp_packet(
            src_ip, dst_ip, src_port, dst_port, seq, ack, true,  // syn
            false, // ack_flag
            false, // rst
            false, // fin
            false, // psh
            payload,
        );

        let parsed = parse_packet(&packet);
        assert!(parsed.is_some());
        let (tuple, syn) = match parsed.unwrap() {
            ParsedPacket::Tcp { five_tuple, syn } => (five_tuple, syn),
            _ => panic!("Expected TCP packet"),
        };

        assert_eq!(tuple.src_ip, src_ip);
        assert_eq!(tuple.dst_ip, dst_ip);
        assert_eq!(tuple.src_port, src_port);
        assert_eq!(tuple.dst_port, dst_port);
        assert_eq!(tuple.protocol, Protocol::Tcp);
        assert!(syn);

        let sliced = etherparse::SlicedPacket::from_ip(&packet).unwrap();
        let tcp_slice = match sliced.transport.unwrap() {
            etherparse::TransportSlice::Tcp(tcp) => tcp,
            _ => panic!("Expected TCP packet"),
        };
        assert_eq!(tcp_slice.sequence_number(), seq);
        assert_eq!(tcp_slice.acknowledgment_number(), ack);
        assert_eq!(tcp_slice.syn(), true);
        assert_eq!(tcp_slice.ack(), false);
        assert_eq!(tcp_slice.rst(), false);
        assert_eq!(tcp_slice.fin(), false);
        assert_eq!(tcp_slice.psh(), false);
        assert_eq!(tcp_slice.payload(), payload);
    }

    #[test]
    fn test_udp_building_and_parsing() {
        let src_ip = [10, 0, 0, 2];
        let dst_ip = [10, 0, 0, 1];
        let src_port = 12345;
        let dst_port = 80;
        let payload = b"hello udp";

        let packet = build_udp_packet(
            src_ip, dst_ip, src_port, dst_port, payload
        );

        let parsed = parse_packet(&packet);
        assert!(parsed.is_some());
        let (tuple, parsed_payload) = match parsed.unwrap() {
            ParsedPacket::Udp { five_tuple, payload } => (five_tuple, payload),
            _ => panic!("Expected UDP packet"),
        };

        assert_eq!(tuple.src_ip, src_ip);
        assert_eq!(tuple.dst_ip, dst_ip);
        assert_eq!(tuple.src_port, src_port);
        assert_eq!(tuple.dst_port, dst_port);
        assert_eq!(tuple.protocol, Protocol::Udp);
        assert_eq!(parsed_payload, payload);

        let sliced = etherparse::SlicedPacket::from_ip(&packet).unwrap();
        let udp_slice = match sliced.transport.unwrap() {
            etherparse::TransportSlice::Udp(udp) => udp,
            _ => panic!("Expected UDP packet"),
        };
        assert_eq!(udp_slice.source_port(), src_port);
        assert_eq!(udp_slice.destination_port(), dst_port);
        assert_eq!(udp_slice.payload(), payload);
    }

    #[test]
    fn test_checksums() {
        let src_ip = [10, 0, 0, 2];
        let dst_ip = [10, 0, 0, 1];
        let src_port = 54321;
        let dst_port = 443;
        let seq = 1234567;
        let ack = 7654321;
        let payload = b"GET / HTTP/1.1\r\n\r\n";

        let packet = build_tcp_packet(
            src_ip, dst_ip, src_port, dst_port, seq, ack, false, // syn
            true,  // ack_flag
            false, // rst
            false, // fin
            true,  // psh
            payload,
        );

        let parsed = etherparse::SlicedPacket::from_ip(&packet);
        assert!(
            parsed.is_ok(),
            "Failed to parse with etherparse: {:?}",
            parsed
        );
    }
}
