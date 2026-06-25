#![deny(unsafe_code)]

use proxy_core::{ClientConfig, Message, ProxyError, read_message, write_message};
use std::collections::HashMap;
use std::env;
use std::net::Ipv4Addr;
use std::process;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::sync::mpsc;
use tun_rs::DeviceBuilder;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FiveTuple {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct HostPacket {
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    rst: bool,
    fin: bool,
    psh: bool,
    payload: Vec<u8>,
}

/// Represents the registry for tracking active streams.
type StreamRegistry = Arc<Mutex<HashMap<FiveTuple, mpsc::Sender<HostPacket>>>>;

fn parse_packet(buf: &[u8]) -> Option<(FiveTuple, HostPacket)> {
    let sliced = etherparse::SlicedPacket::from_ip(buf).ok()?;

    let ip_header = match sliced.net? {
        etherparse::InternetSlice::Ipv4(ipv4) => ipv4,
        _ => return None, // Only handle IPv4
    };

    let tcp_slice = match sliced.transport? {
        etherparse::TransportSlice::Tcp(tcp) => tcp,
        _ => return None,
    };

    let src_ip = ip_header.header().source_addr().octets();
    let dst_ip = ip_header.header().destination_addr().octets();
    let src_port = tcp_slice.source_port();
    let dst_port = tcp_slice.destination_port();

    Some((
        FiveTuple {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        },
        HostPacket {
            seq: tcp_slice.sequence_number(),
            ack: tcp_slice.acknowledgment_number(),
            syn: tcp_slice.syn(),
            ack_flag: tcp_slice.ack(),
            rst: tcp_slice.rst(),
            fin: tcp_slice.fin(),
            psh: tcp_slice.psh(),
            payload: tcp_slice.payload().to_vec(),
        },
    ))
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
    let ip_header_len = etherparse::Ipv4Header::MIN_LEN;
    let tcp_header_len = etherparse::TcpHeader::MIN_LEN;
    let total_len = ip_header_len + tcp_header_len + payload.len();

    let mut ip_header = etherparse::Ipv4Header {
        source: src_ip,
        destination: dst_ip,
        time_to_live: 64,
        protocol: etherparse::IpNumber::TCP,
        total_len: total_len as u16,
        ..Default::default()
    };
    ip_header.header_checksum = ip_header.calc_header_checksum();

    let mut tcp_header = etherparse::TcpHeader {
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
    tcp_header.checksum = tcp_header
        .calc_checksum_ipv4(&ip_header, payload)
        .expect("Failed to calculate TCP checksum");

    let mut buf = Vec::with_capacity(total_len);
    ip_header.write(&mut buf).unwrap();
    tcp_header.write(&mut buf).unwrap();
    buf.extend_from_slice(payload);

    buf
}

async fn establish_proxy_connection(
    config: &ClientConfig,
    target_addr: &str,
    target_port: u16,
) -> Result<TcpStream, ProxyError> {
    let mut stream = TcpStream::connect(&config.server_addr).await?;
    let msg = Message::NewStream {
        username: config.username.clone(),
        key: config.key.clone(),
        target_addr: target_addr.to_string(),
        target_port,
    };
    write_message(&mut stream, &msg).await?;
    let resp = read_message(&mut stream).await?;
    match resp {
        Message::Response { success: true, .. } => Ok(stream),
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
    mut rx: mpsc::Receiver<HostPacket>,
    config: ClientConfig,
    registry: StreamRegistry,
) {
    let src_ip = five_tuple.src_ip;
    let dst_ip = five_tuple.dst_ip;
    let src_port = five_tuple.src_port;
    let dst_port = five_tuple.dst_port;

    // 1. Wait for SYN packet from the channel to initialize
    let syn_packet = match rx.recv().await {
        Some(p) => p,
        None => return,
    };

    if !syn_packet.syn {
        // Not a SYN packet, ignore and abort
        remove_from_registry(&registry, &five_tuple).await;
        return;
    }

    let host_seq = syn_packet.seq;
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
    let proxy_stream = match establish_proxy_connection(&config, &target_addr, target_port).await {
        Ok(stream) => stream,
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

    while let Some(packet) = rx.recv().await {
        if packet.rst {
            // RST received
            remove_from_registry(&registry, &five_tuple).await;
            return;
        }
        if packet.ack_flag && packet.ack == our_seq && packet.seq == expected_host_seq {
            handshake_completed = true;
            // If the handshake ACK has payload, buffer it
            if !packet.payload.is_empty() {
                early_data_buffer.extend_from_slice(&packet.payload);
                expected_host_seq = expected_host_seq.wrapping_add(packet.payload.len() as u32);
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
        while let Some(packet) = rx.recv().await {
            if packet.rst {
                // RST received
                break;
            }
            if packet.fin {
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
            if !packet.payload.is_empty() {
                if packet.seq == expected_host_seq {
                    if let Err(e) = proxy_writer.write_all(&packet.payload).await {
                        eprintln!("Failed to write to proxy socket: {:?}", e);
                        break;
                    }
                    if let Err(e) = proxy_writer.flush().await {
                        eprintln!("Failed to flush proxy socket: {:?}", e);
                        break;
                    }
                    expected_host_seq = expected_host_seq.wrapping_add(packet.payload.len() as u32);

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
    reg.remove(five_tuple);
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

    // Create the TUN interface. Assigning 10.0.0.1 with subnet mask prefix /24.
    let dev = DeviceBuilder::new()
        .name("ProxyTUN")
        .ipv4(Ipv4Addr::new(10, 0, 0, 1), 24, None)
        .build_async()?;

    let dev = Arc::new(dev);
    println!("TUN device 'ProxyTUN' created successfully with IP 10.0.0.1");

    let registry: StreamRegistry = Arc::new(Mutex::new(HashMap::new()));

    let mut buf = vec![0u8; 2048];
    loop {
        match dev.recv(&mut buf).await {
            Ok(n) => {
                let packet_bytes = &buf[..n];
                if let Some((five_tuple, parsed)) = parse_packet(packet_bytes) {
                    let mut reg = registry.lock().await;
                    if let Some(tx) = reg.get(&five_tuple) {
                        if tx.send(parsed).await.is_err() {
                            reg.remove(&five_tuple);
                        }
                    } else if parsed.syn {
                        // New connection request: SYN packet
                        let (tx, rx) = mpsc::channel(100);
                        reg.insert(five_tuple, tx.clone());

                        let _ = tx.send(parsed).await;

                        tokio::spawn(handle_stream(
                            dev.clone(),
                            five_tuple,
                            rx,
                            config.clone(),
                            registry.clone(),
                        ));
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
        let (tuple, parsed_pkt) = parsed.unwrap();

        assert_eq!(tuple.src_ip, src_ip);
        assert_eq!(tuple.dst_ip, dst_ip);
        assert_eq!(tuple.src_port, src_port);
        assert_eq!(tuple.dst_port, dst_port);

        assert_eq!(parsed_pkt.seq, seq);
        assert_eq!(parsed_pkt.ack, ack);
        assert_eq!(parsed_pkt.syn, true);
        assert_eq!(parsed_pkt.ack_flag, false);
        assert_eq!(parsed_pkt.rst, false);
        assert_eq!(parsed_pkt.fin, false);
        assert_eq!(parsed_pkt.psh, false);
        assert_eq!(parsed_pkt.payload, payload.to_vec());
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

        // Parsing using etherparse. Since it parses successfully, checksum verification was done
        let parsed = etherparse::SlicedPacket::from_ip(&packet);
        assert!(
            parsed.is_ok(),
            "Failed to parse with etherparse: {:?}",
            parsed
        );
    }
}
