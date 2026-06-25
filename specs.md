# SimpleProxy
SimpleProxy is a TCP forwarding proxy protocol. It works as follows:
- Settings and user credentials are stored in a .toml file
- The server receives a TCP Connection and expects a Message::NewStream message that provides:
    - username: String
    - key: String
    - target_addr
    - target_port
- After verifying the credentials, the server tries to establish a TCP connection to target_addr:target_port
- After the connection is established, the server transparently forwards data between the client and the target




### Future Work:
- Adding congestion control support (backpressure)
- Potential TCP Multiplexing support
- Protocol extensions