use std::io::{Read, Write};
use std::net::TcpListener;

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:9090")?;
    println!("sample-order-service listening on 127.0.0.1:9090");

    for stream in listener.incoming() {
        let mut stream = stream?;
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf)?;

        let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 34\r\n\r\n{\"status\":\"ok\",\"service\":\"sample\"}";
        stream.write_all(response.as_bytes())?;
    }
    Ok(())
}
