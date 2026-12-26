//! exercise both native carriers against local proxies without real DNS or WeChat.
use anyhow::Result;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use wechat_client::transport::{HttpMethod, HttpRequest, ProtocolTransport};

const TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn connect_and_short_link_use_the_configured_proxy() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let transport = ProtocolTransport::headless(Some(&url))?;
    let proxy = async {
        for start in [
            "CONNECT long.invalid:443 HTTP/1.1",
            "GET http://short.invalid/mmtls/test HTTP/1.1",
        ] {
            let (stream, _) = listener.accept().await?;
            let mut reader = BufReader::new(stream);
            let mut lines = (&mut reader).lines();
            assert_eq!(lines.next_line().await?.as_deref(), Some(start));
            while let Some(line) = lines.next_line().await? {
                if line.is_empty() {
                    break;
                }
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        transport
            .streams
            .connect("long.invalid", 443, TIMEOUT)
            .await?;
        let response = transport
            .http
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: "http://short.invalid/mmtls/test".parse()?,
                headers: Vec::new(),
                body: Vec::new(),
                timeout: TIMEOUT,
                max_response_bytes: 1024,
            })
            .await?;
        assert_eq!(response.status, 200);
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(client, proxy)?;
    Ok(())
}

#[tokio::test]
async fn socks_delegates_name_resolution() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("socks5h://{}", listener.local_addr()?);
    let transport = ProtocolTransport::headless(Some(&url))?;
    let proxy = async {
        let (mut stream, _) = listener.accept().await?;
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await?;
        let mut request = [0; 17];
        stream.read_exact(&mut request).await?;
        assert_eq!(&request, b"\x05\x01\x00\x03\x0afn.invalid\x01\xbb");
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 187])
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(transport.streams.connect("fn.invalid", 443, TIMEOUT), proxy)?;
    Ok(())
}

#[test]
fn unsupported_explicit_proxy_never_falls_back_to_direct() {
    assert!(ProtocolTransport::headless(Some("ftp://127.0.0.1:8080")).is_err());
}
