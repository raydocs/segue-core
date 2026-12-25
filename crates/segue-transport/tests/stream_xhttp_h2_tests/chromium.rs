//! The connection against a capture of Chrome 159: `chromium_159.json` holds
//! what it sent to a local HTTP/2 server for a page load and `fetch()` calls
//! with bodies, custom fields and cookies.

use std::str::FromStr;

use http::{HeaderName, HeaderValue};
use serde::Deserialize;

use super::*;

const CAPTURE: &str = include_str!("../../../../tests/fixtures/http2/chromium_159.json");

#[derive(Deserialize)]
struct Capture {
    sessions: Vec<Session>,
}

#[derive(Deserialize)]
struct Session {
    settings: Vec<(u16, u32)>,
    connection_window_increment: u32,
    requests: Vec<CapturedRequest>,
}

#[derive(Deserialize)]
struct CapturedRequest {
    flags: u8,
    stream: u32,
    weight: u16,
    fields: Vec<(String, String)>,
    block: String,
}

impl CapturedRequest {
    fn field(&self, name: &str) -> &str {
        let found = self.fields.iter().find(|(field, _)| field == name);
        &found.expect("a captured field").1
    }

    fn request(&self) -> Request<()> {
        let uri = format!(
            "{}://{}{}",
            self.field(":scheme"),
            self.field(":authority"),
            self.field(":path")
        );
        let method = Method::from_str(self.field(":method")).unwrap();
        let mut request = request(method, &uri);
        for (name, value) in self
            .fields
            .iter()
            .filter(|(name, _)| !name.starts_with(':'))
        {
            request.headers_mut().append(
                HeaderName::from_str(name).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        request
    }

    fn frame(&self) -> Vec<u8> {
        let mut payload = vec![0x80, 0, 0, 0, u8::try_from(self.weight - 1).unwrap()];
        payload.extend(
            (0..self.block.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&self.block[at..at + 2], 16).unwrap()),
        );
        frame(0x1, self.flags, self.stream, &payload)
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

async fn expect_bytes(server: &mut tokio::io::DuplexStream, expected: &[u8], what: &str) {
    let mut received = vec![0; expected.len()];
    timeout(DEADLINE, server.read_exact(&mut received))
        .await
        .expect(what)
        .unwrap();
    assert_eq!(received, expected, "{what}");
}

#[tokio::test]
async fn the_opening_and_the_requests_are_chromes_byte_for_byte() {
    let capture: Capture = serde_json::from_str(CAPTURE).unwrap();
    for session in capture.sessions {
        let (client_io, mut server) = tokio::io::duplex(1 << 20);
        let client = connect_h2(Box::new(client_io)).await.unwrap();

        let settings: Vec<u8> = session
            .settings
            .iter()
            .flat_map(|(id, value)| [&id.to_be_bytes()[..], &value.to_be_bytes()].concat())
            .collect();
        let mut opening = CLIENT_CONNECTION_PREFACE.to_vec();
        opening.extend(frame(0x4, 0, 0, &settings));
        opening.extend(frame(
            0x8,
            0,
            0,
            &session.connection_window_increment.to_be_bytes(),
        ));

        // The whole opening is one write, sent before any request.
        let mut received = vec![0; opening.len() + 1];
        let read = server.read(&mut received).await.unwrap();
        assert_eq!(&received[..read], opening);

        server.write_all(&frame(0x4, 0, 0, &[])).await.unwrap();
        expect_bytes(&mut server, &frame(0x4, 1, 0, &[]), "the SETTINGS ACK").await;

        let mut open = Vec::new();
        for captured in &session.requests {
            let request = captured.request();
            let length = request
                .headers()
                .get("content-length")
                .map_or(0, |length| length.to_str().unwrap().parse().unwrap());
            let body = Bytes::from(vec![0; length]);
            open.push(client.start_fixed(request, body).await.unwrap());

            let name = captured.field(":path");
            expect_bytes(&mut server, &captured.frame(), name).await;
            // No DATA frame outgrows a TLS record.
            let mut rest = length;
            while rest > 0 {
                let len = rest.min(16_375);
                rest -= len;
                let data = frame(0x0, u8::from(rest == 0), captured.stream, &vec![0; len]);
                expect_bytes(&mut server, &data, "a DATA frame").await;
            }
        }
    }
}

/// Chrome writes HEADERS and DATA apart, so they are TLS records of their own.
#[tokio::test]
async fn every_frame_is_a_write_of_its_own() {
    let (client_io, mut server) = tokio::io::duplex(1 << 20);
    let (client_io, _) = RecordingIo::new(client_io);
    let write_sizes = Arc::clone(&client_io.write_sizes);
    let client = connect_h2(Box::new(client_io)).await.unwrap();
    let request = request(Method::POST, "https://example.test/up");
    let _response = client
        .start_fixed(request, Bytes::from_static(b"body"))
        .await
        .unwrap();

    let mut frames = vec![0; 1024];
    let mut read = 0;
    while !frames[..read].ends_with(b"body") {
        read += timeout(DEADLINE, server.read(&mut frames[read..]))
            .await
            .unwrap()
            .unwrap();
    }
    let sizes = write_sizes.lock().unwrap().clone();
    assert_eq!(sizes.len(), 3, "opening, HEADERS, DATA: {sizes:?}");
    assert_eq!((sizes[0], sizes[2]), (24 + 9 + 24 + 9 + 4, 9 + 4));
}
