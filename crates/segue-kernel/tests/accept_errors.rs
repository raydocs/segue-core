//! The SOCKS listener outlives a failed accept. Alone in its process: it uses
//! up every file descriptor.
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use segue_kernel::dial::{Datagrams, DialError, Dialer, Stream};
use segue_kernel::policy::{Policy, PolicyStore};
use segue_kernel::rules::{Action, CidrTable, RuleSet};
use segue_kernel::socks::{serve, Kernel};
use segue_routing::TargetAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

struct NoDial;

#[async_trait]
impl Dialer for NoDial {
    async fn dial(&self, _: Option<&str>, _: &TargetAddr, _: u16) -> Result<Stream, DialError> {
        Err(DialError("unused".into()))
    }
    async fn dial_udp(
        &self,
        _: Option<&str>,
        _: &TargetAddr,
        _: u16,
    ) -> Result<Datagrams, DialError> {
        Err(DialError("unused".into()))
    }
}

#[tokio::test]
async fn socks_listener_survives_running_out_of_descriptors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rules = RuleSet::new(Vec::new(), Action::Reject);
    let kernel = Kernel {
        policy: PolicyStore::inline(Policy::inline(rules, CidrTable::default())),
        dialer: Arc::new(NoDial),
        fake_ip: None,
        sniff: None,
        udp: None,
        hidden: Default::default(),
        flows: None,
    };
    let server = tokio::spawn(serve(listener, Arc::new(kernel)));
    let client = TcpSocket::new_v4().unwrap();
    let mut held = Vec::new();
    while let Ok(f) = std::fs::File::open("/dev/null") {
        held.push(f);
    }
    // Connected by the backlog; the accept fails with EMFILE.
    let mut conn = client.connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!server.is_finished(), "the listener stopped");
    drop(held);
    conn.write_all(&[5, 1, 0]).await.unwrap();
    let mut hello = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut hello))
        .await
        .expect("not accepted")
        .unwrap();
    assert_eq!(hello, [5, 0]);
}
