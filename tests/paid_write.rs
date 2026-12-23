//! Paid write mode (`goblinpay.pay_mode = "write"`) end to end against a fake
//! GoblinPay, and the per-connection publish limit.

use anyhow::Result;
use bitcoin_hashes::{sha256, Hash};
use floonet_rs::config::Settings;
use floonet_rs::event::Event;
use floonet_rs::payment::Processor;
use futures::{SinkExt, StreamExt};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Request, Response, Server};
use secp256k1::{rand, KeyPair, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;

const PRICE: u64 = 1_000_000_000;

fn new_key() -> KeyPair {
    KeyPair::new(&Secp256k1::new(), &mut rand::thread_rng())
}

/// A signed `EVENT` message and its event id.
fn signed_event(key: &KeyPair, kind: u64, content: &str) -> (String, String) {
    let mut event = Event {
        id: "0".to_owned(),
        pubkey: XOnlyPublicKey::from_keypair(key).to_string(),
        delegated_by: None,
        created_at: floonet_rs::utils::unix_time(),
        kind,
        tags: vec![],
        content: content.to_owned(),
        sig: "0".to_owned(),
        tagidx: None,
    };
    let digest: sha256::Hash = sha256::Hash::hash(event.to_canonical().unwrap().as_bytes());
    let msg = secp256k1::Message::from_slice(digest.as_ref()).unwrap();
    event.sig = Secp256k1::new().sign_schnorr(&msg, key).to_string();
    event.id = format!("{digest:x}");
    let json = serde_json::to_string(&event).unwrap();
    (format!(r#"["EVENT",{json}]"#), event.id)
}

/// Publish one event on its own connection; returns whether it was accepted.
async fn publish(port: u16, key: &KeyPair, kind: u64, content: &str) -> Result<bool> {
    let (msg, id) = signed_event(key, kind, content);
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}")).await?;
    ws.send(msg.into()).await?;
    while let Some(frame) = ws.next().await {
        if let Ok(value) = serde_json::from_str::<Value>(&frame?.into_text()?) {
            if value[0] == "OK" && value[1] == id.as_str() {
                return Ok(value[2] == true);
            }
        }
    }
    anyhow::bail!("no OK frame for {id}")
}

/// A GoblinPay with one invoice, whose status the test sets.
async fn fake_goblinpay(status: Arc<Mutex<&'static str>>) -> Result<String> {
    let make_svc = make_service_fn(move |_| {
        let status = status.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |_req: Request<Body>| {
                let body = json!({
                    "invoice_id": "inv-1",
                    "pay_url": "http://pay.invalid/pay/1",
                    "status": *status.lock().unwrap(),
                });
                async move { Ok::<_, Infallible>(Response::new(Body::from(body.to_string()))) }
            }))
        }
    });
    let server = Server::bind(&"127.0.0.1:0".parse()?).serve(make_svc);
    let addr = server.local_addr();
    tokio::spawn(server);
    Ok(format!("http://{addr}"))
}

/// Deliver the payment webhook and give the payment task time to act on it.
async fn notify(port: u16) -> Result<()> {
    let req = Request::post(format!("http://127.0.0.1:{port}/goblinpay"))
        .body(Body::from(r#"{"invoice_id":"inv-1"}"#))?;
    Client::new().request(req).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn write_admission_needs_confirmation_and_charges_once() -> Result<()> {
    let status = Arc::new(Mutex::new("open"));
    let url = fake_goblinpay(status.clone()).await?;
    let dir = std::env::temp_dir().join(format!("floonet-paid-write-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let data_directory = dir.to_str().unwrap().to_owned();
    let relay = common::start_relay_with(move |settings| {
        settings.database.in_memory = false;
        settings.database.data_directory = data_directory;
        settings.pay_to_relay.enabled = true;
        settings.pay_to_relay.sign_ups = true;
        settings.pay_to_relay.processor = Processor::GoblinPay;
        settings.pay_to_relay.node_url = url;
        settings.pay_to_relay.api_secret = "token".to_owned();
        settings.pay_to_relay.admission_cost = PRICE;
    })?;
    common::wait_for_healthy_relay(&relay).await?;
    let port = relay.port;
    let key = new_key();
    let pubkey = XOnlyPublicKey::from_keypair(&key).to_string();

    // The invoice page links the pay page and prices it in GRIN.
    let uri = format!("http://127.0.0.1:{port}/invoice?pubkey={pubkey}");
    let res = tokio::time::timeout(Duration::from_secs(10), Client::new().get(uri.parse()?)).await??;
    let page = String::from_utf8(hyper::body::to_bytes(res.into_body()).await?.to_vec())?;
    assert!(page.contains(r#"href="http://pay.invalid/pay/1""#), "{page}");
    assert!(page.contains("admission fee of 1 GRIN"), "{page}");

    // Received but not confirmed: not admitted yet.
    *status.lock().unwrap() = "paid";
    notify(port).await?;
    assert!(!publish(port, &key, 0, "{}").await?);

    // Confirmed: admitted, however often the notification repeats.
    *status.lock().unwrap() = "confirmed";
    let db = rusqlite::Connection::open(dir.join("nostr.db"))?;
    for n in 0..3 {
        notify(port).await?;
        assert!(publish(port, &key, 0, &format!(r#"{{"n":{n}}}"#)).await?);
        let account: (bool, i64) = db.query_row(
            "SELECT is_admitted, balance FROM account WHERE pubkey = ?1",
            [&pubkey],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert_eq!(account, (true, 0));
    }

    // An account an earlier version overcharged can publish again.
    db.execute("UPDATE account SET balance = -1000000000", [])?;
    assert!(publish(port, &key, 0, r#"{"n":"repaired"}"#).await?);

    relay.shutdown_tx.send(()).ok();
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}

#[test]
fn write_mode_opens_sign_ups() -> Result<()> {
    let path = std::env::temp_dir().join(format!("floonet-write-{}.toml", std::process::id()));
    std::fs::write(
        &path,
        "[goblinpay]\npay_mode = \"write\"\nurl = \"http://pay.invalid\"\napi_token = \"t\"\n",
    )?;
    let settings = Settings::new(&Some(path.to_str().unwrap().to_owned()))?;
    std::fs::remove_file(&path).ok();
    assert!(settings.pay_to_relay.enabled);
    assert!(settings.pay_to_relay.sign_ups);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn publish_limit_is_per_connection() -> Result<()> {
    let relay = common::start_relay_with(|settings| {
        settings.limits.messages_per_sec = Some(1);
    })?;
    common::wait_for_healthy_relay(&relay).await?;

    // One connection sends well past its allowance of 60 a minute.
    let url = format!("ws://127.0.0.1:{}", relay.port);
    let (mut busy, _) = tokio_tungstenite::connect_async(url).await?;
    let key = new_key();
    for n in 0..80 {
        busy.send(signed_event(&key, 24133, &n.to_string()).0.into())
            .await?;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Everyone else is still served promptly.
    let start = Instant::now();
    for n in 0..3 {
        assert!(publish(relay.port, &new_key(), 0, &format!(r#"{{"n":{n}}}"#)).await?);
    }
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());

    // The busy connection is slowed down, not refused.
    let mut accepted = 0;
    while let Ok(Some(Ok(frame))) = tokio::time::timeout(Duration::from_secs(3), busy.next()).await {
        accepted += usize::from(frame.into_text()?.contains(",true,"));
        if accepted > 60 {
            break;
        }
    }
    assert!(accepted > 60 && start.elapsed() < Duration::from_secs(10));
    relay.shutdown_tx.send(()).ok();
    Ok(())
}
