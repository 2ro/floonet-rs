//! Goblin wallet interop: this relay driven by `nostr-sdk`, the client
//! library the Goblin wallet itself speaks. Every other integration test
//! here hand-rolls websocket frames; this one pins the contract the wallet
//! actually depends on, so a change in the relay that a raw-frame test
//! would not notice (an OK reason the client parses, a filter shape, the
//! NIP-42 handshake, the recipient read gate) fails here instead of in the
//! field.
//!
//! Cases:
//!   * `wallet_publishes_its_kinds`  0/3/10002/10050 accepted, 9999 refused
//!     as an unknown kind, 1 refused as a locked public-note kind.
//!   * `wallet_gift_wrap_round_trip` a NIP-59 wrap published and read back
//!     through a single-recipient `#p` filter and through the wallet's real
//!     multi-identity `#p` filter.
//!   * `wallet_auth_to_write`  NIP-42 required to publish.
//!   * `wallet_recipient_only_reads`  with `nip42_dms` on, only the
//!     authenticated recipient (or the wrap's author) is served the wrap.
//!   * `wallet_multi_identity_recipient_reads`  with `nip42_dms` on, an
//!     event listing several recipients reaches whichever of them the
//!     connection authenticated as, not only the first `p` tag.
//!   * `wallet_registers_a_name`  NIP-98 registration on the built-in name
//!     authority, no GoblinPay involved.

use anyhow::{anyhow, Result};
use hyper::{Body, Client as HttpClient, Request, StatusCode};
use nostr_sdk::nostr::hashes::{sha256, Hash as _};
use nostr_sdk::prelude::*;
use serde_json::{json, Value};
use std::time::Duration;

// The shared harness serves several test binaries; this one does not use
// all of it.
#[allow(dead_code)]
mod common;

/// Long enough for a loopback relay, short enough that a hang fails the
/// test instead of the suite timeout.
const NET_TIMEOUT: Duration = Duration::from_secs(10);

/// The wallet's own kinds, all of them on the shipped whitelist.
const WALLET_KINDS: [u16; 4] = [0, 3, 10002, 10050];

/// A relay with a database of its own, cleaned up when the test ends.
///
/// The in-memory database the other integration tests use is opened as
/// `file::memory:?cache=shared`, which is shared by every connection in the
/// process. Two relays started concurrently in one test binary therefore
/// race on schema creation and then see each other's events. Every case
/// here starts its own relay, so each gets its own directory instead.
struct IsolatedRelay {
    relay: common::Relay,
    dir: std::path::PathBuf,
}

impl IsolatedRelay {
    fn start(configure: impl FnOnce(&mut floonet_rs::config::Settings)) -> Result<IsolatedRelay> {
        let dir = std::env::temp_dir().join(format!(
            "floonet-rs-goblin-interop-{}-{:?}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir)?;
        let data_directory = dir.to_string_lossy().into_owned();
        let relay = common::start_relay_with(move |settings| {
            settings.database.in_memory = false;
            settings.database.data_directory = data_directory;
            configure(settings);
        })?;
        Ok(IsolatedRelay { relay, dir })
    }

    fn port(&self) -> u16 {
        self.relay.port
    }
}

impl Drop for IsolatedRelay {
    fn drop(&mut self) {
        let _ = self.relay.shutdown_tx.send(());
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

/// Connect a wallet-shaped client to the relay on `port`. With `auto_auth`
/// the call does not return until NIP-42 has completed, because the
/// recipient read gate is decided per frame against the connection's
/// authenticated pubkey: a read issued while AUTH is still in flight would
/// be filtered for a reason that has nothing to do with the gate.
async fn wallet_client(port: u16, keys: &Keys, auto_auth: bool) -> Result<Client> {
    let url = format!("ws://127.0.0.1:{port}");
    let client = Client::new(keys.clone());
    client.automatic_authentication(auto_auth);
    client.add_relay(url.as_str()).await?;
    // Take the notification stream before connecting, so the AUTH result
    // cannot be missed between connect and subscribe.
    let mut notifications = client.relay(url.as_str()).await?.notifications();
    client.connect().await;
    client.wait_for_connection(NET_TIMEOUT).await;
    if auto_auth {
        tokio::time::timeout(NET_TIMEOUT, async {
            loop {
                match notifications.recv().await {
                    Ok(RelayNotification::Authenticated) => return Ok(()),
                    Ok(RelayNotification::AuthenticationFailed) => {
                        return Err(anyhow!("NIP-42 authentication failed"))
                    }
                    Ok(_) => continue,
                    Err(e) => return Err(anyhow!("relay notification stream ended: {e}")),
                }
            }
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for NIP-42 authentication"))??;
    }
    Ok(client)
}

/// Publish `event` and report the relay's OK frame as (accepted, reason).
async fn publish(client: &Client, event: &Event) -> Result<(bool, String)> {
    let output = client.send_event(event).await?;
    let accepted = !output.success.is_empty();
    let reason = output.failed.values().next().cloned().unwrap_or_default();
    Ok((accepted, reason))
}

/// Sign `builder` with the client's own key and publish it.
async fn publish_builder(client: &Client, builder: EventBuilder) -> Result<(bool, String)> {
    let event = client.sign_event_builder(builder).await?;
    publish(client, &event).await
}

/// A signed gift wrap (kind 1059) addressed to `recipient`.
async fn gift_wrap_for(sender: &Keys, recipient: &PublicKey) -> Result<Event> {
    let rumor = EventBuilder::private_msg_rumor(*recipient, "grin payment envelope")
        .build(sender.public_key());
    Ok(EventBuilder::gift_wrap(sender, recipient, rumor, []).await?)
}

#[tokio::test]
async fn wallet_publishes_its_kinds() -> Result<()> {
    let relay = IsolatedRelay::start(|_| {})?;
    common::wait_for_healthy_relay(&relay.relay).await?;
    let keys = Keys::generate();
    let client = wallet_client(relay.port(), &keys, false).await?;

    // Every kind the wallet writes is on the shipped whitelist.
    for kind in WALLET_KINDS {
        let builder = EventBuilder::new(Kind::from(kind), "{}");
        let (accepted, reason) = publish_builder(&client, builder).await?;
        assert!(accepted, "kind {kind} must be accepted, got {reason:?}");
    }

    // A kind that is not on the whitelist at all is refused, and the client
    // is told which kind was refused.
    let (accepted, reason) =
        publish_builder(&client, EventBuilder::new(Kind::from(9999u16), "")).await?;
    assert!(!accepted, "kind 9999 must be refused");
    assert!(
        reason.contains("blocked:") && reason.contains("9999"),
        "unknown-kind refusal must name the kind: {reason:?}"
    );

    // Kind 1 IS on the whitelist but is a locked public-note kind, so an
    // unauthorized author is refused with the author reason, not the
    // unknown-kind one.
    let (accepted, reason) = publish_builder(&client, EventBuilder::text_note("hello")).await?;
    assert!(
        !accepted,
        "kind 1 must be refused from an unauthorized author"
    );
    assert!(
        reason.contains("authorized authors"),
        "kind 1 refusal must be the locked-author reason: {reason:?}"
    );

    client.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn wallet_gift_wrap_round_trip() -> Result<()> {
    let relay = IsolatedRelay::start(|_| {})?;
    common::wait_for_healthy_relay(&relay.relay).await?;

    let sender = Keys::generate();
    let recipient = Keys::generate();
    // A multi-identity wallet holds several keys and watches all of them
    // through one subscription.
    let other_identity = Keys::generate();
    let third_identity = Keys::generate();

    let sender_client = wallet_client(relay.port(), &sender, false).await?;
    let wrap = gift_wrap_for(&sender, &recipient.public_key()).await?;
    let (accepted, reason) = publish(&sender_client, &wrap).await?;
    assert!(accepted, "gift wrap must be accepted, got {reason:?}");

    // Read it back on a fresh connection: first the single-recipient
    // filter, then the wallet's real shape, one subscription whose #p lists
    // every identity the wallet holds.
    let reader = wallet_client(relay.port(), &Keys::generate(), false).await?;

    let single = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(recipient.public_key());
    let found = reader.fetch_events(single, NET_TIMEOUT).await?;
    assert!(
        found.iter().any(|e| e.id == wrap.id),
        "single-recipient #p filter must return the wrap"
    );

    let multi = Filter::new().kind(Kind::GiftWrap).pubkeys(vec![
        other_identity.public_key(),
        recipient.public_key(),
        third_identity.public_key(),
    ]);
    let found = reader.fetch_events(multi, NET_TIMEOUT).await?;
    assert!(
        found.iter().any(|e| e.id == wrap.id),
        "multi-identity #p filter must return the wrap"
    );

    reader.shutdown().await;
    sender_client.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn wallet_auth_to_write() -> Result<()> {
    let relay = IsolatedRelay::start(|settings| {
        settings.info.relay_url = Some("ws://127.0.0.1/".to_owned());
        settings.authorization.nip42_auth = true;
        settings.authorization.require_auth_to_write = true;
    })?;
    common::wait_for_healthy_relay(&relay.relay).await?;

    // Without AUTH the relay refuses the write and says so in the machine
    // readable form the client understands.
    let silent = Keys::generate();
    let no_auth = wallet_client(relay.port(), &silent, false).await?;
    let (accepted, reason) =
        publish_builder(&no_auth, EventBuilder::new(Kind::from(0u16), "{}")).await?;
    assert!(!accepted, "unauthenticated write must be refused");
    assert!(
        reason.contains("auth-required:"),
        "refusal must carry the auth-required prefix: {reason:?}"
    );
    no_auth.shutdown().await;

    // With NIP-42 completed, the same writes go through.
    let keys = Keys::generate();
    let client = wallet_client(relay.port(), &keys, true).await?;
    for kind in WALLET_KINDS {
        let builder = EventBuilder::new(Kind::from(kind), "{}");
        let (accepted, reason) = publish_builder(&client, builder).await?;
        assert!(
            accepted,
            "kind {kind} must be accepted after AUTH, got {reason:?}"
        );
    }
    let wrap = gift_wrap_for(&keys, &Keys::generate().public_key()).await?;
    let (accepted, reason) = publish(&client, &wrap).await?;
    assert!(
        accepted,
        "gift wrap must be accepted after AUTH: {reason:?}"
    );

    client.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn wallet_recipient_only_reads() -> Result<()> {
    let relay = IsolatedRelay::start(|settings| {
        settings.info.relay_url = Some("ws://127.0.0.1/".to_owned());
        settings.authorization.nip42_auth = true;
        settings.authorization.nip42_dms = true;
    })?;
    common::wait_for_healthy_relay(&relay.relay).await?;

    let sender = Keys::generate();
    let recipient = Keys::generate();
    let stranger = Keys::generate();

    let sender_client = wallet_client(relay.port(), &sender, true).await?;
    let wrap = gift_wrap_for(&sender, &recipient.public_key()).await?;
    let (accepted, reason) = publish(&sender_client, &wrap).await?;
    assert!(accepted, "gift wrap must be accepted, got {reason:?}");
    sender_client.shutdown().await;

    let filter = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(recipient.public_key());

    // The authenticated recipient is served the wrap.
    let recipient_client = wallet_client(relay.port(), &recipient, true).await?;
    let found = recipient_client
        .fetch_events(filter.clone(), NET_TIMEOUT)
        .await?;
    assert!(
        found.iter().any(|e| e.id == wrap.id),
        "the authenticated recipient must receive its own gift wrap"
    );
    recipient_client.shutdown().await;

    // An authenticated stranger asking for the same #p is served nothing.
    let stranger_client = wallet_client(relay.port(), &stranger, true).await?;
    let found = stranger_client.fetch_events(filter, NET_TIMEOUT).await?;
    assert!(
        !found.iter().any(|e| e.id == wrap.id),
        "a non-recipient must not receive the gift wrap"
    );
    stranger_client.shutdown().await;

    Ok(())
}

#[tokio::test]
async fn wallet_multi_identity_recipient_reads() -> Result<()> {
    // A gift wrap may carry only one `p` tag (the write-side shape guard
    // enforces it), so the multi-recipient case is exercised here on kind 4,
    // which the read gate covers alike. The wallet's contract is the same:
    // one connection, several of its own identities on one `#p` filter.
    let relay = IsolatedRelay::start(|settings| {
        settings.info.relay_url = Some("ws://127.0.0.1/".to_owned());
        settings.authorization.nip42_auth = true;
        settings.authorization.nip42_dms = true;
        let mut kinds = floonet_rs::admission::DEFAULT_ALLOWED_KINDS.to_vec();
        kinds.push(4);
        settings.limits.event_kind_allowlist = Some(kinds);
    })?;
    common::wait_for_healthy_relay(&relay.relay).await?;

    let sender = Keys::generate();
    // Two identities of one wallet, listed in this order on the event.
    let first = Keys::generate();
    let second = Keys::generate();
    let stranger = Keys::generate();

    let sender_client = wallet_client(relay.port(), &sender, false).await?;
    let addressed = EventBuilder::new(Kind::from(4u16), "envelope").tags([
        Tag::public_key(first.public_key()),
        Tag::public_key(second.public_key()),
    ]);
    let event = sender_client.sign_event_builder(addressed).await?;
    let (accepted, reason) = publish(&sender_client, &event).await?;
    assert!(
        accepted,
        "two-recipient event must be accepted, got {reason:?}"
    );
    sender_client.shutdown().await;

    // The wallet's real filter: one subscription listing every identity.
    let filter = Filter::new()
        .kind(Kind::from(4u16))
        .pubkeys(vec![first.public_key(), second.public_key()]);

    // The identity that is not the first `p` tag is still a recipient.
    let client = wallet_client(relay.port(), &second, true).await?;
    let found = client.fetch_events(filter.clone(), NET_TIMEOUT).await?;
    assert!(
        found.iter().any(|e| e.id == event.id),
        "a recipient listed after the first `p` must receive the event"
    );
    client.shutdown().await;

    // The first `p` tag is served exactly as before.
    let client = wallet_client(relay.port(), &first, true).await?;
    let found = client.fetch_events(filter.clone(), NET_TIMEOUT).await?;
    assert!(
        found.iter().any(|e| e.id == event.id),
        "the first recipient must still receive the event"
    );
    client.shutdown().await;

    // Someone who is not addressed at all is served nothing.
    let client = wallet_client(relay.port(), &stranger, true).await?;
    let found = client.fetch_events(filter.clone(), NET_TIMEOUT).await?;
    assert!(
        !found.iter().any(|e| e.id == event.id),
        "a non-recipient must not receive the event"
    );
    client.shutdown().await;

    // And neither is a connection that never authenticated.
    let client = wallet_client(relay.port(), &Keys::generate(), false).await?;
    let found = client.fetch_events(filter, NET_TIMEOUT).await?;
    assert!(
        !found.iter().any(|e| e.id == event.id),
        "an unauthenticated connection must not receive the event"
    );
    client.shutdown().await;

    Ok(())
}

#[tokio::test]
async fn wallet_registers_a_name() -> Result<()> {
    let relay = IsolatedRelay::start(|settings| {
        settings.name_authority.enabled = true;
        settings.name_authority.domain = "names.example".to_owned();
        settings.name_authority.base_url = format!("http://127.0.0.1:{}", settings.network.port);
    })?;
    common::wait_for_healthy_relay(&relay.relay).await?;

    let base = format!("http://127.0.0.1:{}", relay.port());
    let keys = Keys::generate();
    let pubkey_hex = keys.public_key().to_hex();
    let url = format!("{base}/api/v1/register");
    let body = json!({"name": "goblin", "pubkey": pubkey_hex}).to_string();

    // The wallet signs a NIP-98 auth event over method + url + body hash.
    let payload: sha256::Hash = sha256::Hash::hash(body.as_bytes());
    let header = HttpData::new(Url::parse(&url)?, HttpMethod::POST)
        .payload(payload)
        .to_authorization(&keys)
        .await?;

    let request = Request::builder()
        .method("POST")
        .uri(&url)
        .header("Content-Type", "application/json")
        .header("Authorization", header)
        .body(Body::from(body))?;
    let response = HttpClient::new().request(request).await?;
    let status = response.status();
    let bytes = hyper::body::to_bytes(response.into_body()).await?;
    let registered: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    assert_eq!(registered["nip05"], json!("goblin@names.example"));

    // And the name resolves back to the wallet's key over NIP-05.
    let resolved = HttpClient::new()
        .get(format!("{base}/.well-known/nostr.json?name=goblin").parse()?)
        .await?;
    let bytes = hyper::body::to_bytes(resolved.into_body()).await?;
    let resolved: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        resolved["names"]["goblin"],
        json!(pubkey_hex),
        "NIP-05 must resolve the registered name to the wallet key"
    );

    Ok(())
}
