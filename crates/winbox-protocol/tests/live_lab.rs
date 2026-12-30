use std::net::Ipv4Addr;
use std::time::Duration;
use winbox_protocol::m2::*;
use winbox_protocol::{decompress_gzip, jg, mndp, Client, Error, Field, Value};

fn cfg(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn lab_host() -> String {
    cfg("WINBOX_LAB_HOST", "192.168.23.129")
}
fn lab_user() -> String {
    cfg("WINBOX_LAB_USER", "admin")
}
fn lab_pass() -> String {
    std::env::var("WINBOX_LAB_PASS").expect("set WINBOX_LAB_PASS to run live lab tests")
}

async fn connected_client() -> Client {
    let mut c = Client::connect(&lab_host(), 8291, Duration::from_secs(8)).await.expect("connect to lab CHR");
    c.authenticate(&lab_user(), &lab_pass()).await.expect("SRP5 auth against lab CHR");
    assert!(c.is_authenticated());
    c
}

#[tokio::test]
#[ignore = "requires the local lab CHR VM on VMnet8"]
async fn live_srp_capabilities_and_getall_interfaces() {
    let mut c = connected_client().await;
    let cap = c.capabilities().await.expect("capabilities M2 call");
    assert_eq!(cap.get_u64(SYS_TYPE), Some(2));
    assert!(cap.fields.len() >= 10);

    let ifaces = c.get_all(vec![20, 0]).await.expect("CMD_GETALL on interface map path [20,0]");
    assert!(!ifaces.is_empty(), "router should expose at least loopback");
    let ether1 = ifaces
        .iter()
        .find(|m| m.get_str(0x010031) == Some("ether1"))
        .expect("ether1 present in interface map objects");
    assert_eq!(ether1.get_u64(0x010064), Some(1500));
    assert_eq!(ether1.get(0x0003E9).and_then(Value::as_bytes), Some(&[0x00, 0x50, 0x56, 0x24, 0x00, 0x42][..]));
}

#[tokio::test]
#[ignore = "requires the local lab CHR VM on VMnet8"]
async fn live_wrong_password_surfaces_auth_rejected() {
    let mut c = Client::connect(&lab_host(), 8291, Duration::from_secs(8)).await.unwrap();
    let err = c.authenticate("admin", "definitely-wrong-lab-password").await.unwrap_err();
    match err {
        Error::AuthRejected(text) => {
            assert!(text.to_lowercase().contains("password"), "unexpected server text: {text}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires the local lab CHR VM on VMnet8"]
async fn live_file_download_gunzip_and_jg_schema_parse() {
    let mut c = connected_client().await;
    let missing = c.open_file("does-not-exist-12345.jg.gz").await;
    match missing {
        Err(Error::ServerError { errno, .. }) => assert_eq!(errno, Some(0xFE0006)),
        other => panic!("expected ServerError for missing file, got {other:?}"),
    }

    let gz = c.download_file("roteros.jg.gz").await.expect("download roteros.jg.gz via [2,2]");
    assert_eq!(&gz[..2], &[0x1F, 0x8B], "downloaded file must be gzip on wire");
    let raw = decompress_gzip(&gz).expect("gunzip downloaded schema");
    let text = String::from_utf8(raw).expect("decompressed .jg is UTF-8 text");
    let ast = jg::parse(&text).expect("parse router .jg with clean-room parser");
    assert!(ast.as_array().map(|a| a.len() > 5).unwrap_or(false));

    let mut found_iface_map = false;
    ast.walk(&mut |v| {
        if v.get("type").and_then(jg::JgValue::as_str) == Some("map")
            && v.get("path").and_then(jg::JgValue::path_u32) == Some(vec![20, 0])
        {
            found_iface_map = true;
        }
    });
    assert!(found_iface_map, "schema must contain Interface map node with path [20,0] that CMD_GETALL accepts");
}

#[tokio::test]
#[ignore = "requires the local lab CHR VM on VMnet8"]
async fn live_write_and_revert_interface_comment() {
    let mut c = connected_client().await;
    let find_ether1 = |rows: &[Message]| -> Message {
        rows.iter()
            .find(|m| m.get_str(0x010031) == Some("ether1"))
            .expect("ether1 row present")
            .clone()
    };

    let before_rows = c.get_all(vec![20, 0]).await.unwrap();
    let before = find_ether1(&before_rows);
    let sid = before.get_u64(STD_ID).expect("STD_ID present");
    let orig_comment = before.get_str(STD_DESCR).unwrap_or("").to_string();

    c.set_object(vec![20, 0], sid, vec![Field::new(STD_DESCR, Value::Str("rust-interop-test".into()))])
        .await
        .expect("CMD_SETOBJ set comment");
    let mid_rows = c.get_all(vec![20, 0]).await.unwrap();
    let observed_mid = find_ether1(&mid_rows).get_str(STD_DESCR).unwrap_or("").to_string();

    c.set_object(vec![20, 0], sid, vec![Field::new(STD_DESCR, Value::Str(orig_comment.clone()))])
        .await
        .expect("CMD_SETOBJ revert comment");
    let after_rows = c.get_all(vec![20, 0]).await.unwrap();
    let observed_after = find_ether1(&after_rows).get_str(STD_DESCR).unwrap_or("").to_string();

    assert_eq!(observed_mid, "rust-interop-test", "write must be visible on re-read before reverting");
    assert_eq!(observed_after, orig_comment, "revert must restore exact original comment");
}

#[tokio::test]
#[ignore = "requires the local lab CHR VM on VMnet8 and host VMnet8 IP 192.168.23.1"]
async fn live_mndp_active_discovery_on_vmnet8() {
    let bind_ip: Ipv4Addr = cfg("WINBOX_LAB_IFACE_IP", "192.168.23.1").parse().unwrap();
    let found = mndp::discover(bind_ip, Ipv4Addr::new(192, 168, 23, 255), Duration::from_secs(5))
        .await
        .expect("MNDP active discovery");
    let hit = found.iter().find(|(info, _)| info.ipv4 == Some(Ipv4Addr::new(192, 168, 23, 129)));
    let (info, _) = hit.expect("CHR MNDP announcement in response to 4-byte query");
    assert_eq!(info.mac, Some([0x00, 0x50, 0x56, 0x24, 0x00, 0x42]));
    assert!(
        info.identity.as_deref().map(|s| s.to_ascii_lowercase().contains("chr")).unwrap_or(false),
        "expected CHR identity, got {:?}",
        info.identity
    );
    assert!(info.uptime_secs.unwrap_or(0) > 0);
}
