use std::time::Duration;
use winbox_protocol::{Client, Value};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> winbox_protocol::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let host = args.get(1).map(String::as_str).unwrap_or("192.168.23.129");
    let user = args.get(2).map(String::as_str).unwrap_or("admin");
    let password = args.get(3).cloned().or_else(|| std::env::var("WINBOX_PASSWORD").ok())
        .expect("pass password as 3rd argument or WINBOX_PASSWORD env var");

    let mut client = Client::connect(host, 8291, Duration::from_secs(8)).await?;
    client.authenticate(user, &password).await?;
    println!("EC-SRP5 authenticated to {host}:8291");

    let ifaces = client.get_all(vec![20, 0]).await?;
    println!("Interfaces via CMD_GETALL on handler [20,0]: {} rows", ifaces.len());
    for row in &ifaces {
        let name = row.get_str(0x010031).or_else(|| row.get_str(0x010006)).unwrap_or("?");
        let mtu = row.get_u64(0x010064).map(|v| v.to_string()).unwrap_or_else(|| "?".into());
        let disabled = row.get_bool(0xFE000A).unwrap_or(false);
        let mac = row.get(0x0003E9).and_then(Value::as_bytes).map(|b| {
            b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
        }).unwrap_or_default();
        println!("  name={name} mtu={mtu} disabled={disabled} mac={mac}");
    }
    Ok(())
}
