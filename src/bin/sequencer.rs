use clap::Parser;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Demo sequencer — sends random text blobs to the timestamping server")]
struct Args {
    #[arg(short, long, default_value = "seq-1")]
    id: String,

    #[arg(short, long, default_value = "http://localhost:3333")]
    server: String,

    /// Seconds between submissions
    #[arg(short = 't', long, default_value = "2")]
    interval: u64,

    /// Number of blobs (0 = infinite)
    #[arg(short, long, default_value = "10")]
    count: u64,
}

#[derive(Serialize)]
struct Sub {
    sequencer_id: String,
    data: String,
}

#[derive(Deserialize)]
struct Resp {
    blob_hash: String,
    queue_position: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let client = reqwest::Client::new();
    println!("Sequencer '{}' → {}", args.id, args.server);

    let mut i = 0u64;
    loop {
        if args.count > 0 && i >= args.count {
            break;
        }

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis();
        let data = format!("{}-{}-{}", args.id, i, ts);

        match client
            .post(format!("{}/blob", args.server))
            .json(&Sub {
                sequencer_id: args.id.clone(),
                data: data.clone(),
            })
            .send()
            .await
        {
            Ok(resp) => {
                if let Ok(r) = resp.json::<Resp>().await {
                    println!("[{}] #{i}: hash={}… pos={}", args.id, &r.blob_hash[..12], r.queue_position);
                }
            }
            Err(e) => eprintln!("[{}] error: {e}", args.id),
        }

        i += 1;
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }

    println!("Sequencer '{}' done — sent {i} blobs.", args.id);
    Ok(())
}
