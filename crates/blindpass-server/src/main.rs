use blindpass_server::{build_router, state::ServerState};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let mut bind = "127.0.0.1".to_string();
    let mut port: u16 = 8788;
    let mut static_dir: Option<PathBuf> = None;
    let mut issuer_name = "18plus.issuer.blindpass.local".to_string();
    let mut attribute = "age:18+".to_string();
    let mut open_browser = false;
    let mut rate_rps: f64 = 15.0;
    let mut rate_burst: f64 = 30.0;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                if let Some(v) = args.next() {
                    bind = v;
                }
            }
            "--port" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse::<u16>() {
                        port = p;
                    }
                }
            }
            "--static" => {
                if let Some(v) = args.next() {
                    static_dir = Some(PathBuf::from(v));
                }
            }
            "--issuer" => {
                if let Some(v) = args.next() {
                    issuer_name = v;
                }
            }
            "--attribute" => {
                if let Some(v) = args.next() {
                    attribute = v;
                }
            }
            "--rps" => {
                if let Some(v) = args.next() {
                    if let Ok(r) = v.parse::<f64>() {
                        rate_rps = r;
                    }
                }
            }
            "--burst" => {
                if let Some(v) = args.next() {
                    if let Ok(b) = v.parse::<f64>() {
                        rate_burst = b;
                    }
                }
            }
            "--open" => open_browser = true,
            _ => {}
        }
    }

    if static_dir.is_none() {
        let default_dist = PathBuf::from("app/dist");
        if default_dist.is_dir() {
            static_dir = Some(default_dist);
        }
    }

    let state = Arc::new(ServerState::new_with_limits(
        &issuer_name,
        &attribute,
        static_dir,
        rate_rps,
        rate_burst,
    ));
    let app = build_router(state);

    let addr_str = format!("{bind}:{port}");
    let listener = match TcpListener::bind(&addr_str).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(format!("{bind}:0"))
            .await
            .expect("failed to bind loopback listener"),
    };
    let actual_addr = listener.local_addr().expect("local_addr");
    let url = format!("http://{actual_addr}");

    println!("BLINDPASS server listening on {url}");
    println!("  RFC 9578 Issuer Directory : {url}/.well-known/private-token-issuer-directory");
    println!("  Protected Verifier Demo   : {url}/api/site/model-hub/access");
    println!("  Database                  : none (in-memory spent-nonce set only)");

    if open_browser {
        #[cfg(target_os = "windows")]
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn();
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(&url).spawn();
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
    }

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .expect("server exited unexpectedly");
}
