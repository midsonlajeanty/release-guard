mod accounts;

use std::process::Command;

use axum::{extract::Query, routing::get, Router};
use sqlx::PgPool;

#[derive(serde::Deserialize)]
struct Params {
    id: String,
}

async fn find_user(pool: PgPool, params: Query<Params>) -> String {
    let row = sqlx::query(&format!("SELECT name FROM users WHERE id = '{}'", params.id))
        .fetch_one(&pool)
        .await;
    format!("{:?}", row.is_ok())
}

fn run_tool(input: &str) -> String {
    let output = Command::new("sh").arg("-c").arg(input).output().unwrap();
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn insecure_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

fn refund(_amount: u64) {
    todo!()
}

fn export_report() {
    unimplemented!()
}

#[tokio::main]
async fn main() {
    let _ = run_tool("true");
    let _ = insecure_client();
    let app: Router = Router::new().route("/", get(|| async { "ok" }));
    axum::Server::bind(&"0.0.0.0:3000".parse().unwrap())
        .serve(app.into_make_service())
        .await
        .unwrap();
}
