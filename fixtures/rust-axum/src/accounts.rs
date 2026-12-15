use sqlx::PgPool;

pub async fn find_account(pool: &PgPool, id: &str) -> bool {
    sqlx::query("SELECT name FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .is_ok()
}
