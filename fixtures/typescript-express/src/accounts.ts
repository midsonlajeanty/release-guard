import { Pool } from "pg";

const db = new Pool();

export async function findAccount(id: string) {
  const result = await db.query("SELECT * FROM accounts WHERE id = $1", [id]);
  return result.rows[0];
}
