// Database client settings: no pipelining, so concurrent queries do not hang behind the
// Supabase transaction pooler (Supavisor on port 6543).
import { assertEquals } from "@std/assert";
import { connect } from "../src/db.ts";

Deno.test("db: connect disables pipelining (max_pipeline 1) for the transaction pooler", async () => {
  const sql = connect("postgres://unused:unused@127.0.0.1:1/unused", 2);
  try {
    assertEquals((sql.options as unknown as { max_pipeline: number }).max_pipeline, 1);
    assertEquals((sql.options as unknown as { prepare: boolean }).prepare, false);
  } finally {
    await sql.end({ timeout: 0 });
  }
});
