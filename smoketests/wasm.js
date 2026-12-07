const internals = require("../pkg/zen_internals");
const { deepStrictEqual, match, notStrictEqual, strictEqual, throws } = require("node:assert");
const test = require("node:test");

test("wasm_detect_sql_injection", () => {
 deepStrictEqual(internals.wasm_detect_sql_injection("SELECT * FROM users WHERE id = '' OR 1=1 -- '", "' OR 1=1 -- ", 0), 1);
 deepStrictEqual(internals.wasm_detect_sql_injection("SELECT * FROM users WHERE id = 'hello world'", 'hello world'), 0);

 // Tokenize error
 deepStrictEqual(internals.wasm_detect_sql_injection('SELECT unicorns fly over the "rainbow', "rainbow"), 3);
});

test("wasm_detect_js_injection", () => {
 deepStrictEqual(internals.wasm_detect_js_injection("const test = 'Hello World!'; //';", "Hello World!'; //", 0), true);
 deepStrictEqual(internals.wasm_detect_js_injection("const test = 'Hello World!'; //';", "Hello World!", 0), false);
});

test("reset WASM after a failed call", () => {
 const nested = "(".repeat(10_000);
 for (let i = 0; i < 2; i++) {
  throws(() => internals.wasm_detect_js_injection(nested, nested, 0));
  internals.__wbg_reset_state();
 }
 deepStrictEqual(internals.wasm_detect_js_injection("const value = 'safe';", "safe", 0), false);
});

test("wasm_idor_analyze_sql", () => {
 deepStrictEqual(
  internals.wasm_idor_analyze_sql("SELECT * FROM users WHERE tenant_id = $1", 9).results,
  [{ kind: "select", tables: [{ name: "users" }], filters: [{ column: "tenant_id", value: "$1", is_placeholder: true }] }]
 );
 deepStrictEqual(
  internals.wasm_idor_analyze_sql("INSERT INTO users (name, email) VALUES ('test', 'test@example.com')", 9).results,
  [{ kind: "insert", tables: [{ name: "users" }], filters: [], insert_columns: [[{ column: "name", value: "test", is_placeholder: false }, { column: "email", value: "test@example.com", is_placeholder: false }]] }]
 );
 deepStrictEqual(
  internals.wasm_idor_analyze_sql("INVALID SQL QUERY", 9),
  { error: "sql parser error: Expected: an SQL statement, found: INVALID at Line: 1, Column: 1" }
 );
 // Test transaction-related queries
 deepStrictEqual(
  internals.wasm_idor_analyze_sql("COMMIT", 9).results,
  []
 );
});

test("IDOR fingerprints group inline values without changing the analysis", () => {
 const analyze = internals.wasm_idor_analyze_sql;
 const original = "INSERT INTO users (name, tenant_id) VALUES ('alice', 123)";
 const { shapeFingerprint } = analyze(original, 9);
 const variant = analyze("/* batch */ INSERT INTO users (name, tenant_id) VALUES ($$bob$$, 456)", 9);
 match(shapeFingerprint, /^[0-9a-f]{16}$/);
 strictEqual(variant.shapeFingerprint, shapeFingerprint);
 strictEqual(variant.results[0].insert_columns[0][1].value, "456");

 for (const sql of [
  "INSERT INTO users (name, tenant_id) VALUES ('alice', $1)",
  "INSERT INTO users (name, tenant_id) VALUES ('alice', '123')",
  "INSERT INTO users (name, tenant_id) VALUES ('alice', 123), ('bob', 456)",
 ]) {
  notStrictEqual(analyze(sql, 9).shapeFingerprint, shapeFingerprint);
 }
 notStrictEqual(analyze(original, 8).shapeFingerprint, shapeFingerprint);
});

test("IDOR fingerprints normalize dialect-specific literals without dropping quoted identifiers", () => {
 const analyze = internals.wasm_idor_analyze_sql;
 for (const [dialect, original, variants, otherTable] of [
  [
   9,
   `SELECT * FROM "users" WHERE name = E'alice'`,
   [
    `SELECT * FROM "users" WHERE name = U&'bob'`,
    `SELECT * FROM "users" WHERE name = N'carol'`,
   ],
   `SELECT * FROM "accounts" WHERE name = E'alice'`,
  ],
  [
   8,
   'SELECT * FROM `users` WHERE name = "alice"',
   ["SELECT * FROM `users` WHERE name = 'bob'"],
   'SELECT * FROM `accounts` WHERE name = "alice"',
  ],
  [
   8,
   "SELECT * FROM `users` WHERE id = X'01'",
   ["SELECT * FROM `users` WHERE id = X'02'"],
   "SELECT * FROM `accounts` WHERE id = X'01'",
  ],
 ]) {
  const first = analyze(original, dialect).shapeFingerprint;
  match(first, /^[0-9a-f]{16}$/);
  for (const sql of variants) {
   strictEqual(analyze(sql, dialect).shapeFingerprint, first);
  }
  notStrictEqual(analyze(otherTable, dialect).shapeFingerprint, first);
 }
});
