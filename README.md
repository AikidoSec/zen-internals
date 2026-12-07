# Zen Internals library

[![Codecov](https://img.shields.io/codecov/c/github/AikidoSec/zen-internals?style=flat-square)](https://app.codecov.io/gh/aikidosec/zen-internals)

Zen Internals is a library that can be used via FFI in different languages. Contains algorithms to detect:

- SQL Injections
- JS Code Injections
- IP matching

## Return codes

| Return Code | Description                       |
| ----------- | --------------------------------- |
| `0`         | Successful, no injection detected |
| `1`         | Successful, injection detected    |
| `2`         | Error occurred                    |
| `3`         | Failed to tokenize SQL            |

## Python FFI Example code

```py
import ctypes

zen_internals = ctypes.CDLL("target/release/libzen_internals.so")

if __name__ == "__main__":
    query = "SELECT * FROM users WHERE id = '' OR 1=1 -- '".encode("utf-8")
    userinput = "' OR 1=1 -- ".encode("utf-8")
    dialect = 9  # PostgreSQL dialect

    result = zen_internals.detect_sql_injection(
        query, len(query), userinput, len(userinput), dialect
    )
    print("Result", result)
```

See [list of dialects](https://github.com/AikidoSec/zen-internals/blob/main/src/sql_injection/helpers/select_dialect_based_on_enum.rs#L18)

## IP matcher

The IP matcher is only available in the native libraries, not in WASM. A WASM instance can't run lookups from multiple threads at the same time. You would need one lock around all lookups, which slows down requests, or a copy of every list per thread, which uses a lot of memory.

`ip_matcher_create` takes a single newline-separated UTF-8 string of networks and its length in bytes, so the input needs no null terminator. An empty string creates an empty IP matcher.

```py
import ctypes

zen_internals = ctypes.CDLL("target/release/libzen_internals.so")
zen_internals.ip_matcher_create.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
zen_internals.ip_matcher_create.restype = ctypes.c_void_p
zen_internals.ip_matcher_has.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
zen_internals.ip_matcher_has.restype = ctypes.c_int
zen_internals.ip_matcher_memory_size.argtypes = [ctypes.c_void_p]
zen_internals.ip_matcher_memory_size.restype = ctypes.c_size_t
zen_internals.ip_matcher_rejected_count.argtypes = [ctypes.c_void_p]
zen_internals.ip_matcher_rejected_count.restype = ctypes.c_size_t
zen_internals.ip_matcher_free.argtypes = [ctypes.c_void_p]
zen_internals.ip_matcher_free.restype = None

networks = "\n".join(["10.0.0.0/8", "2001:db8::/32"]).encode("utf-8")
networks_buffer = (ctypes.c_uint8 * len(networks)).from_buffer_copy(networks)

matcher = zen_internals.ip_matcher_create(networks_buffer, len(networks_buffer))
if not matcher:
    raise RuntimeError("ip_matcher_create returned null")

try:
    lookup_bytes = b"10.2.3.4"
    lookup_buffer = (ctypes.c_uint8 * len(lookup_bytes)).from_buffer_copy(lookup_bytes)
    result = zen_internals.ip_matcher_has(matcher, lookup_buffer, len(lookup_buffer))
    print(result)  # 1 = match, 0 = no match, 2 = error
    print("Native memory:", zen_internals.ip_matcher_memory_size(matcher))
    print("Rejected networks:", zen_internals.ip_matcher_rejected_count(matcher))
finally:
    zen_internals.ip_matcher_free(matcher)
```

### Notes

- Invalid network strings are rejected. `ip_matcher_rejected_count` returns how many were rejected, so the caller can decide whether too many invalid networks were passed. Valid networks are never rejected, even if another network already covers them.
- `ip_matcher_create` returns `NULL` for malformed input, more than 1,000,000 entries, or more than 64 MiB of input.
- `ip_matcher_has` returns `1` for a match, `0` for no match, and `2` for invalid FFI input, including lookups longer than 128 bytes.
- Call `ip_matcher_free` exactly once for each matcher. Lookups may run concurrently, but the matcher must remain alive until all lookups finish.

> [!NOTE]
> An IPv4-mapped IPv6 lookup matches IPv4 networks. The other direction doesn't work: an IPv4 lookup doesn't match IPv4-mapped IPv6 networks.
>
> | Networks | Lookup | Result |
> | --- | --- | --- |
> | `192.0.2.0/24` | `::ffff:192.0.2.1` | match |
> | `::ffff:192.0.2.0/120` | `192.0.2.1` | no match |

> [!WARNING]
> The matcher doesn't normalize IP addresses. `127.1`, `2130706433` and `0x7f000001` don't match `127.0.0.0/8`, and `0177.0.0.1` is read as `177.0.0.1` instead of `127.0.0.1`. Don't use it for SSRF checks on hostnames from user input. Pass the IP addresses that the DNS lookup returns instead.

## Node.js bindings (using WASM)

### Install

```bash
curl -L https://github.com/AikidoSec/zen-internals/releases/download/$VERSION/zen_internals.tgz -o zen_internals.tgz
curl -L https://github.com/AikidoSec/zen-internals/releases/download/$VERSION/zen_internals.tgz.sha256sum -o zen_internals.tgz.sha256sum
sha256sum -c zen_internals.tgz.sha256sum
tar -xzf zen_internals.tgz some-directory
```

### API

#### SQL injection detection

```js
const { wasm_detect_sql_injection } = require("./some-directory/zen_internals");

const detected = wasm_detect_sql_injection(
    `SELECT * FROM users WHERE id = '' OR 1=1 -- '`, // query
    `' OR 1=1 -- `, // user input
    9, // PostgreSQL dialect
);

console.log(detected); // 1
```

See [list of dialects](https://github.com/AikidoSec/zen-internals/blob/main/src/sql_injection/helpers/select_dialect_based_on_enum.rs#L18)

#### JS injection detection

```js
const { wasm_detect_js_injection } = require("./some-directory/zen_internals");

const detected = wasm_detect_js_injection(
    `const x = 1; console.log(x); // ;`, // code
    `1; console.log(x); // `, // user input
);

console.log(detected); // 1
```

By default, the function expects the input to be JavaScript code (CJS or ESM). TypeScript is also supported by specifying the appropriate type as the third argument with corresponding [source type number](https://github.com/AikidoSec/zen-internals/blob/main/src/js_injection/helpers/select_sourcetype_based_on_enum.rs).

#### IDOR SQL analysis

Analyzes SQL queries to extract tables and filters for IDOR (Insecure Direct Object Reference) protection. Returns `{ results, shapeFingerprint }` or `{ error }`.

```js
const { wasm_idor_analyze_sql } = require("./some-directory/zen_internals");

const result = wasm_idor_analyze_sql(
    `SELECT * FROM users u WHERE u.tenant_id = $1`, // query
    9, // PostgreSQL dialect
);

console.log(result.results);
// [
//   {
//     kind: "select",
//     tables: [{ name: "users", alias: "u" }],
//     filters: [{ table: "u", column: "tenant_id", value: "$1", is_placeholder: true }]
//   }
// ]

const insertResult = wasm_idor_analyze_sql(
    `INSERT INTO users (name, tenant_id) VALUES ('John', $1)`,
    9,
);

console.log(insertResult.results);
// [
//   {
//     kind: "insert",
//     tables: [{ name: "users" }],
//     filters: [],
//     insert_columns: [[{ column: "name", value: "John" }, { column: "tenant_id", value: "$1" }]]
//   }
// ]

// Column-to-column equality in JOIN ON / WHERE conditions is resolved transitively.
// If one side has a known value, the other inherits it as an additional filter.
const joinResult = wasm_idor_analyze_sql(
    `SELECT r.* FROM requests r JOIN tenants t ON r.sys_group_id = t.sys_group_id WHERE t.sys_group_id = $1`,
    9,
);

console.log(joinResult.results);
// [
//   {
//     kind: "select",
//     tables: [{ name: "requests", alias: "r" }, { name: "tenants", alias: "t" }],
//     filters: [
//       { table: "t", column: "sys_group_id", value: "$1", "is_placeholder": true },
//       { table: "r", column: "sys_group_id", value: "$1", "is_placeholder": true }
//     ]
//   }
// ]
```

##### Query shape fingerprint

```js
const first = wasm_idor_analyze_sql("SELECT * FROM users WHERE id = 1", 9);
console.log(JSON.stringify(first, null, 2));
// {
//   "results": [{
//     "kind": "select",
//     "tables": [{ "name": "users" }],
//     "filters": [{ "column": "id", "value": "1", "is_placeholder": false }]
//   }],
//   "shapeFingerprint": "71cc550cfc882c72"
// }

console.log(wasm_idor_analyze_sql("SELECT * FROM users WHERE id = 2", 9).shapeFingerprint); // 71cc550cfc882c72
console.log(wasm_idor_analyze_sql("SELECT * FROM users WHERE id = 3", 9).shapeFingerprint); // 71cc550cfc882c72

console.log(wasm_idor_analyze_sql("SELECT * FROM users WHERE id = $1", 9).shapeFingerprint); // d0f9f58d9f16a62a
console.log(wasm_idor_analyze_sql("SELECT * FROM users WHERE id = $1", 9).shapeFingerprint); // d0f9f58d9f16a62a
// Use the fingerprint to spot cache misses when inline values change the SQL text.
```

## FFI IDOR SQL analysis

The FFI returns the same `{ results, shapeFingerprint }` or `{ error }` as WASM, encoded as JSON.

```py
import ctypes
import json

zen_internals = ctypes.CDLL("target/release/libzen_internals.so")
zen_internals.idor_analyze_sql_ffi.argtypes = [
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.c_int,
]
zen_internals.idor_analyze_sql_ffi.restype = ctypes.c_void_p
zen_internals.free_string.argtypes = [ctypes.c_void_p]
zen_internals.free_string.restype = None

def analyze_sql(query_str, dialect):
    query = query_str.encode("utf-8")
    query_buffer = (ctypes.c_uint8 * len(query)).from_buffer_copy(query)
    result_ptr = zen_internals.idor_analyze_sql_ffi(query_buffer, len(query), dialect)
    try:
        return json.loads(ctypes.string_at(result_ptr).decode("utf-8"))
    finally:
        zen_internals.free_string(result_ptr)

print(analyze_sql("SELECT * FROM users u WHERE u.tenant_id = $1", 9)["results"])
# [
#   {
#     "kind": "select",
#     "tables": [{ "name": "users", "alias": "u" }],
#     "filters": [{ "table": "u", "column": "tenant_id", "value": "$1", "is_placeholder": true }]
#   }
# ]

print(analyze_sql("INSERT INTO users (name, tenant_id) VALUES ('John', $1)", 9)["results"])
# [
#   {
#     "kind": "insert",
#     "tables": [{ "name": "users" }],
#     "filters": [],
#     "insert_columns": [[{ "column": "name", "value": "John", "is_placeholder": false }, { "column": "tenant_id", "value": "$1", "is_placeholder": true }]]
#   }
# ]
```
