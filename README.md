# hirsel.ai/s3

An Amazon S3 client for Hirsel. The package is `hirsel.ai/s3@2`. It uses `std@1` and `hirsel.ai/aws_sigv4@1`.

It provides:

- a laned client with conditional writes, multipart uploads, ranged and resumed reads, listings and request counters (`s3`);
- versioning and lifecycle inspection, version IDs on writes and deletes by version ID (`s3.inspect_versioning`, `s3.inspect_retention`, `s3.erase_version`);
- AWS Signature Version 4 signing through [`hirsel.ai/aws_sigv4`](https://github.com/hirsel-lang/aws_sigv4);
- an HTTP route that relays one stored object under RFC 9110 range rules (`s3.serve`);
- a simulated S3 service, simulated nodes and a ready bucket for laws (`s3.sim`, `s3.sim_node`, `s3.bucket`).

Byte ranges are HTTP, not S3. The range type `Want` and its rules live in `std.http_range`.

## Using the client

`requested_lanes: 0` picks the default of eight lanes.

```hirsel
let trust: s3.Trust = System
let config = s3.LaneConfig(requested_lanes: 0, lane_bytes: 1048576)
let mut client = s3.start(net, tasks, take bucket, take credentials, None, take trust, clock,
    random, config, deadline)?
let (meta, body) = s3.fetch(mut client, "reports/2026.csv", take into,
    s3.deadline_after_ms(client, 2000))
```

Use an HTTP or HTTPS endpoint with a host and an optional port and base path.
With `Path`, `https://store/storage/` sends and signs `/storage/<bucket>/<key>`.
With `Virtual`, it sends `/storage/<key>` to `<bucket>.store`. Keep the key
prefix in `Bucket.prefix`. Only the key prefix appears in bucket listings.
User info, queries, fragments and IPv6 zone identifiers are invalid.

Use `Path` for IP literals such as `http://127.0.0.1:9000` or
`http://[::1]:9000`. These need a connect grant and skip DNS. For a name,
grant DNS resolution as well. HTTPS verifies the certificate against the
name or IP address and requires the corresponding TLS grant.

Pass `System` for ordinary S3 or `Roots(pem)` for a custom HTTPS trust bundle.
Neither requires a simulator proof, even on loopback. Plain HTTP leaves
traffic in cleartext. Renewable credentials and the lifecycle reader require
HTTPS. The access key stays in a `Secret[Bytes]` with the `kdf` use.

For `s3.sim.serve_loopback`, pass `Simulator` to `s3.start` on HTTP.
Every response must prove it came from the simulator. `s3.proven(client)`
reports this choice. For an in-memory `s3.sim.start_service` endpoint,
use `s3.start_simulated` and check `s3.simulated(client)`.

## Reading several ranges of one object

Open once and bind the strong ETag and object size. Give each request the
same revision and absolute deadline. An independent request can use `Latest`.

```hirsel
let o = s3.opener(client)
let meta = s3.stat(o, key, Latest, deadline)?
let pin = s3.revision(meta)?
let request = s3.GetRange(
    key: clone(key), lo, hi, revision: pin, buffer: list.with_capacity(hi - lo), deadline,
)
let (status, data) = s3.read_range(o, take request)
let _ = status?
```

On `Precondition`, discard the entire read, including earlier results. Start
again from the opening request only if the caller's remaining budget and
deadline allow it. The client never switches to a historical version.

## Laws

```sh
hirsel test . --all --filter revision_range --grant Tasks --frozen --package-store vendor -j 2
```

The repository includes the locked `aws_sigv4` 1.0.6 root in `vendor`. The laws run against the simulated S3 service on a simulated network. They need no host network access.

[Real-endpoint tests](tests/real/README.md) run against Garage and SeaweedFS in CI and against Scaleway Object Storage by hand.

## Specification

[SPEC.md](SPEC.md) specifies every public operation, the retry table and the simulator.

The reservation law uses a synthetic sealed credential. Keep the provider and policy in one argument.

```sh
hirsel test . --all --filter start_admits_its_reservation --frozen --package-store vendor --grant Clock --grant Tasks --grant 'Cred:credential=sealed:reservation kdf' -j 2
```
