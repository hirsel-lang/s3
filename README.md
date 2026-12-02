# hirsel.ai/s3

An Amazon S3 client for Hirsel. The package is `hirsel.ai/s3@1`. It depends on `std@1` only and declares `authority: []`.

It provides:

- a laned client with conditional writes, multipart uploads, ranged and resumed reads, listings and request counters (`s3`);
- AWS Signature Version 4 signing and presigned URLs (`s3.sigv4`);
- an HTTP route that relays one stored object under RFC 9110 range rules (`s3.serve`);
- a simulated S3 service, simulated nodes and a ready bucket for laws (`s3.sim`, `s3.sim_node`, `s3.bucket`).

Byte ranges are HTTP, not S3. The range type `Want` and its span rule live in `std.object`; the Range and Content-Range field codecs live in `std.http_object`.

## Using the client

`requested_lanes: 0` picks the default of eight lanes.

```hirsel
let config = s3.LaneConfig(requested_lanes: 0, lane_bytes: 1048576)
let mut client = s3.start(net, tasks, take bucket, take credentials, None, take trust, clock,
    random, config, deadline)?
let (meta, body) = s3.fetch(mut client, "reports/2026.csv", take into,
    s3.deadline_after_ms(client, 2000))
```

Open the client with a Net grant that covers the endpoint's DNS name, connect addresses and TLS name.
The access key secret stays in a `Secret` with the `kdf` use.

## Laws

```sh
hirsel test . --locked
```

The laws run against the simulated S3 service on a simulated network. They need no host network access.

## Specification

[SPEC.md](SPEC.md) specifies every public operation, the retry table and the simulator.
