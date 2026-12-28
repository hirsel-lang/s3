# Real-endpoint interop

`run.py --server garage|seaweedfs --work DIR` runs the `local/s3_real`
consumer (`main.hirsel`) against a real S3 server. CI runs it as the
`interop` job in `.github/workflows/interop.yml`, once per server.

## Traffic path

```
consumer --TLS, SNI s3.interop.localhost:38443--> front.py --> Toxiproxy :38080 --> server
                                                      boto3 oracle -------------------> server
```

- The servers (Garage v2.6.0, SeaweedFS 4.56) and Toxiproxy 2.13.0 are pinned
  by image digest in `run.py`. All containers are named `hirsel-4447-*` and run
  on the host network.
- `run.py` creates a throwaway P-256 CA and a leaf certificate for
  `s3.interop.localhost`. The consumer trusts only that CA: the build bakes in
  a `Tls` grant pinned to the CA's SHA-256, and the client receives the CA
  bytes as `Roots`. `front.py` rejects any handshake whose SNI is not the
  expected name, and the run fails on any rejected traffic.
- The oracle is boto3. It talks to the server port directly, never through
  the front or our client. Every object is read back and compared with the
  bytes `run.py` generated: the SHA-256, the ETag S3 defines (the MD5, or the
  MD5 of the part MD5s with `-N` for multipart), and the server's own
  `ListObjectsV2`.

## Cases

| Case | What it checks |
| --- | --- |
| upload | Plain PUT, no-clobber PUT, and a 3-part no-clobber multipart. Each object and its ETag are read back by the oracle. |
| read | A whole GET, and a ranged GET that crosses a part boundary. The front log must show a GET carrying the exact `Range`. |
| resume | A Toxiproxy `limit_data` toxic cuts the 1 MiB body mid-stream. The client must resume with `Range: bytes=K-` (K > 0) and `If-Match` set to the server's ETag. The bytes must still match. |
| conditional | Create-if-absent, no-clobber on an existing key, if-absent on an existing key, If-Match with a stale ETag, and If-Match with the current ETag. The front log must show the exact `If-None-Match` and `If-Match` header values sent. |
| list | Pages of 2 under `obj/`. The client's listing must equal the oracle's `ListObjectsV2`, and both must equal the uploaded set. |
| erase | Direct HTTP over IPv4 loopback with `System` deletes the uploaded objects. The oracle checks that each is absent. |
| abort | A multipart upload with parts, then an abort. A `DELETE ?uploadId=` must reach the server, no upload may remain pending, and no object may exist. |
| fault redirect | `front.py` answers the PUT with 307 TemporaryRedirect. If the client reports success, the object must really exist. Otherwise the outcome must be fatal or retriable and no object may exist. |
| fault throttle | Two 503 SlowDown replies, each with `Retry-After: 0`. The client must back off, send a third PUT, and store the object. |
| fault truncated-complete | The CompleteMultipartUpload reaches the server, which commits it. Just before forwarding it, `front.py` arms a Toxiproxy `limit_data` toxic, so only the first 40 bytes of the reply come back and the connection drops. The front removes the toxic before the client can reconnect. The client may report `created` only if the object really exists with the right bytes, and its ETag equals the server's multipart ETag. Otherwise the outcome must be fatal, uncertain or retriable. Today the client resolves with a HEAD and reports the server's ETag. |

Expected values come from the uploaded bytes and the S3 specification, never
from this client.

### Why the 307 and 503 come from `front.py`

Toxiproxy works at the TCP level only: latency, bandwidth, `limit_data`,
`reset_peer`, and similar. It cannot answer with an HTTP status. So the 307
and the 503 are synthesised by `front.py`, which matches on method and path
and never forwards the matched request. Toxiproxy makes both cuts: the body in
the resume case, and the Complete reply in the truncated-complete case.

## Server deviations

`run.py` asks each server, through boto3, whether it honours conditional PUT
headers before it judges the client. A server that ignores a header is
recorded as `DEVIATION`. The client must still send the right header and
report what the server actually did (`created` or `applied`, with the
server's ETag).

- **Garage v2.6.0** ignores `If-None-Match: *` and `If-Match` on PutObject
  and answers 200. It stores the body either way.
- **SeaweedFS 4.56** passes every case, with no deviations.
