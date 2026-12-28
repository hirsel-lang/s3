# Real-endpoint interop

`run.py` drives the same Hirsel consumer (`main.hirsel`) against three
servers. CI runs Garage and SeaweedFS in Docker. The Scaleway test runs
only by hand. Install the pinned boto3 oracle from `requirements.txt`.

## Scaleway Object Storage

Use a dedicated bucket with one-day expiration. In the shell running the
test, export `HIRSEL_S3_TEST_ENDPOINT` (an HTTPS service URL),
`HIRSEL_S3_TEST_REGION`, `HIRSEL_S3_TEST_BUCKET`, `HIRSEL_S3_TEST_ACCESS_KEY`
and `HIRSEL_S3_TEST_SECRET_KEY`. Missing settings are an error. Keep these
values out of command arguments, CI and logs. From the repository root run

```sh
python3 tests/real/run.py --server scaleway --hirsel "$(command -v hirsel)" --work .interop-work
```

The runner removes those variables before invoking the compiler. At launch
it supplies the signing secret through a `Secret` environment grant and
the other four settings through `Env`. Neither client uses the fault proxy.
The Hirsel client uses system roots and the endpoint name for TLS SNI in
path style, or the bucket-qualified name in virtual-hosted style. The
oracle always uses path style.

Each run owns a new `s3-interop-<uuid>/` prefix. It reads versioning and
lifecycle settings without changing them. On exit, including a failed case
or an interrupt, it aborts leftover uploads, deletes objects and any versions
and delete markers under that prefix, and checks both listings for leftovers.
Allow the test credential to list and remove versions and pending uploads.
The normal payload is about 40 MiB, including boto3 reads and the aborted
upload. A forced process kill cannot run cleanup.

## Docker traffic path

`run.py --server garage|seaweedfs --work DIR` builds with a new test CA
for each run. Use a disposable working directory.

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
| resume | In Docker, Toxiproxy cuts the 1 MiB body and the front checks automatic recovery with `Range: bytes=K-` (K > 0) and `If-Match`. On Scaleway the consumer closes the stream after a partial read. It requests the remaining range with a stale ETag, then with the opening ETag. Only the latter may succeed. Both paths compare all bytes. |
| conditional | Create-if-absent, no-clobber on an existing key, if-absent on an existing key, If-Match with a stale ETag, and If-Match with the current ETag. The front log must show the exact `If-None-Match` and `If-Match` header values sent. |
| list | Nine keys in pages of two, including spaces, literal percent escapes, plus signs, XML metacharacters and Unicode. Compare keys, sizes and ETags against the generated fixtures and boto3. Check `reused_responses` on a single lane against connection IDs in Docker and require reuse on Scaleway. |
| erase | Delete uploaded keys and an absent key. boto3 verifies absence. Docker uses direct loopback HTTP for this case. |
| settings and wrong secret | On Scaleway compare versioning and expiration days with boto3. Both clients must get HTTP 403 with `SignatureDoesNotMatch` when signing a GET with an incorrect key. |
| abort | A multipart upload with parts, then an abort. A `DELETE ?uploadId=` must reach the server, no upload may remain pending, and no object may exist. |
| fault redirect | `front.py` answers the PUT with 307 TemporaryRedirect. If the client reports success, the object must really exist. Otherwise the outcome must be fatal or retriable and no object may exist. |
| fault throttle | For each of 429 and 503, answer two PUTs with `Retry-After: 1`. Measure both waits at the front and read the third PUT back from the server. |
| fault truncated-complete | The CompleteMultipartUpload reaches the server, which commits it. Just before forwarding it, `front.py` arms a Toxiproxy `limit_data` toxic, so only the first 40 bytes of the reply come back and the connection drops. The front removes the toxic before the client can reconnect. The client may report `created` only if the object really exists with the right bytes, and its ETag equals the server's multipart ETag. Otherwise the outcome must be fatal, uncertain or retriable. Today the client resolves with a HEAD and reports the server's ETag. |

Expected values come from the uploaded bytes and the S3 specification, never
from this client.

### Why the 307, 429 and 503 come from `front.py`

Toxiproxy works at the TCP level only: latency, bandwidth, `limit_data`,
`reset_peer`, and similar. It cannot answer with an HTTP status. The Docker
front synthesises these statuses by matching method and path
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
- **Scaleway Object Storage** returned 412 for both a conflicting create and
  a stale conditional PUT and 200 for a matching PUT. No deviations observed.
  The fault cases run only in Docker.
