# S3

This chapter specifies `hirsel.ai/s3`: an Amazon S3 client, AWS Signature Version 4 signing, an object route over HTTP, and a simulated S3 service for laws.

**References.** The wire protocol follows the [Amazon S3 API Reference](https://docs.aws.amazon.com/AmazonS3/latest/API/Welcome.html).
Request signing follows [AWS Signature Version 4 for API requests](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).
Conditional writes follow [Add preconditions to S3 operations with conditional requests](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-requests.html).
Byte ranges, `If-Match`, `If-None-Match` and `If-Range` follow [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) §13 and §14.
The range type, its parser and its span rule live in [`std.http_range`](https://github.com/hirsel-lang/hirsel/blob/main/core/std/api/http_range.md).

**Naming.** A dependent that does not alias the package writes `s3.start`, `s3.Client` and so on for the root module.
The other modules are `s3.serve`, `s3.range_reads`, `s3.wire_request`, `s3.xml_reply`, `s3.sim`, `s3.sim_node`, `s3.sim_wire`, `s3.sim_history` and `s3.bucket`.

**Rule numbers.** S3-n are the package's rules.

### S3-1: The client

A `Bucket` names an HTTP or HTTPS endpoint, AWS region, nonempty bucket
name, key prefix and addressing style. The endpoint must parse with
`std.uri.parse` and have a nonempty host and a valid HTTP authority. It may
include a port and a base path. User info, queries, fragments and IPv6 zone
identifiers are refused. A single-label name, a loopback host and a public
host follow the same rules.

`Path` sends `/<bucket>/<key>`. `Virtual` sends `/<key>` and prepends
`<bucket>.` to the host. IP literals require `Path` and connect directly
without DNS. An IPv6 literal keeps its brackets in the HTTP Host field,
as in `[::1]:9000`. The client omits the default port (80 for HTTP, 443
for HTTPS) even when supplied, includes any other port and signs exactly
the authority it sends. Grant Net for the connect addresses, for DNS when
using a name, and for TLS when using HTTPS. TLS verifies a DNS name or the
unbracketed IP address against the certificate.

A base path of `/storage` or `/storage/` prepends `/storage` to both styles.
The client treats each segment as URL-encoded bytes, encodes it once for S3
and preserves escaped slashes, empty segments and dot segments. Keys and
`Bucket.prefix` are literal bytes relative to the bucket. The base path
enters the signed request target once, including on retries, multipart
requests, ranged reads, bucket operations and credential checks. It stays
out of listing prefixes, returned keys and relay grants. The pool's lanes
apply their endpoint and trust after the relay checks the bucket-level key.
`start` refuses an encoded base over 4096 bytes excluding the joining slash.
The fixed name, authority, region and encoded bucket path limits are 320,
328, 64 and 192 bytes respectively. An invalid endpoint gives `Fatal(Malformed)`.

`s3.Trust = System | Roots(Bytes) | Simulator`. `System` uses system TLS
roots and `Roots(pem)` uses the supplied bundle. Both accept ordinary HTTP
without a simulator proof. `Simulator` requires HTTP and a valid
`x-hirsel-sim-proof` for the request on every response, including errors.
Missing or incorrect proof and HTTPS with `Simulator` give `Fatal(Malformed)`.
`proven` reports whether the client requires this proof. Openers, range
readers and the HTTP object route use the same lanes and checks.

The access key secret stays in a `Secret` with the `kdf` use. PUTs and
upload parts carry CRC32C. The client signs with `UNSIGNED-PAYLOAD` and
leaves TLS GET integrity to the record layer. Plain HTTP provides no
transport confidentiality.

`start` takes `cred.Credentials`, an optional checked `cred.RefreshSource`,
a trust policy, a clock, Random and Tasks capabilities, a lane count and
the admission budget per lane. Pass zero for the default of eight lanes.
Eight lanes reached 96% of the peak in the 512 MiB Tigris sweep.
Each lane owns a connection
and all of its HTTP buffers. The resolver refreshes DNS at 300-second
intervals, opens connections to addresses with throughput at or above the
median, and breaks ties by the fewest open lanes. Only transfers of at least
1 MiB set an address's throughput. A lane keeps a working connection unless
at least half of the measured addresses are more than twice as fast as its
own. Failed connects cool down for 100 ms.
A lane closes a connection after four seconds idle and limits reuse to
one second idle for conditional PUT and multipart complete. Dropping the
client cancels its tasks and closes their connections.

`start_simulated` takes an endpoint created by `s3.sim.start_service`.
`simulated` reports whether the client was started with that endpoint.
`bucket_config` returns the configured bucket and prefix along with its
endpoint settings. `endpoint_secure` reports whether the configured scheme
is HTTPS.
`set_prefix` points the client's later requests at another key prefix of
the same bucket and returns the previous one. The prefix only names keys:
the credentials, endpoint and lanes stay the client's, and openers made
earlier keep their prefix.

Ordinary calls share one reply channel per client, paid for by `start`, so a
call charges nothing to the caller's limit for its reply. Each request carries
a ticket that never repeats on its client, and a call takes only the reply
with its own ticket, or the failure of the lane holding its request. The
channel holds five events per lane, the most a lane can owe, so late replies
never displace a failure. A call
cancelled while a lane holds its request leaves that reply behind. A later call
discards it, and discards anything still queued when it starts. A batch
(`fetch_ranges`, `parts`, `fetch_parts`) draws one ticket per job.

`isolated_request` pre-encodes an object path for the supplied prefix and key. Use it with the client that prepared it. `fetch_isolated` and `store_if_isolated` send each request with its own reply channel and use the pre-encoded storage instead of the client's path buffer, so cancellation cleanup can call them inside a finalizer grant. The supplied deadline covers queue admission and the reply. If it passes after the lane accepted the request, the lane owns the request storage and the prepared request expires. An isolated conditional PUT reports that outcome as uncertain. `ISOLATED_REPLY_BYTES` is the charge for one reply channel.

A direct client reserves up to two lanes for serving work, leaving at least
one lane for bulk work. A one-lane client shares that lane. Multipart parts,
upload initiation and completion, part-sized bodies (at least 5 MiB), and
`fetch_range`, `fetch_ranges` and `fetch_parts` use the bulk lanes. Bulk
batches use at most the lesser of the available bulk lanes, any explicit
stream limit and the number of caller-funded bodies or range buffers.
In `fetch_ranges` and `fetch_parts`, a lane with no range left to start takes
the unread end of the range expected to finish last, so one slow connection
does not hold up the batch. It does so only for ranges of at least 2 MiB with
a strong ETag and at least 100 ms left, and takes between 1 and 4 MiB at a
time, sized so that both lanes finish together. The second request carries
`If-Match` with the ETag of the first. If an unpinned range's object changed
in between, the client reads that range again from its start, once. Each
takeover costs one more GET and, until the range is joined, a buffer of the
size taken over from the client's own grant. Without room for the buffer the
range goes on alone. The lane that was cut short closes its connection.
A relayed client never does this.
Small requests try serving lanes first and can claim an idle bulk lane.
A bulk lane holds at most one accepted job at a time.

`read_range` and `read_ranges` send buffered GETs through an `Opener`.
Their lane selection rotates within the eligible class, and individual ranges
of at least 5 MiB count as bulk. `read_ranges` refills lanes as replies
arrive and returns results in input order. It runs at most the requested
stream count or available lane count, whichever is smaller. At width zero
it returns `Precondition` and the supplied buffers. The supplied deadlines
cover both admission and completion. A timeout after admission may leave
the buffer with the worker until it finishes.

`client_wall_ms` returns wall time in milliseconds from the client's clock. `deadline_after_ms` uses its monotonic clock for request deadlines.

`split` moves the request state and the worker lifetime out of a client.
`Requests` can move to another task, where `attach(requests, None)` makes it a client again. On the opening task, pass the original Workers to `attach` to restore the split client.
The original task keeps `Workers` until the request task has stopped.
`matches_lanes` checks the effective lane count and per-lane grant. It treats
a requested count of zero as the default.

`Meta` carries the object size, an inline ETag, optional CRC64/NVME and an
optional 16-byte put-id. An ETag holds up to 64 octets and its length. A
longer ETag is malformed. Writes return `Created(meta)` or `Exists` where
the operation uses a no-clobber precondition.

| Operation | Result |
| --- | --- |
| `fetch(key, take into, deadline_ns)` | Appends the object and returns metadata plus the original buffer. A known body that exceeds spare capacity gives `TooLarge` before reading it. |
| `fetch_if_changed(key, unchanged, take into, deadline_ns)` | Uses `If-None-Match`. Returns `None` on HTTP 304, or the new metadata and body on success. |
| `bucket_location(deadline_ns)` | Reads the location constraint of the configured bucket. |
| `fetch_range(take range)` | Appends the requested half-open interval. Metadata includes the full object's size. |
| `pause_retry(attempt, deadline_ns)` | Waits with bounded transport backoff and jitter between attempts of a multi-request operation. Attempt 0 is the first retry. |
| `fetch_parts(key, take buffers, deadline_ns)` | Reads contiguous ranges sized by each buffer’s spare capacity, with a single ETag pinned across the lanes. Appends bytes to the original buffers in order and leaves unused buffers as supplied. |
| `store(key, take body, deadline_ns)` | Overwrites a key and returns metadata and the caller's buffer. `Meta.version` is the `x-amz-version-id` the bucket answered, or `None` on a bucket without versioning (S3 answers `null` there). Every read and write that returns `Meta` fills it the same way. |
| `store_no_clobber(key, take body, deadline_ns)` | Conditionally creates the key and returns `Created` or `Exists` with the caller's buffer. |
| `store_no_clobber_source(key, take source, deadline_ns)` | Uses the same precondition and resolution with a replayable fixed-length `PutSource`. |
| `store_if(key, pre, take body, deadline_ns)` | Sends `If-Match` for `Match(etag)` or `If-None-Match: *` for `Absent`. Returns `Applied(meta)` or `Mismatch` with the original body. |
| `store_if_retry(key, pre, take body, deadline_ns)` | Also retries uncertain responses within the same attempt budget. An exhausted budget after possible delivery returns `Uncertain`. Resolve `Mismatch` by reading the object. |
| `store_if_issue(key, pre, take body, deadline_ns)` | Returns `PendingStore` as soon as the lane accepts the retrying PUT. A precondition refusal or closed lane returns the original body and error. |
| `store_if_finish(take pending)` | On the issuing client, waits for that PUT's result and returns the original body. The lane runs the retries even if the caller drops the pending result. |
| `list(mut out, prefix, after, limit, deadline_ns)` | Appends one lexical page of at most `limit` entries, capped by the S3 maximum `LIST_PAGE_MAX`. Returns `TooLarge` for zero or if it cannot reserve room for the page. If `Page.truncated` is true, use `push_key` to write `Page.after` into an empty string and pass that key as `after` on the next call. |
| `erase(key, deadline_ns)` | Deletes a key. An absent key is success. Under versioning this adds a delete marker and keeps the object as a noncurrent version. |
| `erase_version(key, version, deadline_ns)` | Deletes one version for good ([DeleteObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html) with `versionId`). A credential without `s3:DeleteObjectVersion` answers `Fatal(Status(403, code))`; a version the bucket does not have answers `NotFound`. |
| `inspect_versioning(deadline_ns)` | Reads [GetBucketVersioning](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html). See [Protection inspection](#protection-inspection). |
| `inspect_retention(prefix, deadline_ns)` | Reads the lifecycle configuration for one key prefix. See [Protection inspection](#protection-inspection). |
| `list_delimited(mut out, prefix, delimiter, continuation_token, limit, deadline_ns)` | Appends objects and returns common prefixes as strings relative to the client's bucket prefix. Objects and prefixes share the page limit. Pass `next_continuation_token` back with the same prefix and delimiter when `truncated` is true. |
| `upload(key, mode, deadline_ns)` | Begins a multipart upload and assigns the put-id. |
| `parts(mut upload, take bodies, deadline_ns)` | Uploads a batch concurrently, numbers parts in input order across calls, and returns the buffers. If a batch fails, its part numbers can be reused by retrying it. |
| `complete(take upload, deadline_ns)` | Publishes the multipart object. In `NoClobber` mode it sends `If-None-Match: *`. |
| `complete_unresolved(upload, deadline_ns)` | Sends completion and returns any uncertain outcome to the caller. The caller retains the upload handle. |
| `abort(take upload, deadline_ns)` | Stops a multipart upload. An absent upload is success. |
| `list_multipart_uploads(prefix, delimiter, key_marker, upload_id_marker, limit, deadline_ns)` | Returns upload keys, opaque IDs, initiation timestamps when present, and common prefixes. Pass the next markers back when `truncated` is true. A common prefix can end a page with only a key marker. |
| `abort_multipart_upload(key, upload_id, deadline_ns)` | Stops the upload identified by its key and ID. An absent upload is success. |
| `pending_uploads(mut out, prefix, deadline_ns)` | Appends handles for up to 16 multipart uploads still pending under the prefix and returns true when more remain. Abort them and list again. |
| `pending_uploads_page(mut out, prefix, after, deadline_ns)` | Lists pending upload handles with their relative object keys. Pass the returned cursor to continue. `None` marks the final page. |

#### Streaming a conditional PUT

A `PutSource` carries the exact content length, its CRC32C and a sender to the
source owner. The client asks for one `PutRead` at a time, with a positional
offset and space for at most 64 KiB. Reply with a prefix of that length, empty
bytes for EOF, or an error. Each PUT attempt starts at offset zero. The same
immutable source must stay available until the client closes its sender.

The client signs the fixed request with the existing no-clobber precondition,
put-id and CRC32C. It checks the source's checksum and confirms EOF at the
declared length before sending the final bytes. An empty object is checked
before its request head. A short or overlong source, an incorrect checksum or
a failed source read returns `Fatal(Source(...))`. The client waits for a
source reply only through the original request deadline. A lost PUT response
uses the same HEAD and put-id reconciliation as a buffered write.

#### Request counters

Use `request_monitor(client)` to hold a read handle while the client runs in
another task. `request_counts(monitor, kind)` sums the per-lane totals published
when jobs finish, plus any completed background credential checks. The counters
start at zero for each client and follow it through `split` and `attach`.

`ObjectRequest(op)` includes the startup location GET as `S3GetBucketLocation`.
`ReconcileWrite` counts HEAD probes separately from the job that issued them.
`ValidateCredentials` counts the signed bucket HEAD for a credential check.
Jobs count operations handed to a lane, or credential checks. Attempts count
each exchange, including failures before sending. Retries count additional
attempts for the same job and kind. Starts count requests that may have sent
bytes. Responses count accepted response heads, including error statuses.
Of these, `reused_responses` counts heads received on connections that
already carried a response, even if the previous operation was different.
Successes count usable exchange results. For a streamed object, that means
the head and handoff succeeded. The counters measure client activity and
cannot establish what the provider received or billed.

#### Opening an object for a relay

See [HTTP response outcomes](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/http.md#http-10-outcomes) for the object
route rules.

`opener(client)` returns an `Opener`, a handle any task can use while the
client lives; `share_opener` copies it, for instance into each connection's
state of an HTTP server. Each call is answered on its own channel, and a
caller that stops waiting leaves the lane serving others.
`opener_deadline_ms(opener, ms)` is the deadline `ms` from now.

For `open` and `stat`, `deadline_ns` covers admission to the lane and the
reply wait. If admission times out, the caller keeps the request. Once the
lane accepts a request, it owns cleanup and skips a read that has expired
while queued. An admission or reply timeout returns `Error(Retriable(Deadline))`.

`open(opener, key, want, revision, deadline_ns)` sends a signed GET and returns at the
store's head, with the body unread on the connection it hands back:
`Ready(part, connection)` or `Unsatisfiable` for the store's 416. `Want` is `std.http_range.Want`, 
RFC 9110 §14.1.2's byte range: `Whole`, `From(first)`, `Span(first, last)`
with `last` inclusive, or the suffix `Last(n)`; its Range field is signed
with the request. `Part` holds the status, the half-open span
[first, end), the whole object's size and its ETag. A 206 whose
Content-Range is not the span `std.http_range.range_span(want, size)` gives, or a 200 without
Content-Length, is `Fatal(Malformed)`. `stat(opener, key, revision, deadline_ns)`
returns the object's `Meta` from a HEAD. `std.http_range.range_span(want, size)` is the span a
range selects, or `None` when it is unsatisfiable.
[`s3.serve`](#s3-6-serving-an-object-over-http) serves an object by range with these.

`push_key(mut out, key)` appends a listed key's text. `push_tag(mut out, etag)` appends an
ETag's field value, quotes included; each grows `out` by the key's or tag's length.
`strong_match(etag, value)` is RFC 9110 §8.8.3.2's strong comparison.

A retried multipart initiation can leave a pending upload if the first
reply was lost. It publishes no object. The owner of the prefix can
abort those pending uploads during recovery: `pending_uploads` lists them and
`abort` stops each one. `list_multipart_uploads` and `abort_multipart_upload`
provide the same recovery using keys and IDs. Both operations use keys
relative to the prefix configured on the client.

#### Deadlines and retries

Deadlines are absolute monotonic nanoseconds on the Clock the client was
started with. `deadline_after_ms(client, ms)` returns the deadline `ms`
milliseconds from now on that clock. Each operation can make five
attempts before its deadline. A conditional write can issue a HEAD within
an attempt to determine whether it committed. Retries use exponential
backoff and draw jitter from the supplied Random capability.

`Fatal` covers terminal server statuses or malformed protocol data.
`Retriable` reports the cause when the attempt or time budget runs out.
`Uncertain` means a conditional write or completion may have committed.
`TooLarge` covers caller capacity and response bounds. `NotFound` is a
missing object. `Precondition` includes an invalid interval or an unsatisfied representation condition.

`error_text(e)` renders an `Error` as its constructors with their payloads,
every nested cause included, for example `Retriable(Http(Connect(Denied)))`
or `Retriable(Net(Tls(Certificate(Expired))))`. A `Status` shows its code and
the reply's S3 error code when that is 1 to 64 ASCII letters and digits, as
`Fatal(Status(403, AccessDenied))`. Nothing else from a reply body is shown.

| Phase and response | Action |
| --- | --- |
| DNS, connect, TLS or a reset before any request byte committed | Retry. |
| Request bytes committed, then reset, timeout or EOF before a response head | Retry reads and idempotent writes. Resolve conditional PUT and complete by HEAD. |
| HTTP 499, 500, 502 or 504, or XML `InternalError` | Retry or resolve as above. |
| HTTP 429, or HTTP 503 / XML `SlowDown` | Use throttle backoff for idempotent operations. A single valid 429 or 503 `Retry-After` (seconds or HTTP date) sets the earliest retry time within the request deadline. Resolve conditional PUT and complete by HEAD. |
| HTTP 400 `RequestTimeout` | Retry. |
| HTTP 403 `RequestTimeTooSkewed` | Correct the signing time from the reply's `ServerTime` and retry once. Later requests on that lane keep the correction. |
| HTTP 400 or 403 `ExpiredToken` | Refresh and validate new credentials, then retry once. If refresh fails, return the server status as `Fatal`. |
| HTTP 304 or 412 on a no-clobber request | Return `Exists`. Use HEAD when an earlier attempt was uncertain. |
| HTTP 409 on a pinned range | Retry with the original condition. |
| HTTP 412 on a pinned read | Return `Precondition` immediately. |
| HTTP 404 | Return `NotFound`. Erase and abort succeed, except for `NoSuchBucket`, which is `Fatal`. |
| Other 4xx | Return `Fatal`. |
| HTTP 200 with an S3 XML error body, except GET object data | Classify by its error code. |
| GET interrupted after bytes arrive | Resume at the first unread byte with `Range` and the original strong ETag in `If-Match`. Without a strong tag, stop and return the error. |

`store_if` retries before request delivery, on HTTP 409, on HTTP 400
`RequestTimeout`, and after the skew and expired-token replies above. HTTP 412 returns `Mismatch`. A lost reply after delivery
may have started, HTTP 429, HTTP 499 and HTTP 5xx return `Uncertain` for the caller to
resolve. `Match` requires a strong ETag.

Plain PUT, no-clobber PUT and multipart initiation send the operation's 128-bit random put-id
as `x-amz-meta-hirsel-put-id`. When resolving a write, HEAD returns
`Created` for the same put-id and `Exists` for a different or missing
put-id on the identified object. A missing object permits another attempt.
An `Overwrite` completion never returns `Exists`: with a different put-id at
the key it is sent again. After a lost reply or an unresolved
completion, an error from a later attempt returns `Uncertain`. An answered 5xx
followed by a HEAD that finds no object is settled as not stored.

On plain HTTP, a connection reset while sending a conditional PUT's fixed
body leaves the message incomplete. The client retries it as a request that
could not apply. A reset while reading the reply retains uncertainty.

For dynamic credentials, build a checked source with `cred.refresh_source`.
`start` refuses a refresh source over HTTP with `Fatal(Malformed)`.
Its settings select when to refresh and the initial retry delay. The client
requires a successful signed HEAD and an unexpired replacement before swapping
credentials. It retains the current credentials until a replacement succeeds
or the current credentials expire. Static credentials enter through
`cred.from_secret`.

If the client's credentials have expired and it cannot refresh them, it
returns `Retriable(CredentialRefresh(reason))` before sending the object request
or waiting for retry backoff. The reason identifies a missing source, an already
used refresh attempt, a provider error, a signer error, or a rejected
replacement. An elapsed request deadline returns `Retriable(Deadline)`.
A write still awaiting reconciliation returns `Uncertain` with the reason
that made the write uncertain.

`request_lanes(requests)` returns the active lane count and each lane's byte grant. A caller can size a consumer of a transferred `Requests` endpoint before attaching it.

`range_lanes` gives the number of lanes available through an opener. `read_range_joined` reads on one of those lanes. Once the lane accepts the read, the caller waits for the lane to return the buffer, including during cancellation cleanup. The read uses the supplied request deadline. A part-sized read requires a bulk lane.

### Lifecycle inspection

`open_lifecycle_reader(net, clock, bucket, credentials, expected_owner)`
binds a read-only reader to a general-purpose bucket on any S3 endpoint.
Grant its dedicated credentials only `s3:GetLifecycleConfiguration` on that
bucket. The reader requires HTTPS and uses scoped Net, system TLS verification
and the configured addressing style. On non-AWS hosts it signs and sends
the endpoint's base path. On AWS service hosts it accepts only an absent
path or `/` and returns `UnsupportedBinding` for any other path.

On an AWS endpoint, `expected_owner` must be `Some` 12-digit account ID,
sent as a signed `x-amz-expected-bucket-owner` header; `None` returns
`MissingOwner` and a malformed ID returns `InvalidOwner`. On any other
endpoint the header has no defined meaning, so `Some` returns
`UnexpectedOwner` rather than dropping the owner. An endpoint that is not
HTTPS, or a host under an AWS suffix in no recognised form, returns
`UnsupportedBinding`. The rule classifies the host the reader connects to,
derived once for both the rule and the connection: `<bucket>.<endpoint
host>` in virtual-hosted style and the endpoint host in path style.

#### AWS endpoints

The endpoint is AWS exactly when the connected host is a service host of the
bucket's partition in path style, or `<bucket>.` followed by one in
virtual-hosted style, written in lowercase with no trailing dot and no
explicit port, where `<bucket>` is the bucket's name and `<region>` is its
`aws_region` (lowercase letters, digits and `-`, 1 to 32 bytes, starting and
ending with a letter or digit). An empty port (`host:`) is the default port
([RFC 3986 §6.2.3](https://www.rfc-editor.org/rfc/rfc3986#section-6.2.3)),
not an explicit one.

The bucket's partition is the first row below whose region prefix starts
`aws_region`, and `aws` when none does, as botocore picks the first partition
for a region that matches no other. Each row is one partition of
[`partitions.json`](https://github.com/boto/botocore/blob/eafc5e206d781347b74210db3059608ca0e8a284/botocore/data/partitions.json): its
`dnsSuffix`, `dualStackDnsSuffix`, the fixed prefix of its `regionRegex`, and
its `implicitGlobalRegion` as the global region.

| Partition | Region prefix | `dnsSuffix` | `dualStackDnsSuffix` | Regional labels | Global labels | Acceleration labels |
| --- | --- | --- | --- | --- | --- | --- |
| `aws` | (any other) | `amazonaws.com` | `api.aws` | `s3.`, `s3-`, `s3.dualstack.`, `s3-fips.`, `s3-fips.dualstack.` | `s3`, `s3-external-1` (global region `us-east-1`) | `s3-accelerate`, `s3-accelerate.dualstack` |
| `aws-cn` | `cn-` | `amazonaws.com.cn` | `api.amazonwebservices.com.cn` | `s3.`, `s3-`, `s3.dualstack.` | none | none |
| `aws-eusc` | `eusc-de-` | `amazonaws.eu` | `api.amazonwebservices.eu` | `s3.` | none | none |
| `aws-iso` | `us-iso-` | `c2s.ic.gov` | `api.aws.ic.gov` | `s3.`, `s3-fips.`, `s3-fips.dualstack.` | none | none |
| `aws-iso-b` | `us-isob-` | `sc2s.sgov.gov` | `api.aws.scloud` | `s3.`, `s3-fips.`, `s3-fips.dualstack.` | none | none |
| `aws-iso-e` | `eu-isoe-` | `cloud.adc-e.uk` | `api.cloud-aws.adc-e.uk` | `s3.` | none | none |
| `aws-iso-f` | `us-isof-` | `csp.hci.ic.gov` | `api.aws.hci.ic.gov` | `s3.` | none | none |
| `aws-us-gov` | `us-gov-` | `amazonaws.com` | `api.aws` | `s3.`, `s3-`, `s3.dualstack.`, `s3-fips.`, `s3-fips.dualstack.` | none | `s3-accelerate`, `s3-accelerate.dualstack` |

A service host is `<regional label><region>.<dnsSuffix>`,
`<global label>.<dnsSuffix>` when `<region>` is the global region, or
`<acceleration label>.<dnsSuffix>` in virtual-hosted style only. No S3 host is
built on a `dualStackDnsSuffix`. The labels come from
[S3 endpoints](https://docs.aws.amazon.com/general/latest/gr/s3.html)
(regional, dual-stack and FIPS),
[legacy endpoints](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html#VirtualHostingBackwardsCompatibility)
(`s3-<region>` and the global `s3.amazonaws.com`),
[Transfer Acceleration](https://docs.aws.amazon.com/AmazonS3/latest/userguide/transfer-acceleration-getting-started.html),
[China virtual hosting](https://docs.amazonaws.cn/en_us/AmazonS3/latest/userguide/VirtualHosting.html),
and the S3 hostnames of [`endpoints.json`](https://github.com/boto/botocore/blob/eafc5e206d781347b74210db3059608ca0e8a284/botocore/data/endpoints.json)
(China dual-stack, `s3-external-1`, and the isolated and European Sovereign
Cloud partitions).

The rule fails closed. A connected host that equals or ends in any
`dnsSuffix` or `dualStackDnsSuffix` above, compared without case and ignoring
trailing dots, and is not exactly a service host of the bucket's partition
(after `<bucket>.` in virtual-hosted style) is refused with
`UnsupportedBinding`. So is one that a dotted bucket and a non-AWS endpoint
host spell together, such as bucket `s3.us-east-1.amazonaws` on endpoint
`https://com`. That covers uppercase or trailing-dot spellings, an explicit
port, a region that differs from `aws_region` or a host in another
partition, any host under a `dualStackDnsSuffix`, the global endpoint outside
`us-east-1`, path-style acceleration, a label the partition's row lacks (such
as FIPS or acceleration in China), access point, control and VPC endpoint
hosts, and a bucket already in the configured host. Every other host is a
non-AWS endpoint.

`inspect_lifecycle(mut reader, prefix, deadline_ns)` reads
[GetBucketLifecycleConfiguration](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLifecycleConfiguration.html)
with an absolute monotonic deadline. Supply a literal key prefix ending in
`/`. The request uses the bucket's coordinates and does not send the
protected prefix or the `Bucket.prefix` from the configuration. The reader
follows no redirects and has no write operation.

`VerifiedNoMatch` requires either a complete configuration with no
potentially matching enabled rule or a bound 404 with the structured code
`NoSuchLifecycleConfiguration`. A bucket with no lifecycle reads as no rules
whether the endpoint answers that 404, with `Absent` evidence, or a 200 with
an empty `<LifecycleConfiguration/>`, with its `Configured` digest. For matching, literal ancestor, equal and
descendant prefixes overlap. Tag and size predicates cannot exclude future
objects. `Matching` reports the overlapping rule IDs, decoded prefixes
and action facts. Current expiration and transition, noncurrent expiration
and transition, delete-marker removal and multipart abort have distinct
action cases. Both outcomes carry the monotonic response observation time
and either `Absent` or the whole XML body's SHA-256 and any declared
transition-size default.

An HTTP 401 or 403 returns `Denied`. Other failures return a typed
`Unknown`, including an unstructured 404, a missing bucket, unknown or
conflicting XML fields, and exhausted document limits. A read validates the
whole policy, including disabled rules, before returning evidence. It
rejects partial bodies and bounds policy XML to 1 MiB, 1000 rules, 32000
elements and eight levels. An unsupported XML representation also returns
`Unknown`.

### Protection inspection

`inspect_versioning(mut c, deadline_ns) -> Versioning` answers `Enabled`,
`Suspended`, `Off` (a configuration with no `Status`: the bucket never had
versioning), `Denied` (HTTP 401 or 403 other than `ExpiredToken`) or
`Unknown(error)` for any other failure, including an unknown `Status` or
`MfaDelete` value and a 404.

`inspect_retention(mut c, prefix, deadline_ns) -> Retention` reads
GetBucketLifecycleConfiguration through the same parser as
`inspect_lifecycle` and answers `Answered(RetentionRules)`, `Denied` or
`Unknown(error)` the same way. A bound 404 `NoSuchLifecycleConfiguration`
is `Answered` with no rules. A rule *reaches* the prefix when it is enabled
and its prefix and the given prefix are prefixes one of the other; it
*covers* the prefix when, in addition, its filter has no tag or size
predicate and its prefix is a prefix of the given one. `RetentionRules`
holds:

| Field | Meaning |
|---|---|
| `noncurrent_days` | The smallest `NoncurrentDays` among covering rules without `NewerNoncurrentVersions`, or `None` |
| `shortest_noncurrent_days` | The smallest `NoncurrentDays` among all reaching rules, or `None` |
| `delete_markers_removed` | Whether a covering rule sets `ExpiredObjectDeleteMarker` true |
| `current_expiry` | The IDs of reaching rules that expire current objects (`Expiration` Days or Date), once each, in document order |
| `rules` | Every reaching rule as a `LifecycleRule`: ID, prefix, whether it is tagged or sized, and its actions |

A document over the 32 KiB control buffer answers `Unknown(TooLarge)`.

### S3-2: Range reads

`content_range` parses a response of the form `bytes first-last/size` and rejects reversed or out-of-bounds ranges. `decimal` parses an unsigned 64-bit decimal field.

`GetRange` holds the object key, half-open interval `[lo, hi)`, `revision`,
destination `buffer` and absolute `deadline`. Use it for `fetch_range`,
`read_range`, `read_range_joined`, `submit_range`, `fetch_ranges` and
`read_ranges`. A successful buffered range appends bytes to the supplied
prefix and reports the total object size. An error discards bytes appended
by that request. A timeout after admission may return an empty buffer.

`Latest` selects the current representation for an independent read. To
compose a read, obtain `Meta` from `stat` or the first buffered GET, then
call `revision(meta)`. This requires a strong ETag and returns
`IfMatch(meta.etag, meta.size)`. An opened streaming response supplies the
same fields in `Part`. Use that selector on every subsequent request for
the object, including any HEAD or streaming `open`. The client signs
`If-Match` on each attempt and checks the ETag and object size before
delivering data. A new upload with the same validator and length satisfies
the condition, even if its version ID differs. No version ID is requested.

Empty or reversed intervals, invalid selectors and pinned intervals past
the known end return `Precondition` before dispatch. An independent range
may end at the actual end of the object. A missing, weak or different
validator on a pinned response, or a different total size, fails the
precondition. Duplicate ETag fields, wrong offsets and inconsistent
response lengths are malformed. A transport cut may resume under the
same condition within the operation's retry budget.

Within one `read_ranges` or `fetch_ranges` call the pinned entries form
one conditional set. A precondition failure on any pinned entry rolls
back successful pinned entries to their original buffer prefixes and
returns `Precondition` for them. Independent `Latest` entries retain their
own outcomes. `fetch_parts` binds its initial HEAD and keeps one original
length per used buffer for rollback. Separately submitted tickets complete
individually. A caller composing several operations must discard all its
staged results after a failed condition. The client never reopens on
failure. Limit any restart from the first range by both the original
deadline and a finite caller budget.

Use `range_batch(o, slots, wake)` with a caller-owned doorbell sender and
the opener you will submit to. `range_batch_bytes(slots)` prices the
reply channel and state for that batch. Fund the doorbell, paths and
caller buffers separately. `submit_range(o, mut batch, take range)`
returns a ticket on acceptance or the error and original range on
refusal. It never waits and retains the range's absolute deadline.
`Retriable(Lanes)` indicates a full batch or busy eligible lanes.
`try_take_range(mut batch)` returns the earliest outstanding ticket
when it has finished or expired. It buffers later replies while allowing
their lanes to accept more work. An expired ticket may return an empty
buffer while its worker still holds the original, in which case its slot
becomes reusable when that worker finishes. Lanes publish replies before
ringing the doorbell, and a full doorbell coalesces rings. Poll the batch
on a doorbell ring or at the next caller deadline.

### S3-3: Request helpers

The object client uses this module to map operations to HTTP methods, encode
paths and headers, interpret responses, and accumulate request counts. Use
[the client](#request-counters) to read counts from a running client.

### S3-4: XML replies

The object client uses these helpers to locate and decode the XML fields
in S3 response bodies. `xml_field(data, tag)` locates the first element whose
local name matches `tag`, accepting attributes, self-closing empty tags
(returning `""`), and optional namespace prefixes while rejecting malformed or
truncated tags. `decode_xml(mut out, data)` appends `data` with its entities
decoded, reserving `byte_len(data)` first; a malformed entity is
`Fatal(Malformed)` and leaves `out` at its entry length. `GetBucketLocation`
accepts AWS's self-closing `<LocationConstraint xmlns="..."/>` for `us-east-1`
(returning `""`) as well as empty and non-empty paired forms.

### S3-5: Signature Version 4

The client signs requests with [`hirsel.ai/aws_sigv4`](https://github.com/hirsel-lang/aws_sigv4).
Each lane refreshes its key cache with its current wall time. Use that
package directly to create presigned URLs.

### S3-6: Serving an object over HTTP

`serve(request, opener, take access, limits)` answers one GET for one stored
object under RFC 9110 range semantics. Its reply owns the store's connection
(`std.http.response_relayed`), so a large object never sits in memory: the
connection task relays the body one block at a time and takes the store's
`Content-Length`. The route needs no stream allowance.

The route decides access first and passes it as a value:
`Granted(key)` names the object the caller may read, and `Denied` is
answered 403 before anything is sent to the store. A route that tells an
unauthenticated caller 401 answers that itself and does not call `serve`.

A GET with exactly one `Range` field holding one `bytes=` range
(`first-last`, `first-` or `-suffix`) is ranged. Any other Range, including
several ranges, is ignored and the whole object is served. `If-Range` with
the object's strong ETag keeps the range; with another tag, a weak tag or a
date, the whole object is served.

| Case | Answer |
| --- | --- |
| A satisfiable range | 206 with `Content-Range: bytes first-last/size` |
| No range, or one ignored | 200 with the whole object |
| A range past the object | 416 with `Content-Range: bytes */size` |
| No such key | 404 |
| The store fails before its head | 504 for a deadline, else 502 |
| `Denied` | 403, with no store request |

A 200 or 206 carries `Accept-Ranges: bytes`, the store's ETag and its
`Content-Type` and `Last-Modified`, and no other store field.
`open_ms` bounds opening the object and should end before the route's
handler deadline; `idle_ms`, which must be nonzero, bounds each body read.

`serve` reads the Range field with `std.http_range.parse_range` ([std.http_range](https://github.com/hirsel-lang/hirsel/blob/main/core/std/api/http_range.md)).

```hirsel
type Blobs: send {
    opener: s3.Opener,
    token: String
}

fn blob(req: std.http.Request, scratch: Region, mut out: std.http.Responder, s: Blobs) -> Result[std.http.Outcome, std.http.HandlerError] waits {
    let access: s3.serve.Access = match (std.http.field(req, b"authorization"), std.http.capture(req, "key")) {
        (Some(token), Some(key)) if token == string.as_bytes(s.token) => Granted(string.from(key)),
        _ => Denied,
    }
    s3.serve.serve(req, s.opener, take access, s3.serve.Limits(open_ms: 2000, idle_ms: 10000))
}
```

### S3-7: Simulated S3

`s3.sim.serve(tasks, net, config, plan, clock, take port)` serves a bucket
at one simulated address. Pass the `Net` paired with the port and run
`std.sim.world.run` alongside the server. The returned report describes the
final object map, successful object writes, accepted connections and withdrawn
replies. For each dispatched request, `range` and `if_match` record the
request headers and `content_range` records the response header. An empty
string means the field was absent. Compare these with the bytes returned
to the caller because a cut can interrupt the advertised response.
`fragment_trace` hashes the lengths of accepted response fragments in
the order the server delivered them. `head_writes` records each applied write
to `head` or a key ending in `/head`, in application order. Each record has
the request's connection number, preconditions, resulting ETag and exact
body. Applied writes remain in the report when the reply is lost.

`start_service` spawns the simulator task and waits for its typed endpoint.
The task creates the provider port itself, so the port's room is refunded when
the task ends (MEM-24). `start_service` returns the endpoint and the task
handle. Pass that endpoint to `s3.start_simulated`. The in-memory service
verifies requests with a scoped signing key and sends no response proof.
Its client uses `System`, reports `simulated` true and `proven` false.
`endpoint_network` exposes the same Net for wire-level tests. An `Endpoint`
can be passed to another task to start another client against the same bucket.

`serve_loopback` holds the credential root and produces a proof for each
authenticated request. Connect with `s3.start` and `Simulator`, which reports
`proven` true and `simulated` false. `proof_key(root)` derives the response
key. `proof_message(mut out, authorization)` appends the context line and
the request's exact Authorization value.

`Config.holds` selects requests by HTTP method and decoded key, using a
one-based `from` and a `count` across all clients. Bucket listings use method
`LIST` and the empty key. A matching request waits after receipt. Other
connections keep running. `Requested(method, key, nth)` waits for receipt and
`Applied(method, key, nth)` waits for that same ordinal to succeed. `At(ns)`
uses the sim clock and `Never` keeps the request parked. When released, a
hold applies its `Then` action. `Apply` runs the request. `Drop` closes the
connection without deciding it. `ApplyLoseReply` decides it and resets the
connection before the reply. `DenyAccess` returns HTTP 403 with S3 code
`AccessDenied` without applying the request.

Optional `tail` and `bandwidth` models default to `None` in
`bucket.spec(seed)`. For each request without a scripted hold, the tail
model adds uniform jitter in `[0, jitter_ns)` to the base latency and
independently adds `tail_ns` with probability `tail_ppm / 1,000,000`.
The draws use the connection's seeded plan.

The bandwidth model paces each wire fragment before delivering it.
Fragment time is its byte count divided by the rate, rounded up to
nanoseconds. Each connection is limited by its own rate and a shared
bucket-wide rate. The bucket has separate FIFO queues for uploads and
downloads. A rate of zero is unlimited. Scripted holds still control
when a request is decided, and reply bytes are paced afterwards.

`requested(endpoint, method, key, nth)` lets a law wait for receipt before
it starts another actor. `Report.requests` lists the server's decisions in
order, including reads, refusals and applied requests whose replies were
lost. Each record carries the connection number, method, key, status,
whether the operation applied and its decision time on the sim clock.
A reset before dispatch has status zero. A held request dropped without a
decision leaves no record.
`Report.connects` records each served Net connect address and its virtual time,
including refused and unreachable attempts.
`Report.admitted_peers` maps each admitted served Net connection number to its
destination address. `Request.request` and `sim_history.HeadWrite.request` use
these numbers. The map retains entries after close or sever. Refused and
unreachable attempts have no entry. The loopback server returns an empty map.

Requests use HTTP/1.1 with a fixed content length and one request per
connection. The bucket is selected by the endpoint, so the path is the
object key. Use an S3-canonical URI-encoded path and query. SigV4 uses header
authentication for one access key and credential scope. Seal a prederived
test signing key with the `verify` or `mac` policy. The mock accepts a
signed SHA-256 payload hash or `UNSIGNED-PAYLOAD`. It provides no host network
access.

PUT and multipart completion support `If-None-Match` and `If-Match`.
`If-Match` on a key with no current object answers 404 `NoSuchKey`, as S3
does; only a present object with another ETag answers 412. GET
supports a single range, optionally pinned with `If-Match`. HEAD
returns the object's length, ETag and user metadata. A matching `If-None-Match` on GET returns 304. The bucket location fixture returns an empty self-closing `LocationConstraint` for `us-east-1` (or an empty region) and a paired `LocationConstraint` with the configured region otherwise, and its encryption fixture returns `AES256`. ListObjectsV2 orders keys
lexically and supports prefix, delimiter, start-after, max-keys and continuation
tokens. ListMultipartUploads groups by delimiter and paginates with a key
marker and an optional upload ID marker.
ETags are opaque. The mock uses the first 128 bits of SHA-256 and permits small multipart parts
for bounded tests. The configured body limit also applies to the assembled
object.

A nonempty fault list is indexed by a plan draw at each accepted connection.
Each connection gets a separate fragment stream from the next draw. Use a
scripted plan to prescribe fault choices. A reset before the body leaves the
bucket unchanged. A reset after the body hides the response after dispatch.
`MalformedComplete` returns a 200 with a code-less error body before publication.
Stall delays delivery until an absolute virtual time; the stalled
connection's reads wait on a server timer while other connections proceed.
The caller's deadline can withdraw the reply first. `CutResponse(n)` returns the response head
and at most `n` body bytes before a reset. `RequireResume(n)` checks the
next open-ended GET starts at byte `n` and pins the stored ETag.
`IgnoreConditions` ignores conditional headers on reads and writes.
`MissingTag`, `WeakTag` and `WrongTag` alter the validator on an otherwise
successful read. `WrongRange` changes the first offset in Content-Range
and `ShortRange` removes the last response byte before framing.
An optional second network script takes
effect after the first resolve. The network scripts supply names, TLS outcomes and
latency only: `serve` refuses a `Config.network` that scripts a partition.

The client contract tests run against the standard object client, including a crash
recovery check that stops a reference manifest writer after each wire operation and
recovers the highest published generation. An acknowledged generation is a lower bound.
An issued manifest whose reply was lost can survive if its bytes and packs are complete.

Run the contract with the package laws: `hirsel test . --all --locked` runs `tests/sim.hirsel`.

### S3-8: Simulated S3 nodes

Several simulated nodes can share one bucket. Each node dials the service
at its own address on the service's `Net`, and the service tells nodes apart
by that address.

```hirsel
pub fn join(n: Net, address: Addr) -> Result[(), NetError] waits
pub fn cut(n: Net, address: Addr) -> Result[(), NetError] waits
pub fn restore(n: Net, address: Addr) -> Result[(), NetError] waits
```

`join` makes `address` accepted by the service on `n` as well as its
configured address. A node's connections draw faults the same way as
connections to the configured address.

`cut` cuts the node that dials `address`, so other nodes keep reaching the
bucket. Its new connections are reset, and its open connections are reset
as if each were dropped by a `Drop` hold. Each request a hold has parked for
it is discarded without being applied, even if its release condition is met
later. The configured address can be cut as well. `restore` lets new
connections through `address` in again. Connections the cut reset stay
reset.

Each call returns once the service has applied the change. An address that
is not an IPv4 or IPv6 socket address returns `Error(Denied)`.

`nodes`, `joined`, `severed`, `admit` and `command` are the hooks
`s3.sim.serve` uses to keep this table; tests call the three functions above.
`command(mut nodes, mut out, call, root, path)` returns `None` for a control
call on another path, `Some(false)` with `out` unchanged for an invalid
change, and `Some(true)` after applying a valid one and appending the
connections it severs to `out`.

### S3-9: Simulated wire helpers

SigV4 authentication and order their fields.

The text helpers follow the [output buffer](https://github.com/hirsel-lang/hirsel/blob/main/core/std/API.md#output-buffers)
rule and append to a caller's `mut out`: `piece(mut out, data, lo, hi)`
appends a UTF-8 byte range, `decode(mut out, text)` appends percent-decoded
text and returns `false` with `out` unchanged when an escape or the decoded
UTF-8 is malformed, `hex(mut out, digest)` appends 64 lower-case digits,
`etag(mut out, data)` appends the quoted 32-digit tag of a body, and
`sorted_keys(mut out, m)` appends a map's keys in ascending order after what
`out` already holds.

### S3-10: Simulated head history

The [S3 simulator](#s3-7-simulated-s3) calls `record(mut writes, request, key, fields, tag,
data)` when it applies a write. For `head` and keys ending in `/head`, it
appends an owned `HeadWrite` with the connection number, key, conditional
request headers, resulting ETag and exact bytes. The report keeps application
order, including writes whose responses never reached the client.

### S3-11: Simulated bucket

`s3.bucket` gives a law one [simulated S3](#s3-7-simulated-s3) bucket with its
virtual world already running. `start(tasks, real, take spec)` spawns the task
that creates the world from `spec.seed` and drives its clock. It then serves the
bucket and waits until the driver and the server are both ready. Their port and
clock are refunded when `finish` stops them (MEM-24). The returned `Bucket` carries the bucket's `endpoint` and `network`,
the virtual clock `time` that clients of the bucket must use, and the tasks
`finish` stops. `finish(take bucket)` stops the clock driver and the server
and returns the server's `Report`. The bucket does not own its clients: each
client `s3.start_simulated` starts on the endpoint registers with the server
and stays registered until it is dropped. While one is registered, `finish`
fails at once with `s3.bucket.finish: a client started on this bucket is still
open; drop it first` instead of waiting on a server and clock the client keeps
alive. `s3.sim.register_client` and `s3.sim.clients_open` give the same
registration to any `s3.sim.start_service` endpoint. The driver makes the
server's port and holds it until `finish` has joined the server, so a
server that failed has only sealed its port. The driver stops the server by
command, so `finish` leaves every other simulated server of the run serving, a
mounted `std.sim.fs` disk included. `finish` then fails with
`s3.bucket.finish: the bucket's server failed: ` and the server's primary
cause as `std.task.causes_text` renders it, and likewise with `clock driver
failed: ` for a failed driver (`s3.bucket.TASK_FAILED` is the common prefix).

The driver steps the world whenever a virtual timer is due. When none is due,
it checks for the stop and otherwise waits one real millisecond on `real`, so
clients that also wait on real disks keep making progress. After the stop it
keeps stepping until no virtual timer is left, so clients the law dropped can
finish their backoff and the server can end, and then waits for `finish` to
release it.

`serve(tasks, time, take spec)` serves the same bucket on a virtual clock the
caller already drives, for a second bucket in another law's world or a world
the law pauses itself. It returns the endpoint and the server task; join the
task after the clients are gone. It ignores `spec.seed`.

`spec(seed)` gives the defaults. A law changes only the fields it varies.

| Field | Default | Meaning |
|---|---|---|
| `cut` | `None` | A `s3.sim.Cut` on `bucket.s3.test` |
| `faults` | empty | The `s3.sim.Fault`s the plan picks from |
| `holds` | empty | The `s3.sim.Hold`s the server applies |
| `plan` | `std.sim.world.plan(seed)` | The plan that decides faults |
| `latency_ns` | 0 | Propagation time of every request on the link |
| `max_body` | 16 MiB | The largest request body the server accepts |
| `server_bytes` | 32 MiB | The server task's memory |
| `protection` | `Protected` | How the bucket keeps versions and answers inspection |

`s3.sim.Protection` defaults to a protected bucket: versioning `Enabled`,
one enabled whole-bucket lifecycle rule `keep-versions` that expires
noncurrent versions after 7 days and removes expired delete markers, and a
credential that may not delete a version (a DELETE with `versionId` answers
403 `AccessDenied`). Under versioning every put and multipart completion
answers `x-amz-version-id` and keeps the version it replaces as noncurrent
(its ID only, not its bytes); a plain delete makes the current object
noncurrent, adds a delete marker and answers `x-amz-delete-marker: true`; a
key whose current version is a delete marker is absent to reads and
conditional writes. The `Report`'s `noncurrent` maps each key to its
noncurrent versions and delete markers, oldest first. Each other value
changes one thing:

| Switch | Effect |
|---|---|
| `VersioningSuspended`, `VersioningOff` | Versioning answers `Suspended` or no `Status`; the bucket keeps no versions and answers no version IDs |
| `NoNoncurrentRule` | The rule only removes expired delete markers |
| `NoncurrentDays(n)` | The rule expires noncurrent versions after `n` days |
| `NewerNoncurrentVersions(n)` | The rule keeps `n` newer noncurrent versions |
| `KeepsDeleteMarkers` | The rule's `ExpiredObjectDeleteMarker` is false |
| `TaggedRule` | The only rule is tag-filtered and expires noncurrent versions after 7 days |
| `ExpiresCurrent` | A second rule, `expire-current`, expires current objects after 30 days |
| `InspectionDenied` | Both inspections answer 403 `AccessDenied` |
| `InspectionUnknown` | Both inspections answer 501 `NotImplemented` |
| `MayPurge` | A delete by version ID of a noncurrent version succeeds (204); of the current version it answers 501, as the simulator keeps no bytes to promote |
| `Answers(versioning, lifecycle)` | The inspections answer these statuses and bodies verbatim; versions are kept as under `Protected` |

The bucket answers at `bucket.s3.test` (127.0.0.1:8080, which a `cut` may
cut) and at `bucket.spare.test` (127.0.0.2:8080, never cut). Clients sign
with AWS's SigV4 documentation credential `AKIAIOSFODNN7EXAMPLE` and secret
`wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` in `us-east-1`. The server answers
a lost create race with 412 and splits replies into 4096-byte fragments.
