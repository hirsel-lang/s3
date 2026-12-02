# Third-party notices

| Component | Use | Where | Source | License |
|---|---|---|---|---|
| Amazon S3 API Reference and AWS Signature Version 4 documentation | Wire protocol, request signing, presigned URLs and the documentation credential `AKIAIOSFODNN7EXAMPLE` used by the simulated bucket | `client.hirsel`, `sigv4.hirsel`, `wire_request.hirsel`, `xml_reply.hirsel`, `sim*.hirsel`, `bucket.hirsel` | docs.aws.amazon.com | Protocol facts only; no AWS code is included |
| AWS Signature Version 4 Test Suite | Canonical requests, strings to sign, and Authorization field fixtures | `tests/sigv4.hirsel` | [botocore](https://github.com/boto/botocore/tree/68dc87f17df7e9645bd73eb81db04c4b956ec865/tests/unit/auth/aws4_testsuite) | [Apache-2.0](tests/LICENSE-AWS4-TESTSUITE). Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved. |
| RFC 9110 | Byte ranges and conditional requests | `serve.hirsel`, `range_reads.hirsel` | rfc-editor.org | IETF Trust Legal Provisions |

The package contains no third-party source code.
