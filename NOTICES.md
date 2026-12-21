# Third-party notices

| Component | Use | Where | Source | License |
|---|---|---|---|---|
| Amazon S3 API Reference and AWS Signature Version 4 documentation | Wire protocol, request signing and the documentation credential `AKIAIOSFODNN7EXAMPLE` used by the simulated bucket | `client.hirsel`, `wire_request.hirsel`, `xml_reply.hirsel`, `sim*.hirsel`, `bucket.hirsel` | docs.aws.amazon.com | Protocol facts only; no AWS code is included |
| RFC 9110 | Byte ranges and conditional requests | `serve.hirsel`, `range_reads.hirsel` | rfc-editor.org | IETF Trust Legal Provisions |

The package contains no third-party source code.

Object names from botocore 68dc87f17df7e9645bd73eb81db04c4b956ec865 aws4_testsuite/normalize-path (eight groups in filename order except get-relative-relative precedes get-relative), get-utf8 and a literal percent/plus control. S3 excludes dot and slash normalization. Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved. Apache-2.0, tests/LICENSE-AWS4-TESTSUITE.

Character reference boundaries follow XML 1.0 Fifth Edition §2.2 production [2] and §4.1 production [66]. Invalid character references are malformed, with no partial output.
