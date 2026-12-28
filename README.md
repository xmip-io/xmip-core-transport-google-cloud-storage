# xmip-core-transport-google-cloud-storage

Google Cloud Storage through its JSON API (JavaScript Object Notation application programming interface) with a bearer token: one object is one Stream, its name kept beside it. A Receive Location lists a bucket's prefix, gets each object as the runtime first reads it, and deletes it once the runtime accepts it; a Send Location uploads each Message as an object under its prefix. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Location's address is the API's endpoint, `google-cloud-storage://https://storage.googleapis.com`. Requests go on connections kept between them (`http::endpoint::Connections`, HTTP/1.1, the Hypertext Transfer Protocol), which the transport hands to every client it makes. The origin URI (Uniform Resource Identifier) is the object under the technology's scheme: `google-cloud-storage://bucket/in/order-1.edi`.

## Receiving

The receive is the capability's one object-store receive, `transport::listed::Claims::listed`, its claims, its acknowledgement and its memory of refused objects described in [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport); this crate implements only the bucket's calls (`bucket::Bucket`, `transport::listed::Store`) over its client (`Client`: list, get, delete, put, `put_new`).

- **The claim** (ADR-0024, amendment 2026-11-20) is `<name>.xmip-claim`, uploaded beside the object with `ifGenerationMatch=0` (`Client::put_new`), which the service refuses with `412 Precondition Failed` where an object of that name exists. It costs one conditional upload at the listing and one delete at the verdict, and the Location's token needs `storage.objects.create`. `Transport::claims` answers the same claim for one object by its address.
- **The stamp is the object's `generation`**, which the listing gives beside each `name`, and not its `etag`, as Google advises for preconditions. The get and the delete each carry `ifGenerationMatch` with the generation listed (`transport::listed::AsListed`): one written again since is answered `412`, and one deleted since `404`, so it is neither read nor deleted under the old generation.
- **Acknowledgement.** Accepted deletes the object, then its claim. Refused leaves the object where it lies and remembers its generation: one written again under its name is a new arrival. Failed leaves it for the next receive. A crash before the verdict leaves it too, claimed until its node starts again: at least once, never a loss.

`Client::put_new` is also how the google-cloud-storage archive creates every object, never writing one over (ADR-0040).

## Sending

A Send Location sends to the empty target (`Configured::own_target`, `transport::destination::OWN`): the bucket its `bucket` setting names. Each Message is uploaded there as one object, its name the Location's `prefix` and the name the file family gives (`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02): the name the Message was received under, else the Location's `name` pattern, else its identifier. A name naming a path (`..`, `sub/order.edi`) is refused in words, and nothing is uploaded; the name is percent-encoded on the wire (`codec::percent`). An object already of the name is written over. A test or a tool that sends bytes it holds names the object itself: `in/order.edi`, or `google-cloud-storage://bucket/name`; a name without a folder is uploaded under the prefix.

The media upload writes the Message as it is read from Xmip Storage (`Sending::Streamed`): its head goes framed by the Message's length and its body a piece at a time on the http technology's kept connection (`endpoint::Connections::exchange_from`, `Client::put`), never gathered (open problem 38; ADR-0018, amendment 2026-12-02). `tests/bounded.rs` uploads 16 MiB to a far end that digests it as it comes, the process holding under a mebibyte meanwhile.

```toml
[[applications.send_ports]]
name = "Billing"
node = "<node>"
address = "google-cloud-storage://https://storage.googleapis.com"
secret = "billing-storage"
[applications.send_ports.settings]
bucket = "billing"
prefix = "out/"                  # out/order-1001.edi, for order-1001.edi dropped in
name = "order-{message}.edi"     # out/order-<identifier>.edi, for one received otherwise
```

## Security

- **The wire.** Xmip's TLS (Transport Layer Security, [xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls)) both ways, through the http technology's `tls` feature, which the service links: an `https://` endpoint is protected, an `http://` one, as the tests' far end, is in the clear.
- **What it presents.** A bearer token in `Authorization: Bearer` (`Configured::FRAMES` is `Authorization`, `Configured::OWN` is `Bearer`), on every request a Receive or a Send Location makes, read as the request is made, so a token set again reaches the next request without a restart (ADR-0015, amendment 2026-11-25). The token is the Location's own `secret`, a `password` secret kept sealed in the Administration Database and set with `Set-XmipSecret` or `xmip secret <name> --set` (ADR-0019, amendment 2026-10-29), or a Party's `bearer` identity, presented by [xmip-core-authenticate-bearer](https://github.com/xmip-io/xmip-core-authenticate-bearer) (ADR-0019 clause 3). No setting names who presents it: a token names its own subject. A Location naming no secret presents an empty token, which the service refuses.
- **A service account's key.** Where the secret is a service account's key file, the JSON Google hands out, set as it is as the `password` secret, the transport signs a JWT (JSON Web Token) with it and exchanges it for a token at the file's `token_uri` (RFC 7523, `http::grant`). The token is kept for every request of the Location and renewed on use, never by a timer: a minute before its end, or once where the service answers `401`. The node must reach the `token_uri` as well as the endpoint; one that is not `https` is refused, but on loopback. A token set as it is lives an hour at most, and an operator sets it again before then.
- **Not spoken yet.** The XML API's HMAC (hash-based message authentication code) keys; open problem 278.

## The declaration

`src/declaration.rs` declares the settings below and the scheme `google-cloud-storage`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). `name` is the capability's pattern, `transport::file_name::PATTERN`. The bearer token is never a setting.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `bucket` | both | required | the bucket listed, read and deleted from, or uploaded to |
| `prefix` | both | optional | the name prefix received under and sent under |
| `name` | send | optional | the pattern an object is named by, `{message}` its identifier |
| `timeout` | both | optional | the wait on an endpoint that stops answering |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
