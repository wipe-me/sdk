# Wipe.me Go SDK

Go module for Wipe.me client-side encryption, private-link capabilities, and the
opaque-message HTTP API, published with module-prefixed semantic-version tags.

Current synchronized pre-release: `wipe.me/sdk/go@v0.6.0-alpha.1`.

```go
var envelope bytes.Buffer
messageID, err := wipeme.GenerateMessageID()
secret, err := wipeme.GenerateSecret()
encrypted, err := wipeme.Encrypt(
    &envelope,
    messageID,
    secret,
    "Private hello",
    []wipeme.AttachmentInput{{
        Reader: bytes.NewReader(fileBytes),
        Name: "note.txt",
        Type: "text/plain",
        Kind: "text",
        Size: int64(len(fileBytes)),
    }},
)

client, err := wipeme.NewClient(wipeme.ClientOptions{ClientID: "sdk-go"})
created, err := client.CreateMessage(ctx, wipeme.CreateMessageRequest{
    MessageID: messageID,
    Envelope: envelope.Bytes(),
    ContentHash: encrypted.ContentHash,
    DeletionKey: encrypted.DeletionKeyHeader,
    ExpiresAt: time.Now().Add(24 * time.Hour),
})
downloaded, err := client.RetrieveMessage(ctx, messageID)
opened, err := wipeme.Decrypt(bytes.NewReader(downloaded.Envelope), messageID, secret)
deleted, err := client.DeleteMessage(ctx, messageID, opened.DeletionKeyHeader)
```

Non-2xx responses return `*wipeme.APIError`, compatible with `errors.As`, containing
`StatusCode`, stable `Code`, human-readable `Message`, and `RetryAfter` seconds. Free
anonymous messages are validated at 3 MiB and 14 days. The client never sends private
URL-fragment secrets or the obsolete `X-Wipe-On-Read` header.

Production encryption always uses the fixed v1 Argon2id parameters. Readers accept
only the bounded v1 fixture/production range. Attachments stream into encryption;
decryption currently authenticates the complete free-tier envelope in memory.

The 0.4 client also exposes `GetLimits`, `TestUploadSpeed`, `TestDownloadSpeed`, and
`SubmitPerformanceReport`. Network-test results include locally measured duration and
bytes per second. Performance reports are schema-validated and size-bounded before any
request is sent.

Application-level link helpers additionally distinguish compact automatic links
(`3-3-3#3-3-3-3`), manual-passphrase links (`4-4`, no fragment), and legacy
automatic links (`4-4-4#4-4-4-4`). `EnvelopeCryptoParameters` expands compact
automatic capabilities to the unchanged v1 envelope inputs, while
`DeriveCustomCryptoParameters` performs the shared NFC-normalized manual-passphrase
derivation. `GenerateCustomMessageID` and `FormatCustomPrivateLink` create the public
ID and link for manual-passphrase messages. Public message IDs—not URL fragments—are passed to the API client.

The `wipe.me/sdk/go/fixtures` package embeds the shared protocol test
vectors. Its files are copies of the repository's `fixtures/v1`; run
`go generate ./fixtures` after changing those. A test fails if the copies differ.
