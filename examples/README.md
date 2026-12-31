# Interoperability examples

One small program per language seals two messages and opens the messages sealed by the
others:

- an automatic link, whose fragment carries the secret;
- a passphrase link, whose passphrase is shared separately.

Each message has Unicode text and a 600,000-byte attachment, which spans two encrypted
frames. After opening one, the program checks the text, the attachment, the deletion
key, and that parsing and formatting the link gives the same link.

Everything happens locally. Nothing is sent to the Wipe.me service.

## Run every language pair

```bash
examples/run.sh
```

This needs only Docker. The sealed messages are left in `examples/exchange/`, which Git
ignores. They include their links and passphrases so that the programs can open them;
never store a real message that way.

## Run one language

Each program takes `seal` or `open` and a directory for the sealed messages:

```bash
node examples/javascript/interop.js seal DIRECTORY   # after npm install in both javascript folders
python examples/python/interop.py open DIRECTORY     # after pip install ./python
cd examples/go && go run . open DIRECTORY
```
