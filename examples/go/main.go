// Usage: go run . seal|open <exchange-directory>
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"wipe.me/sdk/go/wipeme"
)

const site = "https://wipe.me"

type bundle struct {
	From        string `json:"from"`
	Link        string `json:"link"`
	Passphrase  string `json:"passphrase,omitempty"`
	Envelope    []byte `json:"envelope"` // encoding/json uses base64
	DeletionKey string `json:"deletion_key"`
}

func messageFrom(language string) string {
	return fmt.Sprintf("Hello from %s · привет 👋", language)
}

func attachmentBytes() []byte {
	data := make([]byte, 600_000)
	for index := range data {
		data[index] = byte(index % 251)
	}
	return data
}

func seal(directory, kind, link, messageID, secret, passphrase string) error {
	data := attachmentBytes()
	var envelope bytes.Buffer
	sealed, err := wipeme.Encrypt(&envelope, messageID, secret, messageFrom("go"), []wipeme.AttachmentInput{{
		Reader: bytes.NewReader(data), Name: "data.bin", Type: "application/octet-stream", Kind: "file", Size: int64(len(data)),
	}})
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(bundle{
		From: "go", Link: link, Passphrase: passphrase, Envelope: envelope.Bytes(), DeletionKey: sealed.DeletionKeyHeader,
	})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "go-"+kind+".json"), encoded, 0o644)
}

func sealAll(directory string) error {
	// The link carries the secret in its fragment.
	publicID, publicSecret, err := wipeme.GenerateApplicationCapabilities()
	if err != nil {
		return err
	}
	link, err := wipeme.FormatApplicationPrivateLink(site, publicID, publicSecret)
	if err != nil {
		return err
	}
	messageID, secret, err := wipeme.ApplicationLink{MessageID: publicID, Secret: publicSecret}.EnvelopeCryptoParameters()
	if err != nil {
		return err
	}
	if err := seal(directory, "automatic", link, messageID, secret, ""); err != nil {
		return err
	}

	// The passphrase is shared separately and never appears in the link.
	const passphrase = "café horse battery staple"
	publicID, err = wipeme.GenerateCustomMessageID()
	if err != nil {
		return err
	}
	link, err = wipeme.FormatCustomPrivateLink(site, publicID)
	if err != nil {
		return err
	}
	messageID, secret, err = wipeme.DeriveCustomCryptoParameters(passphrase, publicID)
	if err != nil {
		return err
	}
	return seal(directory, "passphrase", link, messageID, secret, passphrase)
}

func open(path string) (string, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var item bundle
	if err := json.Unmarshal(encoded, &item); err != nil {
		return "", err
	}
	link, err := wipeme.ParseApplicationPrivateLink(item.Link)
	if err != nil {
		return "", err
	}

	var formatted, messageID, secret string
	if link.CustomPassphrase {
		formatted, err = wipeme.FormatCustomPrivateLink(site, link.MessageID)
	} else {
		formatted, err = wipeme.FormatApplicationPrivateLink(site, link.MessageID, link.Secret)
	}
	if err != nil {
		return "", err
	}
	if formatted != item.Link {
		return "", errors.New("link does not match")
	}
	if link.CustomPassphrase {
		messageID, secret, err = wipeme.DeriveCustomCryptoParameters(item.Passphrase, link.MessageID)
	} else {
		messageID, secret, err = link.EnvelopeCryptoParameters()
	}
	if err != nil {
		return "", err
	}

	opened, err := wipeme.Decrypt(bytes.NewReader(item.Envelope), messageID, secret)
	if err != nil {
		return "", err
	}
	if opened.Manifest.Message != messageFrom(item.From) {
		return "", errors.New("message does not match")
	}
	if opened.DeletionKeyHeader != item.DeletionKey {
		return "", errors.New("deletion key does not match")
	}
	if len(opened.Attachments) != 1 || !bytes.Equal(opened.Attachments[0].Data, attachmentBytes()) {
		return "", errors.New("attachment does not match")
	}
	return opened.Manifest.Message, nil
}

func openAll(directory string) error {
	paths, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return err
	}
	count := 0
	for _, path := range paths {
		name := filepath.Base(path)
		if strings.HasPrefix(name, ".") {
			continue
		}
		message, err := open(path)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		fmt.Printf("go opened %s: %s\n", name, message)
		count++
	}
	if count == 0 {
		return errors.New("nothing to open; run seal first")
	}
	return nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 || (os.Args[1] != "seal" && os.Args[1] != "open") {
		log.Fatal("usage: go run . seal|open <exchange-directory>")
	}
	run := openAll
	if os.Args[1] == "seal" {
		run = sealAll
	}
	if err := run(os.Args[2]); err != nil {
		log.Fatal(err)
	}
}
