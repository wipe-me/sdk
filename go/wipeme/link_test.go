package wipeme

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

type applicationLinkFixtures struct {
	CompactAutomatic struct{ URL, PublicMessageID, PublicSecret, EnvelopeMessageID, EnvelopeSecret string }
	ManualPassphrase struct{ URL, PublicMessageID, Passphrase, EnvelopeMessageID, EnvelopeSecret string }
	LegacyAutomatic  struct{ URL, MessageID, Secret string }
}

func loadApplicationLinkFixtures(t *testing.T) applicationLinkFixtures {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/v1/application-links.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture applicationLinkFixtures
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestRandomCapabilitiesUseCanonicalBase58(t *testing.T) {
	messageID, err := randomBase58(MessageIDLength, bytes.NewReader(bytes.Repeat([]byte{255, 0, 1, 2, 3, 4, 5, 6}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := randomBase58(SecretLength, bytes.NewReader(bytes.Repeat([]byte{7, 8, 9, 10, 11, 12, 13, 14}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeBase58(messageID, MessageIDLength); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeBase58(secret, SecretLength); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateLinkRoundTrip(t *testing.T) {
	link, err := FormatPrivateLink("https://wipe.me", "1K7mQ2xR8VpC", "7YWHMfk9JCB7P4eG")
	if err != nil {
		t.Fatal(err)
	}
	if link != "https://wipe.me/1K7m-Q2xR-8VpC#7YWH-Mfk9-JCB7-P4eG" {
		t.Fatalf("unexpected link %q", link)
	}
	id, secret, err := ParsePrivateLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if id != "1K7mQ2xR8VpC" || secret != "7YWHMfk9JCB7P4eG" {
		t.Fatalf("unexpected capabilities %q %q", id, secret)
	}
}

func TestRejectsAmbiguousBase58(t *testing.T) {
	if _, err := NormalizeBase58("0K7mQ2xR8VpC", MessageIDLength); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestApplicationLinkFormats(t *testing.T) {
	fixtures := loadApplicationLinkFixtures(t)
	autoVector := fixtures.CompactAutomatic
	auto, err := ParseApplicationPrivateLink(autoVector.URL)
	if err != nil {
		t.Fatal(err)
	}
	if auto.MessageID != autoVector.PublicMessageID || auto.Secret != autoVector.PublicSecret || auto.CustomPassphrase {
		t.Fatalf("unexpected auto link: %#v", auto)
	}
	id, secret, err := auto.EnvelopeCryptoParameters()
	if err != nil {
		t.Fatal(err)
	}
	if id != autoVector.EnvelopeMessageID || secret != autoVector.EnvelopeSecret {
		t.Fatalf("unexpected envelope parameters %q %q", id, secret)
	}
	manualVector := fixtures.ManualPassphrase
	manual, err := ParseApplicationPrivateLink(manualVector.URL)
	if err != nil {
		t.Fatal(err)
	}
	if manual.MessageID != manualVector.PublicMessageID || !manual.CustomPassphrase || manual.Secret != "" {
		t.Fatalf("unexpected manual link: %#v", manual)
	}
	for _, bad := range []string{"https://wipe.me/aB1-cD2#123-456-789-0ab", "https://wipe.me/aB1-cD2-eF3-x#123-456-789-0ab", "https://wipe.me/aB0-cD2-eF3#123-456-789-0ab"} {
		if _, err := ParseApplicationPrivateLink(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestCustomDerivationIsDeterministic(t *testing.T) {
	vector := loadApplicationLinkFixtures(t).ManualPassphrase
	id, secret, err := DeriveCustomCryptoParameters(vector.Passphrase, vector.PublicMessageID)
	if err != nil {
		t.Fatal(err)
	}
	id2, secret2, err := DeriveCustomCryptoParameters(vector.Passphrase, vector.PublicMessageID)
	if err != nil {
		t.Fatal(err)
	}
	if id != vector.EnvelopeMessageID || secret != vector.EnvelopeSecret || id2 != id || secret2 != secret || len(secret) != 16 {
		t.Fatalf("unexpected derivation %q %q", id, secret)
	}
}
