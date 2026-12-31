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

func TestSharedPrivateLinkCases(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/v1/link-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Valid []struct {
			Link      string `json:"link"`
			MessageID string `json:"message_id"`
			Secret    string `json:"secret"`
		} `json:"valid"`
		Invalid []struct {
			Value  string `json:"value"`
			Length int    `json:"length"`
			Reason string `json:"reason"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Valid) == 0 || len(cases.Invalid) == 0 {
		t.Fatal("link-cases.json has no cases")
	}
	for _, item := range cases.Valid {
		id, secret, err := ParsePrivateLink(item.Link)
		if err != nil || id != item.MessageID || secret != item.Secret {
			t.Errorf("%s: got %q %q %v", item.Link, id, secret, err)
		}
	}
	for _, item := range cases.Invalid {
		if _, err := NormalizeBase58(item.Value, item.Length); err == nil {
			t.Errorf("%s: accepted: %s", item.Value, item.Reason)
		}
	}
}

func TestFormatCustomPrivateLink(t *testing.T) {
	vector := loadApplicationLinkFixtures(t).ManualPassphrase
	for _, site := range []string{"https://wipe.me", "https://wipe.me/", "https://wipe.me/?", "https://wipe.me/?q=1#fragment"} {
		link, err := FormatCustomPrivateLink(site, vector.PublicMessageID)
		if err != nil || link != vector.URL {
			t.Errorf("%s: got %q %v", site, link, err)
		}
	}
	link, err := FormatCustomPrivateLink("https://stage.wipe.me/path/", vector.PublicMessageID)
	if err != nil || link != "https://stage.wipe.me/path/aBc1-dEf2" {
		t.Errorf("path: got %q %v", link, err)
	}
	for _, site := range []string{"", "wipe.me", "ftp://wipe.me", "https://"} {
		if _, err := FormatCustomPrivateLink(site, vector.PublicMessageID); err == nil {
			t.Errorf("accepted invalid site %q", site)
		}
	}
	for _, id := range []string{"aBc1dEf", "aBc0dEf2"} {
		if _, err := FormatCustomPrivateLink("https://wipe.me", id); err == nil {
			t.Errorf("accepted invalid message ID %q", id)
		}
	}
}

func TestGenerateCustomMessageID(t *testing.T) {
	first, err := GenerateCustomMessageID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeBase58(first, CustomMessageIDLength); err != nil {
		t.Fatal(err)
	}
	second, err := GenerateCustomMessageID()
	if err != nil || first == second {
		t.Fatalf("expected distinct IDs, got %q %q %v", first, second, err)
	}
}
