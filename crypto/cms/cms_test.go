package cms

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	testPrivateKey = `
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAwg8xlWTIwm44aLEqiA5lweHUSm2eeKwrTg3qEUhOVyGAo3eN
XRoD9wOHzjcvS8r/qfQdSdLA9p6IbSxV9LU2fXgYnT3IDhNuQ1rVkiIYqWqPWUn2
izUMJmbdVFRsgWi7/keXkslZD0DeKQM1R2QsCRZnPGHU3Jo/+2b6dTg8IRoBH2cq
rAPuynqBXYCC9+wNdYMQLA5vdaVzhFBASIVkMDDWlMaFgdOsISMHy9Klm0cXj3RE
02VsHcOQ1NRLY4Ddgpb5r0LUB0nfB4HMeK9plYqkkVF5BJihoGtGmebGuMqSFNgU
XflrxH152bHAZqqV+aIPIy2y4IdaQgP1VJrVKwIDAQABAoIBAQCQhtJNyh6+t2np
hrD/XYGpkPATcmqIwukJm9FMh8ZYnAn7NKmiwiJb0FRPX8gosYoRYE6D0aOGyPEg
Jdnqgx+O+GeUjBO3b/85yKewyxYE7ujN/gjRCnP/EbMbADlDc+Y27cjUOILMmmoa
r1n5zoABUJ8YWGA43+Rw7vPvYy9dEn1fbmsp850u/Grqdi0MUwIpQe9VKkVsYZ0n
HKAz+uY9Mhb/CsveD75cHrpaa5Ilfjkzo47Gah/+E6LB3/5wRjlzNzLMAQT449PW
yt2E/DYtVAR8uAtbfHB3cFcgNrWVg9IwU1G74SwqqwgQfpfEqKqsqG9BBXz0vwLT
o3vczVWZAoGBANJbz5+1XRlblmDV8MnVGoaHoylIA6+xE5iTiAUtopxfh3lMgTAh
sIepf7na0nkNPXFrR48Tkm29Y4f8EU2LY0a1t9WyAyufz9UTA4ABlHCuKztSqpG7
SgGEQvr/bAE61uN7JwVXGUICAR27OVfy7+iIOCzFDaOwhyfrE2XuP82VAoGBAOwq
DYedgoxuV63BWYDtvUt4olQbBCczJKyDirTGGdiPyQbsfE5eegcfZYxRkiCJ0Z5z
9OQlafIrok93kwkWgta2dj3onbXKLUviyGMSW1kGXoaTZu47rTZ7nxhqS5QeySGl
sHs/8j3+2UPHnwvLMlrMAOhIFQYrlFeQkxvIw+e/AoGAZh2Xjon2JccmGuAAQZon
hEL326RP1cv6HUkQ8KKUm6BsHWAcHodcMJ8Bl/E31vesahCP7k6r+IXFeU/N/ny5
tqukECKYE2dC9saCHnOl4YVLC0M39gKbDF1uPnYbsgUkJ82yxY7gfgCHFi26yozu
FU17J5CI7HtXQPOGuSaM5nkCgYEAqI4PIAbMYVxz2cDRF9MWsuIDwdGSckPvXe14
tzNYyRc+nGF3CxwlLiY7fR3PFMgow1XxqFAHwN9htiQa3nahpYuO8vqubUxCbhIL
gaJdbjm8h4J3CXuwUd2DnJJpJOugFBLE1gK664KUIOs92dYKN4G4+BBSaRf7hU/b
nw34vNMCgYBfG/VbQXT1WCcJgVycnU1hX7zmyzB/hk0xkmLR0nUzTgXMKOKUUXgX
2mD7U5VGZPYj7t8P+bz6/HEZqKmOoxFkXpsMPug34ZUWfjv3uCm7CFHtxA+BDT+5
cJEGAbCDYhyjvtjBLNy7YDQ1hdmCnqMxg/5AIwUMkvTTRg+qepfboA==
-----END RSA PRIVATE KEY-----`

	// base64-encoded content of CiphertextForRecipient
	testCiphertextString = `MIAGCSqGSIb3DQEHA6CAMIACAQIxggFrMIIBZwIBAoAgljGgxlmRCtWqvB/s/Aw+ZNTDlc6Uka86SLVmlNmFGAMwPAYJKoZIhvcNAQEHMC+gDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAASCAQAXmjTiHpg+OcYaf2ISaDNpQcEOq61Sm3re3v+5z2hZPe8eoUGhmMS6pCuC+BRW7RpkjwDaXQzzR/jExnraEET3lj9oyAMMwKIahhHHIZ33qOTq1c/9NtMVZmm/j4UfyCpP8WMAFb2hvwIJbjnAGO9Xbw+NzWaQdvEyNDGUX+bPIuSDc75jjGH5KtdFLopk5k6nsTdU26qLkVE6Mg9Y//s0OJCvmYFgfw15IXDb50xJupWxCwbqGXWmfTBEo9M9AhelVbOXkitZR7hbnT6BZnsfpS2acZRNL4XxC+gg4Ml9fOiYsGWqSK8Lkwlp22rtL70CIHnggbb+oIE4ObR4TV8qMIAGCSqGSIb3DQEHATAdBglghkgBZQMEASoEEEMr/6uiZK+CzgfJvr61JTGggAQwfp0W0Q/QPYmg6AoC3DkE5+beNswVOX9ct5IIgIsvaAhTF9IiHdbX7yLa8YS2WQ/FAAAAAAAAAAAAAA==`

	plaintextKey = []byte{
		0x3b, 0xe8, 0x2c, 0x44, 0xf, 0x6, 0xcb, 0x4d,
		0x44, 0xc4, 0xc2, 0xec, 0x3b, 0xf3, 0xd, 0x47,
		0x24, 0x7, 0xd3, 0xa9, 0x12, 0x5a, 0xa4, 0xc1,
		0x84, 0x2b, 0x98, 0xf6, 0xbd, 0xd2, 0x6e, 0x41,
	}
)

func TestDecodeCiphertextForRecipient(t *testing.T) {
	block, _ := pem.Decode([]byte(testPrivateKey))
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	ciphertext, err := base64.StdEncoding.DecodeString(testCiphertextString)
	require.NoError(t, err)

	dataKey, err := DecryptEnvelopedKey(key, ciphertext)
	require.NoError(t, err)

	require.Equal(t, plaintextKey, dataKey)
}

// TestDecodeCiphertextForRecipient_Concurrent reproduces the data race in
// asn1Structured.EncodeTo / ber2der: a package-level encodeIndent counter
// was incremented and decremented without synchronization, so concurrent
// callers (e.g. two goroutines both decrypting valid envelopes) tripped
// the race detector. The fix removes the dead variable; this test guards
// against its reintroduction.
func TestDecodeCiphertextForRecipient_Concurrent(t *testing.T) {
	block, _ := pem.Decode([]byte(testPrivateKey))
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	ciphertext, err := base64.StdEncoding.DecodeString(testCiphertextString)
	require.NoError(t, err)

	const goroutines = 8
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for range goroutines {
		wg.Go(func() {
			dataKey, err := DecryptEnvelopedKey(key, ciphertext)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(dataKey, plaintextKey) {
				errs <- fmt.Errorf("plaintext mismatch: got %x, want %x", dataKey, plaintextKey)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent decrypt: %v", err)
	}
}

// TestDecryptEnvelopedKey_RejectsTrailingData guards against ber2der accepting
// bytes after the outer BER object. readObject reports where the object ends,
// but ber2der used to discard that offset, so the "cms: trailing data" check in
// Parse only ever saw the re-encoded DER and could not fire: a genuine envelope
// with arbitrary bytes appended still decrypted.
func TestDecryptEnvelopedKey_RejectsTrailingData(t *testing.T) {
	block, _ := pem.Decode([]byte(testPrivateKey))
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)

	ciphertext, err := base64.StdEncoding.DecodeString(testCiphertextString)
	require.NoError(t, err)

	for _, trailer := range [][]byte{{0x00}, {0x00, 0x00}, []byte("TRAILINGGARBAGE")} {
		withTrailer := append(bytes.Clone(ciphertext), trailer...)
		_, err := DecryptEnvelopedKey(key, withTrailer)
		require.ErrorContains(t, err, "trailing data", "trailer %x", trailer)
	}
}

func TestBer2der_RejectsTrailingData(t *testing.T) {
	cases := map[string][]byte{
		"definite length":   {0x30, 0x03, 0x02, 0x01, 0x05, 0xff},
		"indefinite length": {0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0xff},
	}
	for name, ber := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ber2der(ber)
			require.ErrorContains(t, err, "trailing data")

			_, err = ber2der(ber[:len(ber)-1])
			require.NoError(t, err, "the same object without the trailer must still parse")
		})
	}
}
