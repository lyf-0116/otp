/**
 *  Copyright 2014 Paul Querna
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package otp

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"fmt"
	"hash"
	"image"
	"net/url"
	"strconv"
	"strings"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

// Error when attempting to convert the secret from base32 to raw bytes.
var ErrValidateSecretInvalidBase32 = errors.New("Decoding of secret as base32 failed.")

// Error when an otpauth URL does not carry a secret parameter.
var ErrSecretMissing = errors.New("otpauth URL missing 'secret' parameter")

// Error when an otpauth URL carries an unsupported algorithm parameter.
var ErrAlgorithmInvalid = errors.New("otpauth URL has an unsupported 'algorithm' parameter")

// The user provided passcode length was not expected.
var ErrValidateInputInvalidLength = errors.New("Input length unexpected")

// When generating a Key, the Issuer must be set.
var ErrGenerateMissingIssuer = errors.New("Issuer must be set")

// When generating a Key, the Account Name must be set.
var ErrGenerateMissingAccountName = errors.New("AccountName must be set")

// Key represents an TOTP or HTOP key.
type Key struct {
	orig string
	url  *url.URL
}

// NewKeyFromURL creates a new Key from an TOTP or HOTP url.
//
// The URL format is documented here:
//   https://github.com/google/google-authenticator/wiki/Key-Uri-Format
//
func NewKeyFromURL(orig string) (*Key, error) {
	s := strings.TrimSpace(orig)

	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}

	q := u.Query()

	secret := q.Get("secret")
	if secret == "" {
		return nil, ErrSecretMissing
	}

	// Secrets are unpadded, upper case base32 per the Key-Uri-Format; mirror
	// the lenient decoding used during validation so malformed secrets are
	// rejected at parse time instead of surfacing as empty secrets.
	decodedSecret := strings.ToUpper(strings.TrimSpace(secret))
	if n := len(decodedSecret) % 8; n != 0 {
		decodedSecret = decodedSecret + strings.Repeat("=", 8-n)
	}
	if _, err := base32.StdEncoding.DecodeString(decodedSecret); err != nil {
		return nil, ErrValidateSecretInvalidBase32
	}

	switch strings.ToLower(q.Get("algorithm")) {
	case "", "sha1", "sha256", "sha512", "md5":
	default:
		return nil, ErrAlgorithmInvalid
	}

	return &Key{
		orig: s,
		url:  u,
	}, nil
}

// AlgorithmFromName maps the lowercase algorithm name used in otpauth URLs
// to an Algorithm. Unknown and empty values resolve to the default (SHA1).
func AlgorithmFromName(name string) Algorithm {
	switch strings.ToLower(name) {
	case "md5":
		return AlgorithmMD5
	case "sha256":
		return AlgorithmSHA256
	case "sha512":
		return AlgorithmSHA512
	default:
		return AlgorithmSHA1
	}
}

// EscapeLabel percent-escapes a single otpauth label component (an issuer or
// an account name). Unlike url.PathEscape, the ':' separator is escaped too,
// so labels containing colons round-trip through parsing without ambiguity.
func EscapeLabel(in string) string {
	return strings.ReplaceAll(url.PathEscape(in), ":", "%3A")
}

// splitLabel splits an otpauth label path on the first unescaped colon.
// Legacy URIs never escaped colons, so an unescaped colon keeps the original
// first-colon behavior while escaped colons remain part of the issuer name.
func splitLabel(escapedPath string) (issuer string, accountName string) {
	p := strings.TrimPrefix(escapedPath, "/")

	i := strings.Index(p, ":")
	if i == -1 {
		if accountName, err := url.PathUnescape(p); err == nil {
			return "", accountName
		}
		return "", p
	}

	issuer, err := url.PathUnescape(p[:i])
	if err != nil {
		issuer = p[:i]
	}

	accountName, err = url.PathUnescape(p[i+1:])
	if err != nil {
		accountName = p[i+1:]
	}

	return issuer, accountName
}

func (k *Key) String() string {
	return k.orig
}

// Image returns an QR-Code image of the specified width and height,
// suitable for use by many clients like Google-Authenricator
// to enroll a user's TOTP/HOTP key.
func (k *Key) Image(width int, height int) (image.Image, error) {
	b, err := qr.Encode(k.orig, qr.M, qr.Auto)
	if err != nil {
		return nil, err
	}

	b, err = barcode.Scale(b, width, height)

	if err != nil {
		return nil, err
	}

	return b, nil
}

// Type returns "hotp" or "totp".
func (k *Key) Type() string {
	return k.url.Host
}

// Issuer returns the name of the issuing organization.
func (k *Key) Issuer() string {
	q := k.url.Query()

	issuer := q.Get("issuer")

	if issuer != "" {
		return issuer
	}

	issuer, _ = splitLabel(k.url.EscapedPath())
	return issuer
}

// AccountName returns the name of the user's account.
func (k *Key) AccountName() string {
	_, accountName := splitLabel(k.url.EscapedPath())
	return accountName
}

// Secret returns the opaque secret for this Key.
func (k *Key) Secret() string {
	q := k.url.Query()

	return q.Get("secret")
}

// Period returns a tiny int representing the rotation time in seconds.
func (k *Key) Period() uint64 {
	q := k.url.Query()

	if u, err := strconv.ParseUint(q.Get("period"), 10, 64); err == nil {
		return u
	}

	// If no period is defined 30 seconds is the default per (rfc6238)
	return 30
}

// Digits returns a tiny int representing the number of OTP digits.
func (k *Key) Digits() Digits {
	q := k.url.Query()

	if u, err := strconv.ParseUint(q.Get("digits"), 10, 64); err == nil {
		return Digits(u)
	}

	// Six is the most common value.
	return DigitsSix
}

// Algorithm returns the algorithm used or the default (SHA1).
func (k *Key) Algorithm() Algorithm {
	return AlgorithmFromName(k.url.Query().Get("algorithm"))
}

// Encoder returns the encoder used or the default ("")
func (k *Key) Encoder() Encoder {
	q := k.url.Query()

	a := strings.ToLower(q.Get("encoder"))
	switch a {
	case "steam":
		return EncoderSteam
	default:
		return EncoderDefault
	}
}

// URL returns the OTP URL as a string
func (k *Key) URL() string {
	return k.url.String()
}

// Algorithm represents the hashing function to use in the HMAC
// operation needed for OTPs.
type Algorithm int

const (
	// AlgorithmSHA1 should be used for compatibility with Google Authenticator.
	//
	// See https://github.com/pquerna/otp/issues/55 for additional details.
	AlgorithmSHA1 Algorithm = iota
	AlgorithmSHA256
	AlgorithmSHA512
	AlgorithmMD5
)

func (a Algorithm) String() string {
	switch a {
	case AlgorithmSHA1:
		return "SHA1"
	case AlgorithmSHA256:
		return "SHA256"
	case AlgorithmSHA512:
		return "SHA512"
	case AlgorithmMD5:
		return "MD5"
	}
	panic("unreached")
}

func (a Algorithm) Hash() hash.Hash {
	switch a {
	case AlgorithmSHA1:
		return sha1.New()
	case AlgorithmSHA256:
		return sha256.New()
	case AlgorithmSHA512:
		return sha512.New()
	case AlgorithmMD5:
		return md5.New()
	}
	panic("unreached")
}

// Digits represents the number of digits present in the
// user's OTP passcode. Six and Eight are the most common values.
type Digits int

const (
	DigitsSix   Digits = 6
	DigitsEight Digits = 8
)

// Format converts an integer into the zero-filled size for this Digits.
func (d Digits) Format(in int32) string {
	f := fmt.Sprintf("%%0%dd", d)
	return fmt.Sprintf(f, in)
}

// Length returns the number of characters for this Digits.
func (d Digits) Length() int {
	return int(d)
}

func (d Digits) String() string {
	return fmt.Sprintf("%d", d)
}

type Encoder string

const (
	EncoderDefault Encoder = ""
	EncoderSteam   Encoder = "steam"
)
