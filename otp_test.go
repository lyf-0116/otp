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
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyAllThere(t *testing.T) {
	k, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=sha256&digits=8`)
	require.NoError(t, err, "failed to parse url")
	require.Equal(t, "totp", k.Type(), "Extracting Type")
	require.Equal(t, "Example", k.Issuer(), "Extracting Issuer")
	require.Equal(t, "alice@google.com", k.AccountName(), "Extracting Account Name")
	require.Equal(t, "JBSWY3DPEHPK3PXP", k.Secret(), "Extracting Secret")
	require.Equal(t, AlgorithmSHA256, k.Algorithm())
	require.Equal(t, DigitsEight, k.Digits())
}

func TestKeyIssuerOnlyInPath(t *testing.T) {
	k, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP`)
	require.NoError(t, err, "failed to parse url")
	require.Equal(t, "Example", k.Issuer(), "Extracting Issuer")
	require.Equal(t, "alice@google.com", k.AccountName(), "Extracting Account Name")
}

func TestKeyNoIssuer(t *testing.T) {
	k, err := NewKeyFromURL(`otpauth://totp/alice@google.com?secret=JBSWY3DPEHPK3PXP`)
	require.NoError(t, err, "failed to parse url")
	require.Equal(t, "", k.Issuer(), "Extracting Issuer")
	require.Equal(t, "alice@google.com", k.AccountName(), "Extracting Account Name")
}

func TestKeyWithNewLine(t *testing.T) {
	w, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP
`)
	require.NoError(t, err)
	sec := w.Secret()
	require.Equal(t, "JBSWY3DPEHPK3PXP", sec)
}

func TestKeyLabelColonEscaping(t *testing.T) {
	// A colon inside the issuer must be percent-escaped so parsing keeps it
	// part of the issuer instead of splitting on the first colon.
	k, err := NewKeyFromURL(`otpauth://totp/Acme%3AProd:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme%3AProd`)
	require.NoError(t, err, "failed to parse url")
	require.Equal(t, "Acme:Prod", k.Issuer(), "Extracting Issuer")
	require.Equal(t, "alice", k.AccountName(), "Extracting Account Name")

	// The previously colliding pair must now produce distinct label paths.
	k2, err := NewKeyFromURL(`otpauth://totp/Acme:Prod%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Acme`)
	require.NoError(t, err, "failed to parse url")
	require.Equal(t, "Acme", k2.Issuer(), "Extracting Issuer")
	require.Equal(t, "Prod:alice", k2.AccountName(), "Extracting Account Name")
	require.NotEqual(t, k.url.EscapedPath(), k2.url.EscapedPath(), "labels must not collide")
}

func TestKeyLegacyUnescapedLabel(t *testing.T) {
	// URIs generated before label escaping was introduced keep the original
	// first-colon splitting behavior.
	k, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP`)
	require.NoError(t, err, "failed to parse url")
	require.Equal(t, "Example", k.Issuer(), "Extracting Issuer")
	require.Equal(t, "alice@google.com", k.AccountName(), "Extracting Account Name")
}

func TestNewKeyFromURLMissingSecret(t *testing.T) {
	_, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?issuer=Example`)
	require.Equal(t, ErrSecretMissing, err)
}

func TestNewKeyFromURLInvalidSecret(t *testing.T) {
	_, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?secret=not-base32!!!`)
	require.Equal(t, ErrValidateSecretInvalidBase32, err)
}

func TestNewKeyFromURLInvalidAlgorithm(t *testing.T) {
	_, err := NewKeyFromURL(`otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&algorithm=rot13`)
	require.Equal(t, ErrAlgorithmInvalid, err)
}

func TestEscapeLabel(t *testing.T) {
	require.Equal(t, "Acme%3AProd", EscapeLabel("Acme:Prod"))
	require.Equal(t, "Snake%20Oil", EscapeLabel("Snake Oil"))
	require.Equal(t, "alice@example.com", EscapeLabel("alice@example.com"))
}
