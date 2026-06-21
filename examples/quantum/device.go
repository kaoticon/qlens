// Package enrollment illustrates the key agreement step of device registration.
package enrollment

import (
	"crypto/ecdh"
	"crypto/rand"
)

// StartEnrollment accepts the authenticated gateway's X25519 public key.
// Send only the ephemeral public key. Feed the secret into the protocol KDF.
func StartEnrollment(gatewayKey []byte) (publicKey, secret []byte, err error) {
	curve := ecdh.X25519()
	gateway, err := curve.NewPublicKey(gatewayKey)
	if err != nil {
		return nil, nil, err
	}
	device, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	secret, err = device.ECDH(gateway)
	if err != nil {
		return nil, nil, err
	}
	return device.PublicKey().Bytes(), secret, nil
}
