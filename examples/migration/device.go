// Package enrollment illustrates a new protocol version with ML-KEM-768.
package enrollment

import "crypto/mlkem"

// StartEnrollment accepts the authenticated gateway's ML-KEM encapsulation key.
// Send the ciphertext instead of an X25519 public key. Keep the secret local.
func StartEnrollment(gatewayKey []byte) (ciphertext, secret []byte, err error) {
	gateway, err := mlkem.NewEncapsulationKey768(gatewayKey)
	if err != nil {
		return nil, nil, err
	}
	secret, ciphertext = gateway.Encapsulate()
	return ciphertext, secret, nil
}
