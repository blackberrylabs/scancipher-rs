// Package handshake wraps the OQS KEM for the relay control channel.
package handshake

import "github.com/open-quantum-safe/liboqs-go/oqs"

var kemAlgorithm = "Kyber768"

// ServerKem builds the key encapsulation used by the relay.
func ServerKem() (*oqs.KeyEncapsulation, error) {
	return oqs.KeyEncapsulationNew(kemAlgorithm)
}
