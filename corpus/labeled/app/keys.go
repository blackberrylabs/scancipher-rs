package app

import (
	"crypto/sha1"
	"math/rand"
)

func token() int {
	return rand.Intn(1000)
}

func hash(data []byte) []byte {
	sum := sha1.New()
	sum.Write(data)
	return sum.Sum(nil)
}
