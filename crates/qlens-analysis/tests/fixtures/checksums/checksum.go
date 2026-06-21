// Command checksum prints the SHA-256 digest of standard input.
package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
)

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%x\n", sha256.Sum256(data))
}
