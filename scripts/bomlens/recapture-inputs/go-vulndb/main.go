// SPDX-License-Identifier: Apache-2.0
// Input of the source-go-vulndb capture (recapture-fixtures.py).
package main

import "golang.org/x/net/http2"

func main() {
	_ = &http2.Server{}
}
