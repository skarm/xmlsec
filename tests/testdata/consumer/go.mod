module example.com/xmlsec-consumer

go 1.27.4

require (
	github.com/skarm/xmlsec v0.0.0
	golang.org/x/text v0.45.0
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/skarm/xmlsec => ../../..
