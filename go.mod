module github.com/ad3n/coraza/v3

go 1.27.5

// Testing dependencies:
// - go-mockdns
// - go-modsecurity (optional)

// Development dependencies:
// - mage

// Build dependencies:
// - libinjection-go
// - aho-corasick
// - gjson
// - binaryregexp
// - ocsf-schema-golang

require (
	github.com/ad3n/gjson v1.0.3
	github.com/ad3n/jsonschema v1.0.3
	github.com/ad3n/libinjection-go v1.0.3
	github.com/corazawaf/coraza-coreruleset/crs/tests/v4 v4.30.0
	github.com/corazawaf/coraza-coreruleset/crs/v4 v4.30.0
	github.com/foxcpp/go-mockdns v1.2.0
	github.com/jcchavezs/mergefs v0.1.1
	github.com/magefile/mage v1.17.2
	github.com/mccutchen/go-httpbin/v2 v2.25.0
	github.com/petar-dambovaliev/aho-corasick v0.0.0-20250424160509-463d218d4745
	github.com/valllabh/ocsf-schema-golang v1.0.3
	golang.org/x/net v0.64.0
	golang.org/x/sync v0.25.0
	rsc.io/binaryregexp v0.2.0
)

require (
	github.com/goccy/go-yaml v1.19.2 // indirect
	github.com/kaptinlin/jsonpointer v0.4.28 // indirect
	github.com/miekg/dns v1.1.57 // indirect
	github.com/tidwall/match v1.2.0 // indirect
	github.com/tidwall/pretty v1.2.2 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/mod v0.42.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.52.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

retract v3.2.2
