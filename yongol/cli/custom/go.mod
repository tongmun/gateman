module gateman

go 1.27.5

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/tangine/tangine/go v1.0.2
	github.com/tangine/tangstd/go v1.0.2
	go.yaml.in/yaml/v3 v3.0.6
	hacker v0.0.0
)

require (
	github.com/corazawaf/libinjection-go v0.3.7
	golang.org/x/net v0.65.0
	golang.org/x/text v0.45.0 // indirect
)

replace hacker => ../../../../hacker/yongol/cli/custom
