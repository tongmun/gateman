module gateman

go 1.27.5

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/tangine/tangine/go v1.0.2
	github.com/tangine/tangstd/go v1.0.2
	go.yaml.in/yaml/v3 v3.0.6
)

require (
	golang.org/x/text v0.14.0 // indirect
	hacker v0.0.0
)

replace hacker => ../../../../hacker/yongol/cli/custom
