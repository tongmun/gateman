module gateman

go 1.27.5

require (
	github.com/corazawaf/libinjection-go v0.3.7
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/tangine/tangine/go v1.0.2
	github.com/tangine/tangstd/go v1.0.2
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/net v0.65.0
	hacker v0.0.0
)

require (
	github.com/aws/aws-sdk-go-v2 v1.51.2
	github.com/aws/aws-sdk-go-v2/config v1.34.3
	github.com/aws/aws-sdk-go-v2/credentials v1.22.3 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.17 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.32 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/wafv2 v1.91.3
	github.com/aws/smithy-go v1.32.0
	github.com/gin-gonic/gin v1.12.0
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.13.0
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/tongmun/tongmun/go v0.0.1
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace hacker => ../../../../hacker/yongol/cli/custom

replace github.com/tongmun/tongmun/go => ../../../../tongmun/go
