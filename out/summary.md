# Go pilot summary (snapshot 2026-12-23T18:11:58+00:00)

Weak = Scorecard < 5.0; strong root = Scorecard >= 7.0 (same as wg-bear#95).

| Root | Version | Root score | deps.dev :dependencies | Direct | In root go.mod | All | Compiled | Package load errors | Scored | Weak / scored | Weak and compiled | With OSV advisories | Weak with OSV advisories |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| github.com/spf13/cobra | v1.10.2 | 5.4 | HTTP 404, 0 nodes | 4 | 4 | 6 | 4 | 0 | 4 | 3/4 | 2 | 0 | 0 |
| github.com/gin-gonic/gin | v1.12.0 | 6.2 | HTTP 404, 0 nodes | 15 | 35 | 54 | 18 | 0 | 39 | 27/39 | 9 | 8 | 1 |
| github.com/sirupsen/logrus | v1.10.2 | 5.6 | HTTP 404, 0 nodes | 2 | 3 | 4 | 3 | 0 | 2 | 0/2 | 0 | 1 | 0 |
| github.com/stretchr/testify | v1.12.1 | 5.6 | HTTP 404, 0 nodes | 2 | 2 | 2 | 2 | 0 | 1 | 0/1 | 0 | 0 | 0 |
| go.uber.org/zap | v1.28.0 | 6.5 | HTTP 404, 0 nodes | 4 | 8 | 8 | 1 | 0 | 6 | 3/6 | 0 | 0 | 0 |
| github.com/prometheus/client_golang | v1.25.0 | 7.2 | HTTP 404, 0 nodes | 12 | 23 | 35 | 10 | 0 | 26 | 17/26 | 4 | 2 | 0 |
| github.com/spf13/viper | v1.21.0 | 4.4 | HTTP 404, 0 nodes | 10 | 17 | 25 | 12 | 0 | 17 | 10/17 | 4 | 3 | 0 |
| google.golang.org/grpc | v1.86.0 | 8.5 | HTTP 404, 0 nodes | 23 | 35 | 39 | n/a | 70 | 28 | 6/28 | n/a | 3 | 0 |
| github.com/labstack/echo/v4 | v4.16.6 | 6.2 | HTTP 404, 0 nodes | 6 | 14 | 18 | 10 | 0 | 8 | 7/8 | 5 | 2 | 0 |
| github.com/aws/aws-sdk-go-v2 | v1.51.2 | 6.4 | HTTP 404, 0 nodes | 1 | 1 | 1 | 1 | 0 | 1 | 0/1 | 0 | 0 | 0 |

`go get <root>/...` failed for: google.golang.org/grpc (ustomloadbalancer/client/customroundrobin imports
	google.golang.org/grpc/balancer/pickfirst/pickfirstleaf: cannot find module providing package google.golang.org/grpc/balancer/pickfirst/pickfirstleaf)

Weak-dependency inheritances with at least one OSV advisory: 1/73 (wg-bear#95 found 0/251 for npm and PyPI).

Weak-dependency inheritances that are actually compiled (non-test build of the root): 24/67, excluding roots with package load errors: google.golang.org/grpc.


## Weak modules shared by the most roots

| Module | Roots (module graph) | Roots where it is compiled |
|---|---|---|
| github.com/pmezard/go-difflib | 5 | 0 |
| github.com/davecgh/go-spew | 5 | 0 |
| github.com/kr/text | 3 | 0 |
| github.com/golang/protobuf | 3 | 0 |
| github.com/modern-go/reflect2 | 2 | 0 |
| github.com/json-iterator/go | 2 | 0 |
| github.com/mattn/go-isatty | 2 | 2 |
| github.com/modern-go/concurrent | 2 | 0 |
| github.com/pelletier/go-toml/v2 | 2 | 2 |
| github.com/kr/pretty | 2 | 0 |

## Most common failing checks (score < 5) across scored dependencies

| Check | Dependencies |
|---|---|
| CII-Best-Practices | 125 |
| SAST | 102 |
| Security-Policy | 93 |
| Fuzzing | 91 |
| Branch-Protection | 78 |
| Maintained | 77 |
| Pinned-Dependencies | 57 |
| Token-Permissions | 53 |
| Code-Review | 49 |
| Signed-Releases | 7 |
