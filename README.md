![Zen by Aikido for Go](./docs/banner.svg)

# Zen, in-app firewall for Go | by Aikido

[![Codecov](https://img.shields.io/codecov/c/github/AikidoSec/firewall-go?style=flat-square&token=AJK9LU35GY)](https://app.codecov.io/gh/aikidosec/firewall-go)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](http://makeapullrequest.com)
[![Unit tests](https://github.com/AikidoSec/firewall-go/actions/workflows/test.yml/badge.svg)](https://github.com/AikidoSec/firewall-go/actions/workflows/unit-test.yml)

Zen, your in-app firewall for peace of mind– at runtime.

Zen is an embedded Web Application Firewall that autonomously protects your Go apps against common and critical attacks.

Zen does this by scanning user input and matching it with actions made in you web app like executing a SQL query.
It runs on the same server as your Go app for easy installation and zero maintenance.

## Features

Zen will autonomously protect your Go applications from the inside against:

- 🛡️ [SQL injection attacks](https://www.aikido.dev/blog/the-state-of-sql-injections)
- 🛡️ [Command injection attacks](https://www.aikido.dev/blog/command-injection-in-2024-unpacked)
- 🛡️ [Path traversal attacks](https://owasp.org/www-community/attacks/Path_Traversal)
- 🛡️ [Server-side request forgery (SSRF)](https://owasp.org/www-community/attacks/Server_Side_Request_Forgery)
- 🛡️ [Attack wave detection](https://help.aikido.dev/zen-firewall/zen-features/attack-wave-protection)

Zen operates autonomously on the same server as your Go app to:

- ✅ Secure your app like a classic web application firewall (WAF), but with none of the infrastructure or cost.
- ✅ Auto-generate API specifications
- ✅ Block known threat actors and bots.
- ✅ Geo-fencing to block or allow a selection of countries
- ✅ Rate limit specific API endpoints by IP or by user
- ✅ Allow you to block specific users manually
- ✅ Monitor AI model usage and token statistics via outbound HTTP

## Supported libraries and frameworks

### Web frameworks

- ✅ [`net/http`](docs/net-http.md) (standard library)
- ✅ [`Chi`](docs/net-http.md) v5
- ✅ [`Gin`](docs/gin.md)
- ✅ [`Echo`](docs/echo.md) v4 and v5
- ✅ [`Fiber`](docs/fiber.md) v2 and v3
- ✅ [`GoFrame`](docs/goframe.md) v2

### Database drivers

- ✅ [`database/sql`](https://pkg.go.dev/database/sql) - we support all drivers that are made using the built-in interface
- ✅ [`jackc/pgx`](https://github.com/jackc/pgx) v5

## Installation

To install Zen: add the library to your project, then integrate the build tool.

Initialize Zen in your **application module** (the module that contains `main`):

```bash
go run github.com/AikidoSec/firewall-go/cmd/zen-go@latest init

# Then:
go mod tidy
```

This will prompt you to select the frameworks and libraries your service uses.

### Enable the firewall

In your `main` package, import Zen and enable protection as early as possible:

```go
import "github.com/AikidoSec/firewall-go/zen"

func main() {
  err := zen.Protect()
  if err != nil {
    panic(err)
  }

  // your existing setup
}
```

### Graceful shutdown

When your app shuts down, Zen might not have sent its latest stats to Aikido yet. Call `zen.Shutdown()` before exiting to make sure nothing gets lost:

```go
import (
  "context"
  "os/signal"
  "syscall"
  "time"
)

ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
defer stop()
<-ctx.Done()

ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()
zen.Shutdown(ctx)
```

### Build your application with `zen-go`

Zen needs to instrument your code at build time to intercept and monitor operations like database queries and system calls.

The `zen-go` go tool should have been installed automatically as part of `zen-go init`.

Update your build process to use `zen-go` with:

```bash
go tool zen-go go build -o bin/app
```

> `zen-go` instruments your application at build time.
> You only need this for building (and testing) your binary — not at runtime.

### Configure your token

Set your token as an environment variable when running your application:

```bash
export AIKIDO_TOKEN=<YOUR-TOKEN-HERE>
```

### Framework-specific setup

Add middleware to enable user tracking and rate limiting for your framework:

- [net/http / Chi](./docs/net-http.md)
- [Gin](./docs/gin.md)
- [Echo](./docs/echo.md)
- [Fiber](./docs/fiber.md)
- [GoFrame](./docs/goframe.md)

## Reporting to your Aikido Security dashboard

> Aikido is your no nonsense application security platform. One central system that scans your source code & cloud, shows you what vulnerabilities matter, and how to fix them - fast. So you can get back to building.

Zen is a new product by Aikido. Built for developers to level up their security. While Aikido scans, get Zen for always-on protection.

You can use some of Zen’s features without Aikido, of course. Peace of mind is just a few lines of code away.

But you will get the most value by reporting your data to Aikido.

You will need an Aikido account and a token to report events to Aikido. If you don't have an account, you can [sign up for free](https://app.aikido.dev/login).

Here's how:

- [Log in to your Aikido account](https://app.aikido.dev/login).
- Go to [Zen](https://app.aikido.dev/runtime/services).
- Go to apps.
- Click on **Add app**.
- Choose a name for your app.
- Click **Generate token**.
- Copy the token.
- Set the token as an environment variable, `AIKIDO_TOKEN`, using [dotenv](https://github.com/motdotla/dotenv) or another method of your choosing.

## Running in production (blocking) mode

By default, Zen will only detect and report attacks to Aikido.

To block requests, set the `AIKIDO_BLOCK` environment variable to `true`.

See [Reporting to Aikido](#reporting-to-your-aikido-security-dashboard) to learn how to send events to Aikido.

## Additional configuration

[Configure Zen using environment variables for authentication, mode settings, debugging, and more.](https://help.aikido.dev/doc/configuration-via-env-vars/docrSItUkeR9)

## License

This program is offered under a commercial and under the AGPL license.
You can be released from the requirements of the AGPL license by purchasing
a commercial license. Buying such a license is mandatory as soon as you
develop commercial activities involving the Zen software without
disclosing the source code of your own applications.

For more information, please contact Aikido Security at this
address: support@aikido.dev or create an account at https://app.aikido.dev.

## Benchmarks

We run a benchmark on every commit to ensure Zen has a minimal impact on your application's performance.

See [benchmarks](./benchmarks)

## Contributing

See [CONTRIBUTING.md](.github/CONTRIBUTING.md) for more information.

## Code of Conduct

See [CODE_OF_CONDUCT.md](.github/CODE_OF_CONDUCT.md) for more information.

## Security

See [SECURITY.md](.github/SECURITY.md) for more information.
