# firewall-go Release Process

Released builds get the firewall-go module version from Go build info. The fallback in `internal/agent/config/globals.go` is used when module version information is unavailable, so it does not need to be bumped for releases.

## 1. Create a beta release

In the GitHub UI, create a pre-release tag (e.g. `v1.2.1-beta.1`) on the commit you want to release.

## 2. Tag zen-go and instrumentation packages for beta

The `cmd/zen-go` CLI is a separate Go module and needs a `cmd/zen-go/v...` tag. With the root beta tag's commit checked out, create beta tags for the CLI and all instrumentation packages:

```bash
git fetch origin tag v1.2.1-beta.1
git tag cmd/zen-go/v1.2.1-beta.1 v1.2.1-beta.1
make tag-instrumentation VERSION=1.2.1-beta.1
git push --tags
```

## 3. Test against zen-demo-go

Update zen-demo-go to the beta version and test:

```bash
go get -u github.com/AikidoSec/firewall-go/...@v1.2.1-beta.1
```

Run through test scenarios.

## 4. Create the final release and tag zen-go

Once happy with beta testing, create the final release tag (e.g. `v1.2.1`) in the GitHub UI.

Tag the CLI on the same commit as the root release:

```bash
git fetch origin tag v1.2.1
git tag cmd/zen-go/v1.2.1 v1.2.1
git push origin cmd/zen-go/v1.2.1
```

## 5. Update instrumentation packages to the final version

Create a PR that updates all instrumentation packages to the new release:

```bash
make update-instrumentation VERSION=1.2.1
make tidy
```

Commit, push, and open a PR. The `update-instrumentation` target updates each instrumentation module to use the specified firewall-go version (pass `VERSION` without the leading `v`), and `tidy` keeps sample app dependencies in sync.

## 6. Tag instrumentation packages for the final release

After the PR is merged, create tags locally:

```bash
make tag-instrumentation VERSION=1.2.1
git push --tags
```

## 7. Update zen-demo-go to the final version

```bash
go get -u github.com/AikidoSec/firewall-go/...@v1.2.1
```

Test again to confirm the release is stable.
