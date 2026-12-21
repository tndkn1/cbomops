# cbomops

[日本語](README.md) · [Security reports](SECURITY.md) · [Contributing](CONTRIBUTING.md)

cbomops inventories cryptographic assets on Linux, exports CycloneDX 1.6 CBOMs,
and tracks certificate expiry, weak algorithms and post-quantum migration.
It can send findings, reminders and resolution notices to Slack.

## Try a local scan

Use Rust 1.94.1 or later on Linux. Run the following as an ordinary user from
the repository root. The scan reads test fixtures and writes to a temporary
directory. It needs no Slack or Anthropic credentials.

```sh
work=$(mktemp -d) || exit 1
cat > "$work/config.yaml" <<EOF
host_label: demo.example
data_dir: "$work/data"
secrets_file: ""
notify:
  suppress_file: ""
  news: {enabled: false}
  slack: {enabled: false}
targets:
  - {id: demo, type: files, path: "$PWD/tests/fixtures/files"}
EOF
cargo run --locked -- -c "$work/config.yaml" run --no-notify
cargo run --locked -- -c "$work/config.yaml" cbom -o "$work/host.cdx.json"
```

## Data handling

Review [the example configuration](config/cbomops.example.yaml) before deployment.
TLS probes connect to configured or locally discovered endpoints. Slack reports
can include hostnames, paths, findings and errors. News retrieval contacts feed
providers. When translation is enabled and credentials are available, article
metadata and excerpts go to the Claude API. Dry runs can still make network requests.
Keep generated inventories and credentials private. Never deploy fixture keys.

See the [sample host CBOM](docs/examples/cbom.json) and the
[direct dependency SBOM example](docs/examples/sbom.json).

## License

[Apache License 2.0](LICENSE)
