# cbomops のコンテナイメージ。docker / podman のどちらでも動く。
# ホストの / を /host に読み取り専用でマウントして、ホストを調べる (container/README.md)。
#   docker build -t cbomops .

# ベースイメージは digest で固定する (タグの中身が差し替えられても気づけるように)。更新は Dependabot が出す
FROM rust:1.100-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && strip target/release/cbomops

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# openssl: TLS の調査 (trixie は 3.5 系なので ML-KEM の鍵交換も調べられる)
# rpm: RHEL 系ホストのパッケージ DB を読むため (dpkg-query は基本に含まれる)。tini は PID 1 用
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends openssl ca-certificates tzdata rpm tini >/dev/null \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/cbomops /usr/local/bin/cbomops
COPY container/config.yaml /etc/cbomops/config.yaml
COPY config/accepted.example.tsv /etc/cbomops/accepted.tsv
COPY container/entrypoint.sh /usr/local/bin/entrypoint.sh
ENV CBOMOPS_HOST_ROOT=/host \
    CBOMOPS_RUN_AT=04:45
VOLUME /var/lib/cbomops
LABEL org.opencontainers.image.title="cbomops" \
      org.opencontainers.image.description="暗号資産 (CBOM) の日次運用 (ホストの / を /host にマウントして使う)"
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["daemon"]
