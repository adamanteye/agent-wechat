# adapted from weiche-io/weiche 40f8dc1, see .github/LICENSE.weiche.
FROM docker.io/library/rust:1.100-trixie AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock LICENSE ./
COPY wechat-protocol ./wechat-protocol
COPY wechat-media ./wechat-media
COPY wechat-client ./wechat-client
COPY agent-wechat/Cargo.toml ./agent-wechat/
# keep the protocol and registry build cached across service changes.
RUN mkdir agent-wechat/src \
    && printf 'fn main() {}\n' > agent-wechat/src/main.rs \
    && cargo build --release --locked -p agent-wechat \
    && cargo clean --release -p agent-wechat

COPY agent-wechat ./agent-wechat
RUN cargo build --release --locked -p agent-wechat --bin agent-wechat \
    && install -Ds target/release/agent-wechat /rootfs/usr/local/bin/agent-wechat \
    && ldd target/release/agent-wechat > /tmp/libs \
    && awk '$2 == "=>" { print $3 } $1 ~ /^\// { print $1 }' /tmp/libs > /tmp/paths \
    && xargs -a /tmp/paths -I SO install -Dm755 SO /rootfs/SO \
    && mkdir -p /rootfs/usr/share/licenses \
    && cp --parents LICENSE wechat-*/LICENSE* wechat-*/NOTICE* /rootfs/usr/share/licenses/

FROM scratch
COPY --from=builder /rootfs/ /
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/agent-wechat"]
