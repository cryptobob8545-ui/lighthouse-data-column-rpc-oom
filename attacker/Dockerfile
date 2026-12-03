FROM rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0 AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM python:3.13-slim-bookworm@sha256:c45a22ea000adfd9cda29364bbe7edd23001ce5cc2ad15857cfbf7766943b9ca

COPY --from=builder /src/target/release/fef071-reviewer-attacker /usr/local/bin/fef071-reviewer-attacker
COPY loopback_proxy.py container-entrypoint.sh /opt/fef071/
RUN chmod 0555 /usr/local/bin/fef071-reviewer-attacker /opt/fef071/loopback_proxy.py /opt/fef071/container-entrypoint.sh

ENTRYPOINT ["/opt/fef071/container-entrypoint.sh"]
