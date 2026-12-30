# --- build stage ---
FROM rust:bookworm AS build
WORKDIR /app
COPY . .
RUN cargo build --locked --release

# --- runtime stage ---
FROM debian:bookworm-slim
RUN useradd -m lab && install -d -o lab -g lab /app
WORKDIR /app
COPY --from=build /app/target/release/vuln-lab /usr/local/bin/vuln-lab
USER lab
EXPOSE 8080
CMD ["vuln-lab", "--host", "0.0.0.0", "--port", "8080"]
