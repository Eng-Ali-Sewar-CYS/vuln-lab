# --- build stage ---
FROM rust:1.83 AS build
WORKDIR /app
COPY . .
RUN cargo build --release

# --- runtime stage ---
FROM debian:bookworm-slim
RUN useradd -m lab
WORKDIR /app
COPY --from=build /app/target/release/vuln-lab /usr/local/bin/vuln-lab
USER lab
EXPOSE 8080
CMD ["vuln-lab", "--host", "0.0.0.0", "--port", "8080"]
