FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc make python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/art-challenge
COPY verificacion_empirica/cryptanalysis_challenge/ /opt/art-challenge/
CMD ["make", "test"]
