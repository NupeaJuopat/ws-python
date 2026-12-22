# Tenrai WebSocket E2E Gateway

Miners connect to the gateway over WebSocket using X25519 + HKDF-SHA256 + AES-256-GCM E2E encrypted frames.
The gateway connects upstream to a Tenrai Stratum V1 pool (`mining.subscribe`, `mining.authorize`, `mining.notify`, `mining.set_target`, `mining.submit`).

## Run without Docker

```sh
python -m pip install -r proxy/requirements.txt
export WS_HOST=0.0.0.0
export WS_PORT=8000
export TCP_TARGET_HOST=127.0.0.1
export TCP_TARGET_PORT=3333
export DASHBOARD_PASSWORD='replace-with-a-strong-password'
python proxy/server.py
```

Set `TCP_TLS=1` if the upstream Tenrai Stratum pool uses TLS (`stratum+tls`).
