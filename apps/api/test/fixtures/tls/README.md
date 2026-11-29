# Test TLS material

Generated for automated tests only. These keys protect nothing and are **not secrets**.

- `test-ca.crt`: CA that signed `server.crt`
- `server.crt` / `server.key`: certificate for `localhost` and `127.0.0.1`, used by the fake
  Kubernetes API in integration tests
- `other-ca.crt`: an unrelated CA, used to prove that TLS verification fails

The CA private key was discarded after signing.
