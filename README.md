# bifrost

The shared Python package for the JotunheimPress services (jp-parent #9). It starts with `bifrost.auth`:
signing and checking the tokens described in jp-parent `docs/spec-shared-auth.md`.

## Using it

Like muninn: each service's Containerfile installs it from a pinned commit, or from a sibling checkout when
there is one.

```dockerfile
ARG BIFROST_REF=<commit>
RUN pip install --no-cache-dir "/tmp/bifrost[fastapi]"
```

A service that checks tokens:

```python
cache = JwksCache("http://npc_maker:7865/api/v1/auth/jwks", httpx.AsyncClient())
install(app)                                       # problem+json answers
@app.get("/api/v1/projects/{project_id}/things")
async def things(project_id: str, who: Claims = Depends(caller(cache))): ...
```

`Claims` says who is calling and for which project; what they may do is the service's to decide. Only the
issuer (npc_maker) has a `KeyStore`.

Tests: `pip install -e ".[test]" && pytest`
