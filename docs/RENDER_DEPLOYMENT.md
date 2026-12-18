# Render Deployment Notes

This describes a controlled evaluator deployment. It is not a production security design.

## Recommended layout for this codebase

```text
Evaluator browser
  → Public Streamlit web service (`streamlit_app.py`)
      → private-network HTTP request from Streamlit's Python server
          → Private FastAPI service (`src.api.app:app`)
              → database connection using private URL / environment secret
```

The Streamlit page is rendered by a Python server. Its backend `requests` calls run server-side, so that Streamlit service can call FastAPI over Render's private network when both services are in the same workspace and region. A static `index.html` is different: its JavaScript runs in the visitor's browser, and Render static sites are not on the private network. A static frontend therefore cannot call a private FastAPI service directly; use a public API gateway or a server-side frontend/proxy.

## Configure the services

1. Deploy the Streamlit app as a public Render **Web Service**, using the repository root as the root directory.
   - Build command: `pip install -r requirements.txt`
   - Start command: `streamlit run streamlit_app.py --server.address 0.0.0.0 --server.port $PORT`
2. Deploy FastAPI as a Render **Private Service** in the same region.
   - Build command: `pip install -r requirements.txt`
   - Start command: `uvicorn src.api.app:app --host 0.0.0.0 --port 10000`
3. Set Streamlit's `API_BASE_URL` to the FastAPI service's internal address shown in Render's Connect panel and set `REQUIRE_API=true`. The app's Streamlit Python process makes this call; the browser does not. With `REQUIRE_API=true`, the site shows a sign-in form, takes the role from the signed JWT, and stops if the gateway is unavailable instead of silently falling back to local demo execution.
4. Keep `ENABLE_DEMO_ROLE_COMPARISON=false` for hosted deployments. It is a local controlled-demo shortcut that reuses one shared seeded password and is disabled automatically when `APP_ENV=production`.
5. Configure `APP_ENV=production`, `JWT_SECRET`, `MASKING_HMAC_KEY`, and a unique secret `DEMO_PW_<USERNAME>` for every seeded account in the FastAPI service's secret environment variables. Startup fails if any production credential is missing.
6. For the demo, the bundled SQLite database can be used read-only. Audit events and tag overrides currently use local SQLite files and may not survive service replacement/redeploy unless stored on a persistent disk. For durable hosting, move audit and policy state to a managed database.
7. Check `/health`, sign in, run the same masked card query for each demo role if comparison is enabled, inspect audit results, and compare database integrity before sharing the link.

## Security boundary to disclose

- The local Streamlit role picker is explicitly demo-only. API mode uses the role in the signed-in user's JWT. The optional API role comparison is a local controlled-demo shortcut only; it is disabled in production.
- In API mode the scan report, policies and Admin-only overrides, audit history, and integrity checks also go through authenticated API endpoints. Account and role creation are not implemented; seeded users and RBAC rules remain in CSV/YAML configuration.
- The embedded local-engine fallback bypasses API authentication and audit path. For a public hosted demo, configure the UI to use the private API and do not rely on that fallback.
- Seeded demo credentials are not enterprise identity. In production mode, set a unique `DEMO_PW_<USERNAME>` secret for every seeded account. Sign-out clears the Streamlit session token, but tokens remain valid until expiry; this prototype does not provide login throttling or token revocation. Restrict who can access the hosted demo and do not use real customer data.
- A private FastAPI service is unreachable directly from a browser by design. Keep calls server-side from Streamlit or add a public, authenticated gateway.

Render service types and private networking are documented at [Private Services](https://render.com/docs/private-services), [Private Network](https://render.com/docs/private-network), and [Multi-Service Architectures](https://render.com/docs/multi-service-architecture).
