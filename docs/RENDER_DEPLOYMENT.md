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
3. Set Streamlit's `API_BASE_URL` to the FastAPI service's internal address shown in Render's Connect panel and set `REQUIRE_API=true`. The app's Streamlit Python process makes this call; the browser does not. With `REQUIRE_API=true`, the UI stops with an error if the gateway is unavailable instead of silently falling back to local demo execution.
4. Configure `APP_ENV=production`, `JWT_SECRET`, and `MASKING_HMAC_KEY` in the FastAPI service's secret environment variables. The settings code intentionally refuses production startup when either secret is missing.
5. For the demo, the bundled SQLite database can be used read-only. Audit events and tag overrides currently use local SQLite files and may not survive service replacement/redeploy unless stored on a persistent disk. For durable hosting, move audit and policy state to a managed database.
6. Check `/health`, log in, run the same masked card query for each demo role, inspect audit results, and compare database integrity before sharing the link.

## Security boundary to disclose

- The current Streamlit role switcher is intentionally able to demo several roles. It is not a real user-to-role assignment system.
- The embedded local-engine fallback bypasses API authentication and audit path. For a public hosted demo, configure the UI to use the private API and do not rely on that fallback.
- Seeded demo credentials are shared demo credentials, not enterprise identity. Restrict who can access the hosted demo and do not use real customer data.
- A private FastAPI service is unreachable directly from a browser by design. Keep calls server-side from Streamlit or add a public, authenticated gateway.

Render service types and private networking are documented at [Private Services](https://render.com/docs/private-services), [Private Network](https://render.com/docs/private-network), and [Multi-Service Architectures](https://render.com/docs/multi-service-architecture).
