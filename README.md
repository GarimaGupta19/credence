Get started by customizing your environment (defined in the .idx/dev.nix file) with the tools and IDE extensions you'll need for your project!

Learn more at https://developers.google.com/idx/guides/customize-idx-env


# Credence

Credence is a static Firebase-hosted trust platform with a separate Cloud Run forensic backend.

## Architecture

- `public/` contains the website: landing page, registry, legal knowledge base, takedown console, impact surface, static dossiers, and browser-side audit preview.
- `public/crypto_core.js` and `public/crypto_core.wasm` provide the browser-side C++/WASM hashing bridge used before upload.
- `public/flow.css` and `public/flow.js` are the shared design and interaction layer.
- `video-backend/main.py` is the FastAPI service for `/verify`, `/register`, `/compare`, `/legal`, `/preview-audit`, and `/health`.
- Firebase Hosting serves only `public/`. The backend must be deployed separately to Cloud Run.

## Primary Flow

1. A user drops media into the AuraGuard Engine on `index.html`.
2. The browser computes an edge hash locally through WASM, with Web Crypto SHA-256 fallback.
3. The media, edge hash, and session id are posted to the Cloud Run `/verify` endpoint.
4. The backend runs Gemini semantic forensics when configured, generates a legal PDF, writes telemetry to Firestore when available, and returns the verdict.
5. The frontend renders the verdict and stores a session audit payload for `audit-preview.html` if a cloud PDF is unavailable.

## Security Notes

- Do not commit `video-backend/serviceAccountKey.json`.
- Use `FIREBASE_SERVICE_ACCOUNT_JSON` or `GOOGLE_APPLICATION_CREDENTIALS` for backend credentials.
- Set `CREDENCE_HMAC_SECRET` in production. The demo fallback is intentionally not suitable for production.
- Restrict `CORS_ORIGINS` to the deployed Firebase Hosting domains before public launch.

## Local Static Preview

```sh
python3 -m http.server 5173 --directory public
```

Open `http://localhost:5173`.

## Backend Deployment

```sh
cd video-backend
gcloud run deploy credence-core \
  --source . \
  --region us-central1 \
  --set-env-vars GEMINI_API_KEY=...,CREDENCE_HMAC_SECRET=...,FIREBASE_STORAGE_BUCKET=...
```
