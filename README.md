# C2C Backend Assessment: Macepook / Pinstagram / Cloud

Three separate Flask services. Each one has its own PostgreSQL database.

| Service | Folder | Port | Database | Job |
|---|---|---|---|---|
| Server C (Cloud) | `cloud-c/` | 5100 | `cloud_db` | User accounts, login tokens, relay between platforms |
| Server X (Macepook) | `macepook-x/` | 5101 | `macepook_db` | Posts, comments, likes and reactions |
| Server Y (Pinstagram) | `pinstagram-y/` | 5102 | `pinstagram_db` | Posts, comments, likes and reactions |

X and Y run the same `app.py`. Their `.env` files set which platform each one is: name, port, database and secret.

## Setup (once)

```bash
cd ~/Desktop/umair/assessment
~/anaconda3/bin/python -m venv venv          # already done
./venv/bin/pip install -r cloud-c/requirements.txt
createdb cloud_db && createdb macepook_db && createdb pinstagram_db   # already done
```

Tables are created automatically when each server starts.

## Run (one terminal each, start C first)

```bash
cd ~/Desktop/umair/assessment/cloud-c      && ../venv/bin/python app.py
cd ~/Desktop/umair/assessment/macepook-x   && ../venv/bin/python app.py
cd ~/Desktop/umair/assessment/pinstagram-y && ../venv/bin/python app.py
```

## Deployment (Vercel + Neon)

| Service | Live URL | Vercel project | Neon project |
|---|---|---|---|
| Server C | https://c2c-cloud-c.vercel.app | `c2c-cloud-c` | `c2c-cloud-db` |
| Server X | https://c2c-macepook-x.vercel.app | `c2c-macepook-x` | `c2c-macepook-db` |
| Server Y | https://c2c-pinstagram-y.vercel.app | `c2c-pinstagram-y` | `c2c-pinstagram-db` |

- Each service is its own Vercel project, and each database is its own Neon project with its own credentials. A service only knows its own database's connection string.
- Each folder has a `vercel.json`, which runs `app.py` with `@vercel/python` and sends every route to it.
- Settings live in each project's Vercel environment variables (Production), not in `.env`:
  - C: `DATABASE_URL`, `JWT_PRIVATE_KEY`, `MACEPOOK_URL`, `MACEPOOK_SECRET`, `PINSTAGRAM_URL`, `PINSTAGRAM_SECRET`
  - X / Y: `SERVICE_NAME`, `DATABASE_URL`, `CLOUD_URL`, `CLOUD_SECRET`
- `DATABASE_URL` is Neon's pooled connection string, with `postgresql+psycopg2://` at the start.
- The production secrets and signing key are different from the local ones in `.env`.
- `.vercelignore` keeps `.env` and `private.pem` from being uploaded.
- Nonces and idempotency keys are stored in the database, not in memory, so they work on serverless.

Redeploy a service after a code change:

```bash
cd cloud-c && vercel deploy --prod      # same for macepook-x / pinstagram-y
```

Run the end-to-end tests:

```bash
./venv/bin/python e2e_test.py local     # against the 3 local servers
./venv/bin/python e2e_test.py vercel    # against the live deployment
```

To include the replay and timestamp tests against Vercel, first get the production secret into your shell:

```bash
cd macepook-x && vercel env pull .env.vercel --environment production && cd ..
export MACEPOOK_SECRET=$(grep CLOUD_SECRET macepook-x/.env.vercel | cut -d= -f2 | tr -d '"')
```
