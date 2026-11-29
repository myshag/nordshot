# Waitlist worker

Takes `POST {"email"}` from the form on https://nordshot.app and stores it in Cloudflare D1.

Setup, once (from this folder):

```sh
npx wrangler login
npx wrangler d1 create nordshot-waitlist          # put the printed database_id into wrangler.toml
npx wrangler d1 execute nordshot-waitlist --remote --file schema.sql
openssl rand -hex 32 | npx wrangler secret put IP_SALT
npx wrangler deploy                               # also creates waitlist.nordshot.app
```

Read the list:

```sh
npx wrangler d1 execute nordshot-waitlist --remote --command "SELECT email, country, created_at FROM waitlist ORDER BY created_at"
```

Rules: only the `https://nordshot.app` origin, body up to 2 KB, a honeypot field, 5 requests per IP per hour
(only a salted hash of the IP is kept, for a day). A known email gets the same answer as a new one.
