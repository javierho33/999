# 999.qqs.me

Cloudflare Pages + D1 login site with admin backend.

- `index.html` - login/register page
- `admin.html` - admin backend
- `_worker.js` - API (register/login/logout/admin), D1 binding variable name: `DB`

Deploy: Cloudflare Pages, build output directory = root, no build command.
Bind D1 database `999qqs-db` as `DB` in Pages project Settings -> Bindings.
