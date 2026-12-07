# Indiana I-485 Tracker

Community tracker for I-485 filers at the USCIS Indianapolis Field Office. One static page (`index.html`) on GitHub Pages, with community reports stored in Supabase.

## Setup
1. Supabase: create a project, open SQL Editor, run `schema.sql`.
2. In `index.html`, set `CONFIG.url` (Project URL) and `CONFIG.key` (publishable / anon key). Never use the service_role key.
3. GitHub Pages: Settings → Pages → Deploy from branch `main`, folder `/`.

## Moderation
Supabase → Table Editor → `cases`: set `hidden = true` to hide spam. Rows store no names or receipt numbers. Edit tokens are stored only as SHA-256 hashes.

## Data to refresh monthly
Visa Bulletin (`VB`), USCIS processing time (24.5 mo), inquiry cutoff date (`INQ`), quarterly field office stats (`Q`).
