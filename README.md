# AEE – football social network with a manual FM26 career tracker

Flask + SQLite (stdlib `sqlite3`). Only dependency: Flask.

## Run
```
pip install -r requirements.txt
export AEE_SECRET_KEY=...            # optional; otherwise generated once in instance/secret_key
flask --app aee create-admin         # creates THE administrator (only one can exist)
flask --app aee run
```
Migrations in `aee/migrations/*.sql` are applied automatically at start-up. Set `AEE_SECURE_COOKIES=1` behind HTTPS.
Tests: `python -m unittest discover -s tests`.

## What is in it
- Accounts, profiles (avatar, bio, favourite club), posts, likes, comments, shares, user follow and club follow, Following / Everyone / AEESports timelines.
- Admin dashboard (`/admin`, backend-enforced): seasons and teams, fixtures (manual, edit, delete, CSV bulk import), result entry, transfers, AEESports publisher, news management, users, activity log.
- League tables, club statistics and form are **computed from stored results on every read**, so they cannot drift from the fixtures. Order: points, goal difference, goals scored, name.
- AEESports: one official account with a custom blue camera badge (`role='official'`, no usable password, cannot log in). Only the admin can publish for it, every post needs the "verified" confirmation, nothing is automatic, drafts are private, one post per match/transfer.
- Data provenance on fixtures and transfers: `manual_admin`, `fm_export`, `simulated`. Simulated rows are visible only in the admin area, never count in tables/stats and cannot be published.

## Future FM26 integration
`aee/importers/` is the plug-in point: implement `FixtureImporter.parse()` (returns plain rows) and `@register` it; rows run through the same validation, duplicate detection and all-or-nothing import as the CSV importer. Proprietary `.fm` saves are not parsed.

## Security notes
scrypt password hashing, session reset on login, CSRF on every POST, login/registration throttling (in memory: use a shared store with several workers), CSP without inline scripts, uploads validated by content (PNG/JPEG/GIF/WebP only, 5 MB) and stored under random names outside the static folder, parameterised SQL, autoescaped templates, reserved usernames, one-admin database constraint.
