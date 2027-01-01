# AGENTS.md: guide for AI agents working on this project

Read this first, then `README.md`. This is the working context; README is the product description.

## What this is
A web app that reads a UK mortgage client's document pack, runs AML/KYC and affordability checks, and drafts a compliance report for advisor review. Stage 1: per-case document upload, no CRM integration. Built on the same pattern as the Alif field app (static HTML + Supabase), but **all document reading happens on-device** — no AI server, no API key, nothing uploaded.

- **Repo:** (new) branch `main`. Host auto-deploys every push.
- **Supabase project:** (new — NOT the Alif project).
- **Host:** Cloudflare Pages (free). Vercel also works (static).
- **Roles:** `admin`, `user`. No third role. A user sees only their own cases; admin sees all.

## Architecture in one breath
`site/index.html` is the whole front end: plain JS, no build step. supabase-js (CDN) with the **anon key only**; all writes via `sb.rpc()` SECURITY DEFINER functions. RLS forced on every table, client has SELECT only. **Documents are read in the browser** (pdf.js for text PDFs, Tesseract.js OCR for scans/images) and analysed by **code rulebooks** (`analyzeDoc`). The raw file never leaves the device; only the result JSON is saved. There is no app server and no edge function.

## Files
| Path | What |
| --- | --- |
| `site/index.html` | The app. Sections `/* ===== */`: config, state `S`, `rpc()`/helpers, boot/auth, shell, cases list, case screen + `calc()`, document cards + `upload()` (→ `extractText` → `analyzeDoc` → `set_document_result`), the on-device readers (`extractText`) and analysers (`analyzeDoc` + helpers), `crossChecks()` + `generateReport()`, admin users. |
| `site/_headers` | Cloudflare Pages security headers. |
| `vercel.json` | Vercel security headers (if hosted there). |
| `database/01_schema.sql` | Tables (`profiles`, `cases`, `documents`, `audit_log`), helpers (`my_role`, `is_admin`, `owns_case`). |
| `database/02_rls.sql` | RLS: per-user isolation; no write policies for `authenticated`. |
| `database/03_functions.sql` | All writes. User mgmt (`_make_user`, `admin_reset_password`, `change_my_password`, `admin_set_active`, `admin_list_users`), cases (`create_case`, `save_case`, `save_report`, `my_cases`, `case_screen`), documents (`add_document`, `set_document_result`, `delete_document`). Grants block at the bottom. |
| `database/_first_admin.sql` | One-time first-admin seed (edit password). |
| `database/SETUP_supabase.sql` | 01→03 + seed, combined. Regenerate by concatenating after any DB change. |

## Rules: do not break these
1. **Documents must never be uploaded.** Reading stays in the browser (`extractText`). Only the result JSON goes to the DB. Do not add a storage bucket or send the file/base64 anywhere.
2. **No AI API key anywhere.** There is no AI server. If an AI reading mode is ever re-introduced, it must be optional and off by default, and it changes the privacy story — flag it to the owner first.
3. **Never put the service_role key in the site or repo.** The anon key in `CONFIG` is public by design.
4. **Never weaken RLS** or grant INSERT/UPDATE/DELETE to `anon`/`authenticated`. New writes go through a new `SECURITY DEFINER` function: pin `search_path`, check role/ownership (`require_admin()` / `owns_case()`), then `revoke ... from public, anon` and `grant ... to authenticated` (see the grants block in 03).
5. **A user must never see another user's cases.** Every read function filters `owner = auth.uid() or is_admin()`.
6. **Escape all data** rendered into HTML with `esc()`. Extracted `key_data` is untrusted text from OCR.
7. **Every release bumps `BUILD`** in `site/index.html`.
8. **Database changes:** add a numbered file in `database/`, apply it (Supabase `apply_migration` if connected), append it to `SETUP_supabase.sql`.

## Behaviours easy to get wrong
- **Logins** are `<login>@mortgageapp.local` in Supabase Auth. The client appends the domain; the user types only their username.
- **Users are created by writing directly to `auth.users` / `auth.identities`** (`_make_user`), same fragility as Alif — re-check if Supabase changes those tables.
- **Upload flow:** `upload()` registers a row (`add_document`, `file_path='on-device'`), marks `analysing`, calls `extractText(file)` (pdf.js text layer, else Tesseract OCR on rendered pages / images, capped at 6 pages), runs `analyzeDoc`, then `set_document_result`. Nothing is stored except the result.
- **Analysers are heuristics, not guarantees.** `analyzeDoc` leans on reliable signals — keyword scans (gambling/payday/crypto), regex (NI number, sort code, tax code, UTR, company number, dates), and expiry maths. Precise figure extraction is weak by design; summaries say "indicative — verify against the source." Don't oversell them.
- **Cross-document + report are deterministic client-side** (`crossChecks`, `generateReport`). Recommendation is rule-based (flags + affordability).
- **First OCR is slow** (Tesseract downloads its ~few-MB model from CDN once, then caches). That's the library, not the user's data.
- **Reg vs non-reg gap is known:** non-regulated only adds a BTL rental-cover note. A real BTL ICR flow is a future task.

## How to test
- Syntax check: `node -e "const s=require('fs').readFileSync('site/index.html','utf8');const m=s.match(/<script>([\s\S]*?)<\/script>/g);new Function(m[m.length-1].replace(/<\/?script>/g,''))"`
- Prefer a Supabase branch for DB changes; never test on a project holding real client data.
- After pushing, confirm deploy: `curl -s <pages-url>/ | grep "const BUILD"`.

## Working with the owner (Mo)
- Mo is not a developer; he writes in Roman Urdu / Hindi mixed with English. He wants **you to make the changes yourself** (code in GitHub, database via the Supabase connector, deploys via the host), not hand him manual steps. Ask only for what you truly cannot do (a dashboard toggle, a decision).
- Keep replies short and direct. Say what changed and the one thing he should do next.
- Do not set or type passwords for him; generate temporary ones or let him enter his own.

## Open items
- Improve on-device extraction (better figure parsing; MRZ parser for passports).
- Real BTL (ICR-driven) affordability flow for non-regulated cases.
- Companies House lookup (was in the prototype; not yet ported).
- Downloadable PDF/HTML report.
- Option to store only flags (drop `key_data`) for maximum privacy, if the owner wants nothing extracted in the DB.
- Independent security review before any real client data is processed.
