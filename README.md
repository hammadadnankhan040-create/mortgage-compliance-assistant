# Mortgage Compliance Assistant

A web app that reads a mortgage client's document pack, extracts the data, runs UK AML/KYC and affordability checks, and drafts a compliance & affordability report for advisor review. **It is a prep/triage tool, not a decision engine** — every output must be verified by an FCA-authorised advisor.

**Documents are read entirely on the user's device and are never uploaded to any server.** Only the analysis results (flags + a few extracted fields) are saved to the app's database.

Works in any browser on phone or laptop. No app to install.

---

## Who can do what

### Admin
- **Users:** create users, set/reset temporary passwords, enable/disable. No public sign-up.
- Sees **all** cases across all users (read), plus everything a user can do.

### User (advisor / processor)
- Creates **cases**, enters case details (income, property, deposit, term, committed outgoings).
- Uploads documents into 9 slots; each is read on-device and flagged.
- Generates a compliance & affordability report.
- **Sees only their own cases** — enforced in the database (RLS).

### Everyone
- Signs in with a username + password. First sign-in forces a password change.

---

## How documents are analysed (important)

There is **no AI server**. Each uploaded document is processed in the browser:
- **Text PDFs** → text pulled directly (pdf.js).
- **Scanned PDFs / photos** → OCR in the browser (Tesseract.js).
- The extracted text is run through **code-based rulebooks** (keyword + pattern checks) per document type.

The raw file never leaves the device. This keeps sensitive documents private and the whole thing free. Trade-off: on-device OCR is weaker than a vision model on messy layouts, so the checks are **indicative flags for advisor review**, and figures should be confirmed against the source.

## The 9 document checks

| Document | Checks | Rules |
| --- | --- | --- |
| Proof of ID | readability, MRZ, expiry, name match, sanctions/PEP prompt | MLR 2017, FCA SYSC 6.3 |
| Proof of Address | date within 3 months, name match | MLR 2017 |
| Bank Statements | gambling / payday / crypto / cash-deposit scan, returned DDs, overdraft | MLR 2017 / JMLSG, MCOB 11.6 |
| Payslips | tax code (K code etc.), variable pay, NI, name | MCOB 11.6, HMRC |
| P60 / P45 | type, tax year, leaving code, NI | HMRC, MCOB 11.6 |
| SA302 / Tax Year Overview | type, UTR, turnover-vs-profit, SA302=TYO reminder | HMRC, MCOB 11.6 |
| Company Accounts | company number, dormant / dissolved / net-liabilities language | Companies Act 2006, MCOB 11.6 |
| Credit Report | CCJ / default / IVA / DMP / arrears / score | lender criteria |
| Gifted Deposit | non-repayable wording, loan/repay language, amount | MLR 2017 (AML) |

**Cross-document checks** (deterministic, every report): name / address / NI consistency, payslip salary vs bank credits, retirement age at term end, £500k enhanced-due-diligence trigger, and a full MCOB 11.6.5 affordability stress test at 6%.

**Report output:** PROCEED / REFER / DECLINE, affordability verdict, LTV, within-4.5× check, and all flags (HIGH/MEDIUM/LOW).

---

## How it is built

| Part | Technology |
| --- | --- |
| Front end | One static file, `site/index.html`: plain JavaScript, supabase-js 2.45.4, **pdf.js + Tesseract.js** (CDN) |
| Hosting | **Cloudflare Pages** (free). Vercel also works — the site is just static files. |
| Back end | Supabase: Postgres + Auth. Stores users, cases and results only — **no documents**. |
| Document reading | **In the browser** (pdf.js / Tesseract.js). No server, no external AI, no API key. |

```
site/index.html                     the whole app (login, cases, documents, report, admin)
site/_headers                       Cloudflare Pages security headers
vercel.json                         Vercel security headers (if hosted there instead)
database/01_schema.sql              tables, helpers, security spine
database/02_rls.sql                 row-level security (per-user isolation)
database/03_functions.sql           user management + case/document writes (SECURITY DEFINER)
database/_first_admin.sql           one-time first-admin seed (edit the password first)
database/SETUP_supabase.sql         01→03 + seed, combined, for a new project
```

All writes go through `sb.rpc(...)` functions that check role and ownership; the client has SELECT only.

---

## Security & privacy

- **Documents are never uploaded.** They are read on-device; only results (flags + a few extracted fields such as a tax code or sort code) are saved to the database.
- **Per-user isolation in the database.** RLS is on and forced on every table. A user sees only their own cases; admins see all.
- **Read-only client.** The app role has SELECT only. Every change runs through a `SECURITY DEFINER` function with a pinned `search_path` and a role/ownership check.
- **Keys.** The site holds only the public Supabase anon key. No AI API key exists anywhere, because there is no AI server.
- **Logins.** Public sign-up is off; only an admin creates users. Passwords are bcrypt-hashed. Temporary passwords must be changed at first sign-in.
- **Web.** HTTPS only, plus `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, restricted `Permissions-Policy`.

---

## Set up a new environment

1. **Supabase:** create a project. In SQL Editor, open `database/SETUP_supabase.sql`, change the admin password in the first-admin block, and run the whole file. (If warned about RLS, choose "Run without RLS" — the script enables it itself.)
2. **Authentication → Sign In / Providers:** turn off "Allow new users to sign up".
3. **Project Settings → API:** copy the Project URL and anon key into `CONFIG` at the top of `site/index.html`.
4. **Cloudflare Pages:** connect the repo. Build command = *(none)*, output directory = `site`. Deploy. (On Vercel instead: Framework = "Other", output `site`.)
5. Sign in as `admin` with the seed password; set your own when prompted. Create users under **Users**.

No edge function, no secrets, no API key — there is nothing server-side to configure beyond Supabase auth + the database.

## Making changes

- Push to `main`; the host redeploys in ~1 minute.
- Bump `BUILD` in `site/index.html` with each release.
- Database changes: add a numbered file in `database/`, run it in Supabase, and append it to `SETUP_supabase.sql`.

---

## Known limitations (stage 1)

- **On-device OCR is indicative, not exact.** It reads clean documents well and is strong on keyword/pattern checks (gambling, payday, tax codes, CCJs, NI numbers), but precise figure extraction from messy bank statements / varied payslips is limited — confirm figures against the source.
- **Regulated vs non-regulated** share the same checks; non-regulated only adds a BTL rental-cover note. A full BTL (ICR-driven) flow is not built yet.
- The report recommendation is **rule-based** (flags + affordability).
- No CRM integration, no e-signing, no protection-needs workflow yet.
