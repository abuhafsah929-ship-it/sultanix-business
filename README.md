# SULTANIX Business

A responsive, English-first foundation for a multi-business, multi-branch management SaaS by SULTANIX TECHNOLOGIES LTD.

## Development

- Node.js 22.12+ (the current setup uses Node 22) and npm
- `npm install` — install dependencies
- `npm run dev` — start the TanStack Start development server
- `npm test` — run the automated unit tests
- `npm run typecheck` — check TypeScript
- `npm run build` — create a production build
- `npm run db:generate` — generate a Drizzle SQL migration from the typed schema (does not connect to a database)
- `npm run db:verify-cli` — verify the pinned npm Drizzle CLI patch before migration
- `npm run db:migrate` — apply migrations using the separate `MIGRATION_DATABASE_URL` (never a runtime URL); CLI verification runs first

## Product foundation

The application uses React, TypeScript, TanStack Start, Tailwind CSS v4, and a modular monolith layout. Business areas are registered independently under `src/modules/`; the initial navigation includes business management alongside Sales, Inventory, Customers, Finance, Purchasing, Employees, Reports, and Settings. The dashboard is populated with clearly labelled synthetic sample figures in NGN (`en-NG` formatting), which are not filtered by the selected business or branch.

Business and branch onboarding, editing, activation, and switching are available in a **local demo workspace**. Multiple sample businesses and their branches are stored in browser `localStorage`; branch choices and branch-management operations are constrained to the selected business in the client-side model. This is not a real account, authenticated session, or server-backed tenant API. No real business records are created. The separate server-side PostgreSQL foundation uses migrations, composite tenant-aware foreign keys, short-lived signed tenant capabilities, per-operation row-level security, and forced RLS. Tests apply migrations to embedded PGlite with synthetic fixtures; no external database is configured. No authentication provider is selected or connected. See `src/server/README.md` for the security boundary and remaining production verification gates.

The layout is responsive, includes a web app manifest, and uses Sora-style display typography with Inter UI typography. The appearance control supports light and dark themes and stores the preference locally in the browser. The initial document baseline is English/LTR. Arabic/RTL direction mapping is prepared in `src/i18n/`, but translation, a locale switch, a service worker, and offline support are not implemented.

## Deliberately not connected

Business and branch controls operate only on local synthetic demo state; refreshing in the same browser retains those demo changes when local storage is available. They do not authenticate a user, call a server, or connect to PostgreSQL. Dashboard figures and order/product details are illustrative synthetic examples. Sales, Inventory, and the other business module routes explain that operational workflows are not active. There is no customer data, business-management API, PostgreSQL connection, authentication provider, payment integration, or production service configured. Server-side contracts and implementation notes live in `src/server/` for future, separately approved work.
