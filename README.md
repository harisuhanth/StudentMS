# StudentMS

StudentMS is a student marketplace prototype using Node.js, Express and PostgreSQL.

## Requirements
- Node.js 20 or newer
- PostgreSQL database

## Run locally
1. Install Node.js.
2. Open a terminal in this folder.
3. Run `npm install`.
4. Copy `.env.example` to `.env` and set `DATABASE_URL` if you have a local database.
5. Run `npm start`.
6. Open `http://localhost:3000`.

The site can start without a database while the interface is being developed.
The `/api/health` endpoint reports whether PostgreSQL is configured and reachable.

## Deployment
The project is designed for a Node web service on Render and a Render PostgreSQL database.
Set `DATABASE_URL` in the Render service's environment variables. Do not put secrets in source code.

## Important
This starter does not yet implement student registration, credit balances, checkout or messaging.
Those features will be added in stages with server-side validation and secure password hashing.
Obtain appropriate school/adult approval before using real student information.
