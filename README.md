# StudentMS

StudentMS is a student marketplace prototype using Node.js, Express and Render PostgreSQL.

## Render settings
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Root directory: blank

## Required environment variables
Set these in the Render web service Environment page:
- `DATABASE_URL`: Render PostgreSQL **Internal Database URL**
- `JWT_SECRET`: a long, random secret (at least 32 random characters)
- `OWNER_SETUP_SECRET`: a different long, random one-time setup secret
- `NODE_ENV`: `production`

Never commit secrets to GitHub or share them in chat.

## Owner setup
After deploying and setting the environment variables, open the browser developer console on your StudentMS site and run a POST request to `/api/setup-owner` using the Owner setup secret and your chosen account details. Example request body:

{
  "setupSecret": "YOUR_OWNER_SETUP_SECRET",
  "username": "your_owner_username",
  "displayName": "Owner",
  "password": "a-long-unique-password",
  "recoveryKey": "a-different-long-recovery-key"
}

Use the Network tab or a REST client to send it as JSON. Do not share the credentials. The endpoint works only once. Keep the recovery key private.

## Important
This is a functional early-stage marketplace prototype, not a school-approved production platform. Before inviting students or storing real student information, get school/adult approval and arrange a security review. Test with fictional accounts first.

The current version includes registration/approval, login, Owner setup, shops, product listings, credit balances/transfers, transactional checkout, purchase/credit history, announcements, leaderboards, notifications and basic staff actions. Features such as full private messaging, stock request workflow, complete review moderation, appeals, and granular admin-permission management still require implementation and testing before launch.
