# CyberGuard Backend API

Node.js + Express + SQLite backend for the CyberGuard cybersecurity training platform.

## Setup

```bash
npm install
node server.js
```

## API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | /api/register | None | Create account |
| POST | /api/login | None | Login, returns JWT |
| GET | /api/me | JWT | Get own profile |
| POST | /api/results | JWT | Save session results |
| GET | /api/results/history | JWT | Get session history |
| GET | /api/shared/:token | None | Get shared result |
| GET | /api/leaderboard | None | Top 10 scores |
| GET | /api/health | None | Health check |

## Deployment (Railway)

1. Push this folder to a GitHub repository
2. Connect repository to Railway
3. Set JWT_SECRET environment variable in Railway dashboard
4. Deploy — Railway auto-detects Node.js and runs npm start
