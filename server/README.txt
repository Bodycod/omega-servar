Omega Sales Sync Server - Version 3
===================================

Run locally:
  set OMEGA_KEY=replace-this-with-a-long-random-secret
  set OMEGA_DATA_DIR=C:\OmegaSalesData
  node server.js

The server listens on PORT (8080 by default). The data folder is created
automatically. For cloud use, provide a persistent disk through OMEGA_DATA_DIR
and terminate TLS at the hosting provider so clients use HTTPS.

Storage layout:
  admin.json
  users/<username>-<user-id>.json
  sessions.json

Each sales account has its own JSON file. GET /api/data reads the admin document
and all sales files to build the merged application database. PUT /api/data is
role-aware: sales users can write only their own order data; the manager can
write team settings and order decisions. Server-side stock movements are
applied atomically. Manager decisions and employee account changes carry update stamps so stale client snapshots do not roll back newer values.

Environment variables:
  PORT            HTTP port (default 8080)
  OMEGA_KEY       Shared deployment secret; required in production and must be
                  at least 24 characters.
  OMEGA_DATA_DIR  Persistent storage directory (default: ./storage)
  DATA_FILE       Optional legacy V2 data.json path for one-time migration. Without it, the server checks ./data.json, then OMEGA_DATA_DIR/data.json.

Default initial accounts:
  manager / 1234
  ahmed / 1234
  mona / 1234
  karim / 1234

Change all default passwords after first use and back up OMEGA_DATA_DIR.

Run one active server process. This JSON-file storage does not provide cross-process locking for multiple server replicas.
