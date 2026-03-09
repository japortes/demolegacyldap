
# Legacy LDAP Web Demo

A simple legacy-style web application demo that authenticates users against Active Directory over LDAPS and displays a protected movie catalog from a backend database.

This sample is designed to simulate a classic multi-tier enterprise application:

- Presentation tier: server-rendered web UI
- Application tier: Node.js / Express
- Identity tier: LDAP / LDAPS to Active Directory
- Data tier: SQLite database

## Features

- Legacy-style login form with username and password
- LDAPS authentication to Active Directory
- LDAP group membership authorization
- Protected authenticated session with cookie
- Movie list and ratings loaded from database
- Docker packaging for Ubuntu deployment

## Architecture

```text
[Browser]
   -> HTTP/HTTPS -> [Node.js / Express Web App]
                       -> LDAPS 636 -> [Active Directory]
                       -> SQLite DB -> [movies.db]