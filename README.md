# SDLC AI Maturity Assessment - Backend API

This repository contains the backend Express.js server for the SDLC Maturity Assessment application. It provides the REST API endpoints, JWT-based authentication, and PostgreSQL database integration.

## Prerequisites

- **Node.js** v18+
- **PostgreSQL** 14+ (pgAdmin recommended)

## Setup and Installation

1. **Clone or Download the Repository**
   Ensure this is placed in its own directory.

2. **Install Dependencies**
   Run the following command in the root of the backend folder:
   ```bash
   npm install
   ```

3. **Configure Environment Variables**
   Create a `.env` file in the root of the backend directory and configure the database credentials and secrets:
   ```env
   PGHOST=localhost
   PGPORT=5432
   PGUSER=postgres
   PGPASSWORD=your_postgres_password
   PGDATABASE=sdlc_maturity
   JWT_SECRET=your_jwt_secret_key
   FRONTEND_URL=http://localhost:3000
   PORT=3001

   # AI Provider Keys
   GEMINI_API_KEY=your_gemini_api_key_here
   OPENAI_API_KEY=your_openai_api_key_here
   ```

4. **Initialize the PostgreSQL Database**
   First, ensure PostgreSQL is running and you have created a database (e.g., named `sdlc_maturity`):
   ```sql
   CREATE DATABASE sdlc_maturity;
   ```
   Then, run the database initialization script to create tables and seed the assessment questions:
   ```bash
   npm run db:init
   ```

5. **Start the API Server**
   Start the Express server:
   ```bash
   npm start
   ```
   The API server will run on [http://localhost:3001](http://localhost:3001).

## Project Structure

- `server.js` - Main entry point and Express API routing
- `db.js` - PostgreSQL connection and query layer
- `auth.js` - Authentication middleware and JWT helpers
- `init_db.js` - Script to run the SQL schema and seed data
- `pg_schema.sql` - PostgreSQL tables, triggers, and seed questions schema
- `.gitignore` - Standard Git ignore settings for Node.js
