/**
 * init_db.js
 * Run this script once to initialize the PostgreSQL database schema and seed data.
 * Usage: node init_db.js
 *
 * Make sure PostgreSQL is running and .env has the correct credentials.
 * Create the database in pgAdmin first: CREATE DATABASE sdlc_maturity;
 */

import 'dotenv/config';
import pg from 'pg';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const { Client } = pg;

async function main() {
  const connectionUri = process.env.DATABASE_URL;
  let client;

  try {
    if (connectionUri) {
      console.log(`\n🚀 Connecting to PostgreSQL using connection URI...`);
      client = new Client({ connectionString: connectionUri });
    } else {
      const config = {
        host: process.env.PGHOST || 'localhost',
        port: parseInt(process.env.PGPORT || '5432'),
        user: process.env.PGUSER || 'postgres',
        password: process.env.PGPASSWORD || 'root',
        database: process.env.PGDATABASE || 'sdlc_maturity',
      };
      console.log(`\n🚀 Connecting to PostgreSQL at ${config.host}:${config.port} as '${config.user}' (db: ${config.database})...`);
      client = new Client(config);
    }

    await client.connect();
    console.log('✅ Connected successfully!\n');
  } catch (err) {
    console.error('❌ Failed to connect to PostgreSQL:', err.message);
    console.error('\n💡 Make sure you have:');
    console.error('   1. PostgreSQL running (check pgAdmin)');
    console.error('   2. Created the database: CREATE DATABASE sdlc_maturity;');
    console.error('   3. Correct credentials in backend/.env');
    process.exit(1);
  }

  const schemaPath = path.join(__dirname, 'pg_schema.sql');
  if (!fs.existsSync(schemaPath)) {
    console.error('❌ pg_schema.sql not found!');
    process.exit(1);
  }

  const schema = fs.readFileSync(schemaPath, 'utf8');

  console.log('📋 Running schema and seed SQL...');
  try {
    await client.query(schema);
    console.log('✅ Schema created and data seeded successfully!\n');
  } catch (err) {
    console.error('❌ Error running schema:', err.message);
    await client.end();
    process.exit(1);
  }

  // Verify tables
  const tablesResult = await client.query(`
    SELECT table_name FROM information_schema.tables
    WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
    ORDER BY table_name
  `);
  console.log(`📊 Tables in database:`);
  tablesResult.rows.forEach(row => {
    console.log(`   ✓ ${row.table_name}`);
  });

  // Count questions
  const countResult = await client.query('SELECT COUNT(*) as count FROM questions');
  console.log(`\n📝 Questions seeded: ${countResult.rows[0].count}`);

  // Verify admin user
  const adminResult = await client.query("SELECT id, email, role FROM users WHERE email = 'admin@sdlc.com'");
  if (adminResult.rows.length > 0) {
    const admin = adminResult.rows[0];
    console.log(`👤 Admin user: ${admin.email} (role: ${admin.role})`);
  }

  // Check settings
  const settingsResult = await client.query('SELECT active_ai_provider, ollama_model FROM settings WHERE id = 1');
  if (settingsResult.rows.length > 0) {
    const settings = settingsResult.rows[0];
    console.log(`⚙️  Default AI Provider: ${settings.active_ai_provider} (model: ${settings.ollama_model})`);
  }

  await client.end();
  console.log('\n🎉 Database initialization complete!');
  console.log('   You can now run: npm start (or npm run dev)');
  console.log('   Default login: admin@sdlc.com / admin123\n');
}

main().catch(err => {
  console.error('Unexpected error:', err);
  process.exit(1);
});
