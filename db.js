/**
 * backend/db.js
 * PostgreSQL database layer using pg with connection pooling.
 * All methods are async and return Promises.
 */

import 'dotenv/config';
import pg from 'pg';
const { Pool } = pg;

// ──────────────────────────────────────────────
// Connection Pool (singleton)
// ──────────────────────────────────────────────
function getPool() {
  if (!global.pgPool) {
    const connectionUri = process.env.DATABASE_URL;
    if (connectionUri) {
      global.pgPool = new Pool({
        connectionString: connectionUri,
        ssl: connectionUri.includes('localhost') || connectionUri.includes('127.0.0.1') ? false : { rejectUnauthorized: false }
      });
    } else {
      const isLocalhost = (process.env.PGHOST || 'localhost') === 'localhost' || (process.env.PGHOST || '').includes('127.0.0.1');
      global.pgPool = new Pool({
        host:     process.env.PGHOST     || 'localhost',
        port:     parseInt(process.env.PGPORT || '5432'),
        user:     process.env.PGUSER     || 'postgres',
        password: process.env.PGPASSWORD || 'root',
        database: process.env.PGDATABASE || 'sdlc_maturity',
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 2000,
        ssl: isLocalhost ? false : { rejectUnauthorized: false }
      });
    }
  }
  return global.pgPool;
}

// ──────────────────────────────────────────────
// Auto-migration: add columns added after initial schema
// ──────────────────────────────────────────────
let migrationDone = false;

async function columnExists(tableName, columnName) {
  const result = await query(
    `SELECT 1 FROM information_schema.columns
     WHERE table_name = $1 AND column_name = $2`,
    [tableName, columnName],
    true // skip migration check
  );
  return result.length > 0;
}

async function ensureSchema() {
  if (migrationDone) return;
  migrationDone = true;
  try {
    // Add name & gender to users if missing
    if (!(await columnExists('users', 'name'))) {
      console.log('🛠️ Migration: adding name/gender to users...');
      await query('ALTER TABLE users ADD COLUMN name VARCHAR(255) DEFAULT NULL', [], true);
      await query('ALTER TABLE users ADD COLUMN gender VARCHAR(20) DEFAULT NULL', [], true);
      console.log('✅ Migration complete.');
    }

    // Add overall_score to assessments if missing
    if (!(await columnExists('assessments', 'overall_score'))) {
      console.log('🛠️ Migration: adding overall_score to assessments...');
      await query('ALTER TABLE assessments ADD COLUMN overall_score INT DEFAULT 0', [], true);
      console.log('✅ Migration complete.');
    }

    // Add api_endpoints to settings if missing
    if (!(await columnExists('settings', 'api_endpoints'))) {
      console.log('🛠️ Migration: adding api_endpoints to settings...');
      await query('ALTER TABLE settings ADD COLUMN api_endpoints JSONB DEFAULT NULL', [], true);
      console.log('✅ Migration complete.');
    }
  } catch (err) {
    console.error('❌ Migration error:', err.message);
    migrationDone = false;
  }
}

// ──────────────────────────────────────────────
// Generic query helper
// ──────────────────────────────────────────────
async function query(sql, params = [], skipMigration = false) {
  const db = getPool();
  if (!migrationDone && !skipMigration) {
    await ensureSchema();
  }
  const result = await db.query(sql, params);
  return result.rows;
}

// Helper to get full result (for rowCount)
async function queryRaw(sql, params = []) {
  const db = getPool();
  if (!migrationDone) {
    await ensureSchema();
  }
  return db.query(sql, params);
}

// ──────────────────────────────────────────────
// USER METHODS
// ──────────────────────────────────────────────
export async function getUsers() {
  return query('SELECT id, email, role, name, gender, created_at FROM users');
}

export async function createUser(email, password) {
  const bcrypt = await import('bcryptjs');
  const existing = await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1)', [email]);
  if (existing.length > 0) throw new Error('User already exists');

  const salt = await bcrypt.default.genSalt(10);
  const hashedPassword = await bcrypt.default.hash(password, salt);
  const id = 'user_' + Math.random().toString(36).substr(2, 9);

  await query(
    'INSERT INTO users (id, email, password, role) VALUES ($1, $2, $3, $4)',
    [id, email.toLowerCase(), hashedPassword, 'user']
  );
  return { id, email: email.toLowerCase() };
}

export async function authenticateUser(email, password) {
  const bcrypt = await import('bcryptjs');
  const rows = await query('SELECT * FROM users WHERE LOWER(email) = LOWER($1)', [email]);
  if (rows.length === 0) return null;

  const user = rows[0];
  const valid = await bcrypt.default.compare(password, user.password);
  if (!valid) return null;

  return {
    id: user.id,
    email: user.email,
    role: user.role,
    name: user.name || '',
    gender: user.gender || ''
  };
}

export async function getUserById(id) {
  const rows = await query(
    'SELECT id, email, role, name, gender, created_at FROM users WHERE id = $1',
    [id]
  );
  return rows[0] || null;
}

export async function ensureAdminUser(passwordHash) {
  const rows = await query('SELECT id, email, role, name, gender FROM users WHERE email = $1', ['admin@sdlc.com']);
  if (rows.length === 0) {
    await query(
      'INSERT INTO users (id, email, password, role) VALUES ($1, $2, $3, $4)',
      ['admin_user', 'admin@sdlc.com', passwordHash, 'admin']
    );
    return { id: 'admin_user', email: 'admin@sdlc.com', role: 'admin', name: '', gender: '' };
  }
  return { id: rows[0].id, email: rows[0].email, role: rows[0].role, name: rows[0].name || '', gender: rows[0].gender || '' };
}

export async function updateUserProfile(userId, name, gender) {
  await query('UPDATE users SET name = $1, gender = $2 WHERE id = $3', [name, gender, userId]);
  return getUserById(userId);
}

// ──────────────────────────────────────────────
// ASSESSMENT METHODS
// ──────────────────────────────────────────────
export async function getAssessments(userId = null) {
  const rows = userId
    ? await query('SELECT * FROM assessments WHERE user_id = $1 ORDER BY created_at DESC', [userId])
    : await query('SELECT * FROM assessments ORDER BY created_at DESC');
  return rows.map(parseAssessmentRow);
}

export async function getAssessmentById(id) {
  const rows = await query('SELECT * FROM assessments WHERE id = $1', [id]);
  if (rows.length === 0) return null;
  return parseAssessmentRow(rows[0]);
}

export async function saveAssessment(assessmentData) {
  const id = assessmentData.id || 'asm_' + Math.random().toString(36).substr(2, 9);
  const existing = await query('SELECT id FROM assessments WHERE id = $1', [id]);

  const answers      = JSON.stringify(assessmentData.answers  || {});
  const scores       = JSON.stringify(assessmentData.scores   || {});
  const feedback     = JSON.stringify(assessmentData.feedback || null);
  const overallScore = parseInt(assessmentData.overallScore   || 0);

  if (existing.length > 0) {
    await query(
      `UPDATE assessments
       SET user_id=$1, user_email=$2, project_name=$3, answers=$4, scores=$5, overall_score=$6,
           remarks=$7, remarks_provider=$8, feedback=$9, updated_at=NOW()
       WHERE id=$10`,
      [
        assessmentData.userId || assessmentData.user_id,
        assessmentData.userEmail || assessmentData.user_email || '',
        assessmentData.projectName || assessmentData.project_name || '',
        answers, scores, overallScore,
        assessmentData.remarks || null,
        assessmentData.remarksProvider || assessmentData.remarks_provider || null,
        feedback, id
      ]
    );
  } else {
    await query(
      `INSERT INTO assessments
       (id, user_id, user_email, project_name, answers, scores, overall_score,
        remarks, remarks_provider, feedback)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        id,
        assessmentData.userId || assessmentData.user_id,
        assessmentData.userEmail || assessmentData.user_email || '',
        assessmentData.projectName || assessmentData.project_name || '',
        answers, scores, overallScore,
        assessmentData.remarks || null,
        assessmentData.remarksProvider || assessmentData.remarks_provider || null,
        feedback
      ]
    );
  }
  return getAssessmentById(id);
}

function parseAssessmentRow(row) {
  const scores = typeof row.scores === 'string' ? JSON.parse(row.scores) : (row.scores || {});
  let overallScore = row.overall_score != null ? parseInt(row.overall_score) : null;
  if (overallScore == null) {
    const vals = Object.values(scores);
    const avg  = vals.length > 0 ? vals.reduce((a, b) => a + b, 0) / vals.length : 0;
    overallScore = Math.round((avg / 5) * 100);
  }
  return {
    id:              row.id,
    userId:          row.user_id,
    userEmail:       row.user_email,
    projectName:     row.project_name,
    answers:         typeof row.answers  === 'string' ? JSON.parse(row.answers)  : (row.answers  || {}),
    scores,
    overallScore,
    remarks:         row.remarks,
    remarksProvider: row.remarks_provider,
    feedback:        typeof row.feedback === 'string' ? JSON.parse(row.feedback) : (row.feedback || null),
    createdAt:       row.created_at,
    updatedAt:       row.updated_at
  };
}

// ──────────────────────────────────────────────
// FEEDBACK METHODS
// ──────────────────────────────────────────────
export async function getFeedback() {
  return query('SELECT * FROM feedback ORDER BY created_at DESC');
}

export async function saveFeedback(feedbackData) {
  const id = 'fb_' + Math.random().toString(36).substr(2, 9);
  await query(
    'INSERT INTO feedback (id, assessment_id, user_id, user_email, rating, comments) VALUES ($1, $2, $3, $4, $5, $6)',
    [id, feedbackData.assessmentId, feedbackData.userId, feedbackData.userEmail || '',
     feedbackData.rating, feedbackData.comments || '']
  );
  return {
    id,
    assessmentId:  feedbackData.assessmentId,
    userId:        feedbackData.userId,
    userEmail:     feedbackData.userEmail,
    rating:        feedbackData.rating,
    comments:      feedbackData.comments,
    createdAt:     new Date().toISOString()
  };
}

// ──────────────────────────────────────────────
// QUESTION METHODS
// ──────────────────────────────────────────────
export async function getQuestions() {
  const rows = await query('SELECT * FROM questions ORDER BY id ASC');
  return rows.map(row => ({
    id:           row.id,
    area:         row.area,
    subArea:      row.sub_area,
    practice:     row.practice,
    type:         row.type,
    questionText: row.question_text
  }));
}

export async function saveQuestion(questionData) {
  if (questionData.id) {
    const existing = await query('SELECT id FROM questions WHERE id = $1', [questionData.id]);
    if (existing.length > 0) {
      await query(
        'UPDATE questions SET area=$1, sub_area=$2, practice=$3, type=$4, question_text=$5 WHERE id=$6',
        [questionData.area, questionData.subArea, questionData.practice,
         questionData.type || 'extent', questionData.questionText, questionData.id]
      );
      return true;
    }
  } else {
    // Check duplicate
    const duplicate = await query(
      'SELECT id FROM questions WHERE area = $1 AND sub_area = $2 AND practice = $3',
      [questionData.area, questionData.subArea, questionData.practice]
    );
    if (duplicate.length > 0) {
      const err = new Error('Duplicate entry for unique practice');
      err.code = '23505'; // PostgreSQL unique violation code
      throw err;
    }
  }
  await query(
    'INSERT INTO questions (area, sub_area, practice, type, question_text) VALUES ($1, $2, $3, $4, $5)',
    [questionData.area, questionData.subArea, questionData.practice,
     questionData.type || 'extent', questionData.questionText]
  );
  return true;
}

export async function deleteQuestion(id) {
  const result = await queryRaw('DELETE FROM questions WHERE id = $1', [parseInt(id)]);
  return result.rowCount > 0;
}

// ──────────────────────────────────────────────
// SETTINGS METHODS
// ──────────────────────────────────────────────
export async function getSettings() {
  const rows = await query('SELECT * FROM settings WHERE id = 1');
  if (rows.length === 0) {
    return {
      activeAIProvider: process.env.OLLAMA_MODEL ? 'ollama' : 'expert',
      apiKeys: { openai: '', gemini: '', claude: '' },
      ollamaUrl:   process.env.OLLAMA_URL   || 'http://localhost:11434',
      ollamaModel: process.env.OLLAMA_MODEL || 'llama3',
      apiEndpoints: { openai: '', gemini: '', claude: '', ollama: '' }
    };
  }
  const row = rows[0];
  const apiKeys = typeof row.api_keys === 'string' ? JSON.parse(row.api_keys) : (row.api_keys || {});
  const apiEndpoints = typeof row.api_endpoints === 'string' ? JSON.parse(row.api_endpoints) : (row.api_endpoints || { openai: '', gemini: '', claude: '', ollama: '' });
  return {
    activeAIProvider: row.active_ai_provider,
    apiKeys,
    ollamaUrl:   row.ollama_url   || process.env.OLLAMA_URL   || 'http://localhost:11434',
    ollamaModel: row.ollama_model || process.env.OLLAMA_MODEL || 'llama3',
    apiEndpoints
  };
}

export async function updateSettings(settingsData) {
  const current = await getSettings();
  const merged  = { ...current, ...settingsData };
  const apiKeys = JSON.stringify(merged.apiKeys || { openai: '', gemini: '', claude: '' });
  const apiEndpoints = JSON.stringify(merged.apiEndpoints || { openai: '', gemini: '', claude: '', ollama: '' });

  await query(
    `INSERT INTO settings (id, active_ai_provider, api_keys, ollama_url, ollama_model, api_endpoints)
     VALUES (1, $1, $2, $3, $4, $5)
     ON CONFLICT (id) DO UPDATE SET
       active_ai_provider = EXCLUDED.active_ai_provider,
       api_keys           = EXCLUDED.api_keys,
       ollama_url         = EXCLUDED.ollama_url,
       ollama_model       = EXCLUDED.ollama_model,
       api_endpoints      = EXCLUDED.api_endpoints`,
    [merged.activeAIProvider || 'ollama', apiKeys,
     merged.ollamaUrl || 'http://localhost:11434', merged.ollamaModel || 'llama3',
     apiEndpoints]
  );
  return getSettings();
}

export async function updateAssessmentRemarks(id, remarks, provider) {
  await query(
    'UPDATE assessments SET remarks = $1, remarks_provider = $2 WHERE id = $3',
    [remarks, provider || 'AI', id]
  );
  return getAssessmentById(id);
}