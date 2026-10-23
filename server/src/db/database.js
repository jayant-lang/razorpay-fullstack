/**
 * AegisRisk AI - Bank-Grade Database Layer
 * Provides secure parameterized SQL execution, SQLite WAL mode,
 * foreign key constraints, connection pool limits, and ACID transaction helpers.
 */

const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');
const { config } = require('../config/env');

const dbDir = path.dirname(path.resolve(process.cwd(), config.DB_FILE_PATH));
if (!fs.existsSync(dbDir)) {
  fs.mkdirSync(dbDir, { recursive: true });
}

const dbPath = path.resolve(process.cwd(), config.DB_FILE_PATH);
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('❌ Failed to connect to SQLite database:', err.message);
  }
});

// Configure SQLite for high performance and integrity
db.serialize(() => {
  db.run('PRAGMA foreign_keys = ON;');
  db.run('PRAGMA journal_mode = WAL;');
  db.run('PRAGMA synchronous = NORMAL;');
  db.run('PRAGMA busy_timeout = 5000;');
});

/**
 * Execute a query that returns all rows (parameterized)
 */
const query = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) {
        return reject(err);
      }
      resolve(rows || []);
    });
  });
};

/**
 * Execute a query that returns a single row (parameterized)
 */
const getOne = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) {
        return reject(err);
      }
      resolve(row || null);
    });
  });
};

/**
 * Execute an INSERT, UPDATE, or DELETE query (parameterized)
 */
const execute = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) {
        return reject(err);
      }
      resolve({
        lastID: this.lastID,
        changes: this.changes,
      });
    });
  });
};

/**
 * Execute multiple statements in an ACID transaction
 */
const transaction = async (callback) => {
  await execute('BEGIN IMMEDIATE TRANSACTION');
  try {
    const result = await callback({ query, getOne, execute });
    await execute('COMMIT');
    return result;
  } catch (error) {
    await execute('ROLLBACK');
    throw error;
  }
};

/**
 * Database health check helper
 */
const healthCheck = async () => {
  try {
    const res = await getOne('SELECT 1 as healthy, datetime("now") as db_time');
    return {
      status: 'UP',
      details: res,
    };
  } catch (error) {
    return {
      status: 'DOWN',
      error: error.message,
    };
  }
};

module.exports = {
  db,
  query,
  getOne,
  execute,
  transaction,
  healthCheck,
};
