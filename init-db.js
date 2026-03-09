import fs from 'fs';
import path from 'path';
import Database from 'better-sqlite3';

const dbPath = process.env.DB_PATH || './data/movies.db';
const dataDir = path.dirname(dbPath);

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const db = new Database(dbPath);

db.exec(`
  CREATE TABLE IF NOT EXISTS movies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    genre TEXT NOT NULL,
    rating REAL NOT NULL
  )
`);

const count = db.prepare('SELECT COUNT(*) AS count FROM movies').get();

if (count.count === 0) {
  const insert = db.prepare('INSERT INTO movies (title, genre, rating) VALUES (?, ?, ?)');
  const movies = [
    ['The Matrix', 'Sci-Fi', 8.7],
    ['Inception', 'Sci-Fi', 8.8],
    ['The Godfather', 'Crime', 9.2],
    ['Interstellar', 'Sci-Fi', 8.6],
    ['Top Gun: Maverick', 'Action', 8.2],
    ['Casablanca', 'Drama', 8.5]
  ];

  const insertMany = db.transaction((rows) => {
    for (const row of rows) {
      insert.run(...row);
    }
  });

  insertMany(movies);
  console.log('Database initialized.');
} else {
  console.log('Database already initialized.');
}

db.close();