import { MongoClient } from 'mongodb';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '..', '.env') });

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017';
const MONGO_DB_NAME = process.env.MONGO_DB_NAME || 'nextld';

let client = null;
let db = null;

export async function getDb() {
  if (db) return db;
  try {
    if (!client) {
      client = new MongoClient(MONGO_URI, { serverSelectionTimeoutMS: 3000 });
    }
    await client.connect();
    await client.db('admin').command({ ping: 1 });
    db = client.db(MONGO_DB_NAME);
    return db;
  } catch (err) {
    db = null;
    return null;
  }
}
