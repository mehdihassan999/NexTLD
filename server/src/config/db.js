const mongoose = require("mongoose");

async function connectMongo(uri, dbName) {
  mongoose.set("strictQuery", true);
  await mongoose.connect(uri, { dbName });
  return mongoose.connection;
}

module.exports = { connectMongo };
