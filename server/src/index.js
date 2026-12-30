const path = require("path");
require("dotenv").config({ path: path.resolve(__dirname, "..", "..", ".env") });

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const { connectMongo } = require("./config/db");
const apiRoutes = require("./routes/api");

const app = express();
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || "mongodb://127.0.0.1:27017";
const MONGO_DB_NAME = process.env.MONGO_DB_NAME || "nextld";

app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || "http://localhost:5173", credentials: true }));
app.use(express.json({ limit: "1mb" }));
app.use("/api", rateLimit({ windowMs: 60 * 1000, max: 120 }));

app.use("/api", apiRoutes);

// Serve built React SPA in production if client/dist exists
const clientDist = path.resolve(__dirname, "..", "..", "client", "dist");
app.use(express.static(clientDist));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

connectMongo(MONGO_URI, MONGO_DB_NAME)
  .then(() => {
    console.log(`Connected to MongoDB (${MONGO_DB_NAME})`);
    app.listen(PORT, "127.0.0.1", () => {
      console.log(`NexTLD Express API listening on http://127.0.0.1:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("MongoDB connection error:", err.message);
    process.exit(1);
  });
