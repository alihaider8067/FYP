
import dotenv from "dotenv";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load production.env from project root
dotenv.config({
  path: path.resolve(__dirname, "../production.env")
});

console.log("Production environment loaded");

// Start Express server after loading environment variables
await import("./server.js");
