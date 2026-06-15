const { GoogleGenerativeAI } = require("@google/generative-ai");
require('dotenv').config();

const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

async function listModels() {
  // list models is not natively in the simple JS SDK, we might need to use fetch
  const response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${process.env.GEMINI_API_KEY}`);
  const data = await response.json();
  data.models.forEach(m => console.log(m.name, m.supportedGenerationMethods));
}
listModels();
