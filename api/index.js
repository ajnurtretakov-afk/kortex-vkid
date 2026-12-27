const core = require('../index.js');

async function readRawBody(req) {
  if (req.body !== undefined && req.body !== null) {
    return typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
  }
  return await new Promise((resolve) => {
    let data = '';
    req.on('data', chunk => { data += chunk; });
    req.on('end', () => resolve(data));
    req.on('error', () => resolve(''));
  });
}

module.exports = async (req, res) => {
  const body = (req.method === 'POST') ? await readRawBody(req) : '';
  const event = {
    httpMethod: req.method,
    headers: req.headers,
    body,
    isBase64Encoded: false
  };
  const result = await core.handler(event);
  res.statusCode = result.statusCode || 200;
  if (result.headers) {
    for (const [k, v] of Object.entries(result.headers)) {
      res.setHeader(k, v);
    }
  }
  res.end(result.body || '');
}; const http = require('http');
http.createServer((req, res) => module.exports(req, res)).listen(process.env.PORT || 3000);
