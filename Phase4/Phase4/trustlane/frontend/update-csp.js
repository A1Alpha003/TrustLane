#!/usr/bin/env node
// Recomputes the SHA-256 hashes of the inline <style> and <script> blocks in frontend/index.html and
// writes them into its Content-Security-Policy meta tag. Run after ANY edit to either block:
//   node frontend/update-csp.js          (rewrite the hashes)
//   node frontend/update-csp.js --check  (exit 1 if the hashes are stale)
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const file = path.join(__dirname, 'index.html');
const html = fs.readFileSync(file, 'utf8');
const block = (tag) => {
  const m = new RegExp(`\\n<${tag}>([\\s\\S]*?)</${tag}>`).exec(html); // the real block starts a line
  if (!m) throw new Error(`no inline <${tag}> block found`);
  return "'sha256-" + crypto.createHash('sha256').update(m[1], 'utf8').digest('base64') + "'";
};
const script = block('script');
const style = block('style');
const next = html
  .replace(/script-src '[^']+'/, `script-src ${script}`)
  .replace(/style-src '[^']+'/, `style-src ${style}`);

if (process.argv.includes('--check')) {
  if (next !== html) { console.error('CSP hashes are stale: run node frontend/update-csp.js'); process.exit(1); }
  console.log('CSP hashes match:', script, style);
} else {
  fs.writeFileSync(file, next);
  console.log('script-src', script, '\nstyle-src ', style);
}
