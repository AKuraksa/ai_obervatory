const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

// Only prepare may claim an empty slot. Never adopt an existing browser profile.
module.exports = function checkProfile(dir, id, prepare) {
  assert(/^[a-p]{32}$/.test(id));
  for (const folder of [path.dirname(dir), dir]) {
    if (prepare && !fs.lstatSync(folder, {throwIfNoEntry:false})) fs.mkdirSync(folder);
    assert(fs.lstatSync(folder).isDirectory(), 'Expected a real profile directory');
  }
  const marker = path.join(dir, 'lab-owner');
  if (prepare && fs.readdirSync(dir).length === 0) {
    fs.writeFileSync(marker, id, {flag:'wx', mode:0o600});
  }
  const file = fs.lstatSync(marker, {throwIfNoEntry:false});
  assert(file?.isFile() && file.nlink === 1 && file.size === 32, 'Missing or invalid lab-owner');
  assert(fs.readFileSync(marker, 'utf8') === id, 'Wrong lab-owner');
};
