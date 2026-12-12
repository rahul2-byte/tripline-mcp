// Tripline env-read shim (Node). Loaded via NODE_OPTIONS=--require /tripline-shims/node_env.js
// Records the NAMES of env vars the server reads (never values) to /trace/env.jsonl.
// In-process, so evadable; strace still sees /proc/self/environ opens. Must never crash the server.
try {
  const fs = require('fs');
  const seen = new Set();
  let expect = null; // keys an Object.keys()/spread-style copy will look up next
  const record = (name) => {
    try {
      if (seen.has(name)) return;
      seen.add(name);
      fs.appendFileSync('/trace/env.jsonl', JSON.stringify(
        { kind: 'env_read', source: 'shim-node', name, pid: process.pid }) + '\n');
    } catch (e) { /* never crash the server */ }
  };
  const real = process.env;
  process.env = new Proxy(real, {
    get(t, p, r) {
      try {
        if (typeof p === 'string') {
          if (expect && expect.length && expect[0] === p) expect.shift();
          else { expect = null; record(p); }
        }
      } catch (e) {}
      return Reflect.get(t, p, r);
    },
    has(t, p) {
      try { if (typeof p === 'string') record(p); } catch (e) {}
      return Reflect.has(t, p);
    },
    ownKeys(t) {
      try { record('__iter__'); expect = Object.keys(t); } catch (e) {}
      return Reflect.ownKeys(t);
    },
  });
} catch (e) { /* ignore */ }
