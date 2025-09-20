// server/index.js
// Minimal production-minded server for Secure Chat (Option A).
// - Stores user id/name and publicKey in memory (swap to DB for production).
// - Routes ciphertext-only messages via Socket.IO and supports offline queue.
// - Never stores or logs plaintext messages.

const express = require('express');
const http = require('http');
const cors = require('cors');
const { Server } = require('socket.io');

const app = express();
app.use(express.json());
app.use(cors());

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

// In-memory stores (demo). Replace with database for production.
const users = {};        // id -> { id, name, publicKey (base64), socketId, lastSeen }
const offlineQueue = {}; // id -> [ payload, ... ]

// POST /register
// body: { id, name, publicKey }  (publicKey = base64)
app.post('/register', (req, res) => {
  const { id, name, publicKey } = req.body;
  if (!id || !publicKey) return res.status(400).send({ error: 'missing id or publicKey' });

  users[id] = users[id] || {};
  users[id].id = id;
  users[id].name = name || users[id].name || '';
  users[id].publicKey = publicKey;
  users[id].socketId = users[id].socketId || null;
  users[id].lastSeen = new Date().toISOString();

  console.log(`Registered user: ${id} (name=${users[id].name || '-'})`);
  return res.send({ ok: true });
});

// GET /pubkey/:id  -> return public key (base64) for given id
app.get('/pubkey/:id', (req, res) => {
  const id = req.params.id;
  const u = users[id];
  if (!u || !u.publicKey) return res.status(404).send({ error: 'no such user or publicKey' });

  return res.send({
    id: u.id,
    name: u.name || '',
    publicKey: u.publicKey
  });
});

// GET /search?q=term  -> simple substring search on id or name
app.get('/search', (req, res) => {
  const q = (req.query.q || '').toLowerCase();
  if (!q) return res.send({ results: [] });
  const results = Object.values(users)
    .filter(u => (u.id && u.id.toLowerCase().includes(q)) || (u.name && u.name.toLowerCase().includes(q)))
    .map(u => ({ id: u.id, name: u.name || '' }));
  return res.send({ results });
});

// Socket.IO: identify, send, offline delivery
io.on('connection', socket => {
  console.log('socket connected', socket.id);

  // identify: map user id -> socket.id
  // payload: { id }
  socket.on('identify', (payload) => {
    if (!payload || !payload.id) return;
    const id = payload.id;
    users[id] = users[id] || {};
    users[id].socketId = socket.id;
    users[id].lastSeen = new Date().toISOString();
    console.log(`identify: ${id} -> socket ${socket.id}`);

    // deliver queued messages if any
    const q = offlineQueue[id] || [];
    if (q.length) {
      console.log(`Delivering ${q.length} queued items to ${id}`);
      q.forEach(msg => io.to(socket.id).emit('message', msg));
      offlineQueue[id] = [];
    }
  });

  // send: route ciphertext
  // payload: { to, from, ciphertext, nonce, ephemeralPub, senderPub, timestamp }
  socket.on('send', (payload) => {
    if (!payload || !payload.to) return;
    const dest = users[payload.to];
    if (dest && dest.socketId) {
      io.to(dest.socketId).emit('message', payload);
      console.log(`Relayed ciphertext from ${payload.from} -> ${payload.to}`);
    } else {
      // queue for offline delivery
      offlineQueue[payload.to] = offlineQueue[payload.to] || [];
      offlineQueue[payload.to].push(payload);
      console.log(`Queued ciphertext from ${payload.from} -> ${payload.to}`);
    }
  });

  socket.on('disconnect', () => {
    // clear socketId for disconnected user if found
    Object.entries(users).forEach(([id, info]) => {
      if (info.socketId === socket.id) {
        users[id].socketId = null;
        users[id].lastSeen = new Date().toISOString();
      }
    });
  });
});

const PORT = process.env.PORT || 4000;
server.listen(PORT, () => console.log(`Server listening on ${PORT}`));
