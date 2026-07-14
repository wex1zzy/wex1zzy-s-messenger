require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const http = require('http');
const { Server } = require('socket.io');

const db = require('./lib/db');
const { signToken, verifyToken, authMiddleware } = require('./lib/auth');

const PORT = process.env.PORT || 3000;
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';

const app = express();
app.use(cors({ origin: CORS_ORIGIN }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: CORS_ORIGIN } });

/* ============================================================
   REST API
   ============================================================ */

// --- Регистрация ---
app.post('/api/register', (req, res) => {
  const { nick, password } = req.body || {};
  if (!nick || !password) {
    return res.status(400).json({ error: 'Укажите ник и пароль' });
  }
  if (!/^[a-zA-Z0-9_.]{3,20}$/.test(nick)) {
    return res.status(400).json({ error: 'Ник: 3-20 символов, латиница/цифры/_/.' });
  }
  if (password.length < 4) {
    return res.status(400).json({ error: 'Пароль должен быть от 4 символов' });
  }

  const state = db.load();
  if (db.getUserByNick(state, nick)) {
    return res.status(409).json({ error: 'Такой ник уже занят' });
  }

  const passwordHash = bcrypt.hashSync(password, 10);
  const user = db.createUser(state, { nick, passwordHash });
  db.save(state);

  const token = signToken(user);
  res.json({ token, user: db.publicUser(user) });
});

// --- Вход ---
app.post('/api/login', (req, res) => {
  const { nick, password } = req.body || {};
  if (!nick || !password) {
    return res.status(400).json({ error: 'Укажите ник и пароль' });
  }
  const state = db.load();
  const user = db.getUserByNick(state, nick);
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Неверный ник или пароль' });
  }
  const token = signToken(user);
  res.json({ token, user: db.publicUser(user) });
});

// --- Текущий пользователь ---
app.get('/api/me', authMiddleware, (req, res) => {
  const state = db.load();
  const user = db.getUserById(state, req.userId);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  res.json({ user: db.publicUser(user) });
});

// --- Обновить профиль (ник/цвет) ---
app.patch('/api/me', authMiddleware, (req, res) => {
  const { nick, color } = req.body || {};
  const state = db.load();
  const user = db.getUserById(state, req.userId);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });

  if (nick && nick !== user.nick) {
    if (!/^[a-zA-Z0-9_.]{3,20}$/.test(nick)) {
      return res.status(400).json({ error: 'Ник: 3-20 символов, латиница/цифры/_/.' });
    }
    if (db.getUserByNick(state, nick)) {
      return res.status(409).json({ error: 'Такой ник уже занят' });
    }
    user.nick = nick;
  }
  if (color) user.color = color;
  db.save(state);

  io.emit('user_updated', db.publicUser(user));
  res.json({ user: db.publicUser(user) });
});

// --- Roblox: привязать / отвязать / статус ---
app.post('/api/roblox/link', authMiddleware, (req, res) => {
  const { robloxName } = req.body || {};
  if (!robloxName) return res.status(400).json({ error: 'Укажите имя аккаунта Roblox' });
  const state = db.load();
  const user = db.getUserById(state, req.userId);
  user.roblox = { linked: true, name: robloxName, status: user.roblox?.status || null };
  db.save(state);
  io.emit('user_updated', db.publicUser(user));
  res.json({ user: db.publicUser(user) });
});

app.post('/api/roblox/unlink', authMiddleware, (req, res) => {
  const state = db.load();
  const user = db.getUserById(state, req.userId);
  user.roblox = { linked: false, name: null, status: null };
  db.save(state);
  io.emit('user_updated', db.publicUser(user));
  res.json({ user: db.publicUser(user) });
});

app.post('/api/roblox/status', authMiddleware, (req, res) => {
  const { status } = req.body || {};
  const state = db.load();
  const user = db.getUserById(state, req.userId);
  if (!user.roblox) user.roblox = { linked: false, name: null, status: null };
  user.roblox.status = status || null;
  db.save(state);
  io.emit('user_updated', db.publicUser(user));
  res.json({ user: db.publicUser(user) });
});

// --- Список всех пользователей (для списка участников и ЛС) ---
app.get('/api/users', authMiddleware, (req, res) => {
  const state = db.load();
  const list = state.users.map(db.publicUser);
  const online = new Set(onlineUserIds());
  res.json({ users: list.map(u => ({ ...u, online: online.has(u.id) })) });
});

// --- Группы и каналы ---
app.get('/api/groups', authMiddleware, (req, res) => {
  const state = db.load();
  res.json({ groups: state.groups });
});

app.post('/api/groups', authMiddleware, (req, res) => {
  const { name } = req.body || {};
  if (!name || name.trim().length < 2) return res.status(400).json({ error: 'Слишком короткое название' });
  const state = db.load();
  const group = db.createGroup(state, { name: name.trim(), ownerId: req.userId });
  db.save(state);
  io.emit('group_created', group);
  res.json({ group });
});

app.post('/api/groups/:groupId/channels', authMiddleware, (req, res) => {
  const { name } = req.body || {};
  if (!name || name.trim().length < 1) return res.status(400).json({ error: 'Укажите название канала' });
  const state = db.load();
  const channel = db.createChannel(state, req.params.groupId, name.trim().toLowerCase());
  if (!channel) return res.status(404).json({ error: 'Группа не найдена' });
  db.save(state);
  io.emit('channel_created', { groupId: req.params.groupId, channel });
  res.json({ channel });
});

// --- История сообщений канала ---
app.get('/api/channels/:channelId/messages', authMiddleware, (req, res) => {
  const state = db.load();
  const msgs = db.getMessages(state, req.params.channelId, 150);
  res.json({ messages: msgs.map(m => enrichMessage(state, m)) });
});

// --- ЛС: получить/создать DM-канал с пользователем и его историю ---
app.get('/api/dm/:userId', authMiddleware, (req, res) => {
  const state = db.load();
  const other = db.getUserById(state, req.params.userId);
  if (!other) return res.status(404).json({ error: 'Пользователь не найден' });
  const channelId = db.ensureDM(state, req.userId, other.id);
  db.save(state);
  const msgs = db.getMessages(state, channelId, 150);
  res.json({ channelId, messages: msgs.map(m => enrichMessage(state, m)) });
});

function enrichMessage(state, m) {
  const author = db.getUserById(state, m.userId);
  return {
    id: m.id,
    text: m.text,
    ts: m.ts,
    author: author ? { id: author.id, nick: author.nick, color: author.color } : { id: m.userId, nick: '???', color: '#888' }
  };
}

/* ============================================================
   SOCKET.IO — realtime
   ============================================================ */

const onlineSockets = new Map(); // userId -> Set(socketId)

function onlineUserIds() {
  return [...onlineSockets.keys()].filter(id => onlineSockets.get(id).size > 0);
}

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  const payload = token && verifyToken(token);
  if (!payload) return next(new Error('unauthorized'));
  socket.userId = payload.uid;
  socket.userNick = payload.nick;
  next();
});

io.on('connection', (socket) => {
  if (!onlineSockets.has(socket.userId)) onlineSockets.set(socket.userId, new Set());
  const wasOffline = onlineSockets.get(socket.userId).size === 0;
  onlineSockets.get(socket.userId).add(socket.id);

  if (wasOffline) {
    io.emit('presence', { userId: socket.userId, online: true });
  }

  socket.on('join_channel', (channelId) => {
    if (typeof channelId === 'string') socket.join(channelId);
  });

  socket.on('leave_channel', (channelId) => {
    if (typeof channelId === 'string') socket.leave(channelId);
  });

  socket.on('send_message', (payload, ack) => {
    const { channelId, text } = payload || {};
    if (!channelId || !text || !text.trim()) {
      if (ack) ack({ error: 'Пустое сообщение' });
      return;
    }
    const state = db.load();
    const msg = db.addMessage(state, channelId, socket.userId, text.trim().slice(0, 2000));
    db.save(state);
    const enriched = enrichMessage(state, msg);
    io.to(channelId).emit('new_message', { channelId, message: enriched });
    if (ack) ack({ ok: true, message: enriched });
  });

  socket.on('typing', ({ channelId }) => {
    if (channelId) socket.to(channelId).emit('typing', { channelId, userId: socket.userId, nick: socket.userNick });
  });

  socket.on('disconnect', () => {
    const set = onlineSockets.get(socket.userId);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) {
        io.emit('presence', { userId: socket.userId, online: false });
      }
    }
  });
});

/* ============================================================ */

app.get('/api/health', (req, res) => res.json({ ok: true }));

server.listen(PORT, () => {
  console.log(`wex1zzy's messenger запущен: http://localhost:${PORT}`);
});
