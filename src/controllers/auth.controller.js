// src/controllers/auth.controller.js
const db = require('../config/database');
const {
  hashPassword,
  verifyPassword,
  createSession,
  destroySession,
  buildSessionCookie,
  buildExpiredSessionCookie,
} = require('../services/auth.service');
const { sendJSON } = require('../utils/http');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function register(req, res, body) {
  const { fullName, username, email, password, confirmPassword } = body || {};
  let { userType } = body || {};

  if (!fullName || !username || !email || !password) {
    return sendJSON(res, 400, { ok: false, error: 'Sab fields required hain.' });
  }
  if (!EMAIL_RE.test(email)) {
    return sendJSON(res, 400, { ok: false, error: 'Email valid nahi hai.' });
  }
  if (password.length < 6) {
    return sendJSON(res, 400, { ok: false, error: 'Password kam az kam 6 characters ka ho.' });
  }
  if (confirmPassword !== undefined && password !== confirmPassword) {
    return sendJSON(res, 400, { ok: false, error: 'Password match nahi karta.' });
  }
  if (!['student', 'faculty', 'staff'].includes(userType)) {
    userType = 'student';
  }

  try {
    const existing = await db.getOne(
      'SELECT id FROM users WHERE username = ? OR email = ?',
      [username, email]
    );
    if (existing) {
      return sendJSON(res, 409, { ok: false, error: 'Username ya email pehle se registered hai.' });
    }

    const { hash, salt } = hashPassword(password);

    // Every account created through registration is a normal 'user'.
    // Admin access comes only from the fixed admin account the server
    // seeds on startup (see src/config/database.js) — no more "first
    // registered account becomes admin" bootstrap rule.
    const role = 'user';

    const result = await db.run(
      'INSERT INTO users (fullName, username, email, passwordHash, salt, role, userType) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [fullName, username, email, hash, salt, role, userType]
    );

    const { token, expiresAt } = await createSession(result.insertId);

    res.setHeader('Set-Cookie', buildSessionCookie(token, expiresAt));
    sendJSON(res, 201, { ok: true, user: { fullName, username, email, role, userType } });
  } catch (err) {
    console.error('register error:', err);
    sendJSON(res, 500, { ok: false, error: 'Database error. MySQL (XAMPP) chal raha hai check karein.' });
  }
}

async function login(req, res, body) {
  const { username, password } = body || {};
  if (!username || !password) {
    return sendJSON(res, 400, { ok: false, error: 'Username aur password required hain.' });
  }

  try {
    const user = await db.getOne(
      'SELECT * FROM users WHERE username = ? OR email = ?',
      [username, username]
    );

    if (!user || !verifyPassword(password, user.salt, user.passwordHash)) {
      return sendJSON(res, 401, { ok: false, error: 'Username ya password ghalat hai.' });
    }
    if (user.status === 'suspended') {
      return sendJSON(res, 403, { ok: false, error: 'Yeh account suspend kar diya gaya hai. Admin se rabta karein.' });
    }
    if (user.blockedUntil && new Date(user.blockedUntil) > new Date()) {
      return sendJSON(res, 403, { ok: false, error: 'No-show strikes ki wajah se account 1 hafta ke liye blocked hai.' });
    }

    const { token, expiresAt } = await createSession(user.id);
    res.setHeader('Set-Cookie', buildSessionCookie(token, expiresAt));
    sendJSON(res, 200, {
      ok: true,
      user: {
        id: user.id,
        fullName: user.fullName,
        username: user.username,
        email: user.email,
        phone: user.phone || '',
        department: user.department || '',
        role: user.role,
        userType: user.userType,
        status: user.status,
        createdAt: user.createdAt,
      },
    });
  } catch (err) {
    console.error('login error:', err);
    sendJSON(res, 500, { ok: false, error: 'Database error. MySQL (XAMPP) chal raha hai check karein.' });
  }
}

async function logout(req, res, token) {
  try {
    await destroySession(token);
  } catch (err) {
    console.error('logout error:', err);
  }
  res.setHeader('Set-Cookie', buildExpiredSessionCookie());
  sendJSON(res, 200, { ok: true });
}

async function me(req, res, currentUser) {
  if (!currentUser) return sendJSON(res, 401, { ok: false, error: 'Not logged in.' });
  sendJSON(res, 200, { ok: true, user: currentUser });
}

// PATCH /api/account — lets the LOGGED-IN user edit their own profile
// (used by the "My Account" modal on both dashboards). Only touches the
// caller's own row — there's no :id in the URL on purpose, so nobody can
// edit someone else's account through this endpoint. Persists straight
// to the `users` table in MySQL, so changes survive a refresh/restart.
//
// Email is intentionally NOT editable here, on purpose: it's the
// account's fixed identity (same idea as a Google account email) and
// changing it later causes exactly the kind of mix-ups/confusion this
// endpoint is meant to avoid. Even if a client sends `email`, it's
// ignored — enforced here, not just hidden in the UI.
async function updateProfile(req, res, body, currentUser) {
  if (!currentUser) return sendJSON(res, 401, { ok: false, error: 'Login required.' });

  const fields = [];
  const values = [];

  if (typeof body.fullName === 'string') {
    const fullName = body.fullName.trim();
    if (!fullName) return sendJSON(res, 400, { ok: false, error: 'Full name cannot be empty.' });
    fields.push('fullName = ?');
    values.push(fullName);
  }

  if (typeof body.phone === 'string') {
    fields.push('phone = ?');
    values.push(body.phone.trim());
  }

  if (typeof body.department === 'string') {
    fields.push('department = ?');
    values.push(body.department.trim());
  }

  if (!fields.length) {
    return sendJSON(res, 400, { ok: false, error: 'No valid fields to update.' });
  }

  try {
    values.push(currentUser.id);
    await db.run(`UPDATE users SET ${fields.join(', ')} WHERE id = ?`, values);
    const updated = await db.getOne(
      'SELECT id, fullName, username, email, phone, department, role, userType, status, noShowCount, blockedUntil, createdAt FROM users WHERE id = ?',
      [currentUser.id]
    );
    sendJSON(res, 200, { ok: true, user: updated });
  } catch (err) {
    console.error('updateProfile error:', err);
    sendJSON(res, 500, { ok: false, error: 'Database error.' });
  }
}

module.exports = { register, login, logout, me, updateProfile };
