require('dotenv').config(); 
const express = require('express');
const axios = require('axios');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const crypto = require('crypto');
const { OAuth2Client } = require('google-auth-library');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.set('trust proxy', 1); 

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '10kb' }));
app.use(express.static('public'));

// ⚠️ تأكد أن هذا المفتاح هو service_role في Render
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_KEY; 
const supabase = createClient(supabaseUrl, supabaseKey, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const JWT_SECRET = process.env.JWT_SECRET;
const HMAC_SECRET = process.env.HMAC_SECRET;
const AES_KEY = process.env.AES_KEY;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("FATAL SECURITY ERROR: JWT_SECRET is missing or too short. Server shutting down.");
  process.exit(1);
}

const GOOGLE_CLIENT_ID = '572901406239-ft74dvvuomeimdndcu3bqnrhnvmr63ur.apps.googleusercontent.com';
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

app.get('/health', (req, res) => res.json({ ok: true, timestamp: new Date() }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access denied. No token provided.' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token.' });
    req.user = user; 
    next();
  });
};

const requireAdmin = (req, res, next) => {
  authenticateToken(req, res, async () => {
    try {
      const { data: user, error } = await supabase.from('users').select('role').eq('id', req.user.id).single();
      if (error || !user || user.role !== 'admin') {
        return res.status(403).json({ error: 'Access denied. Admin privileges required.' });
      }
      next();
    } catch (e) {
      res.status(500).json({ error: 'Server error checking admin privileges' });
    }
  });
};

// دوال التشفير
function generateVoucherCode() { return crypto.randomBytes(8).toString('hex').toUpperCase(); }
function hashVoucherCode(code) { return crypto.createHash('sha256').update(code).digest('hex'); }
function encryptVoucherCode(code) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(AES_KEY, 'hex'), iv);
  let encrypted = cipher.update(code, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

// ==========================================
// المصادقة والبروكسي
// ==========================================
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const { email, password, username } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Please enter email and password' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Password must be 8-72 characters' });

    const { data: existingUser } = await supabase.from('users').select('email').eq('email', email).single();
    if (existingUser) return res.status(400).json({ error: 'Registration failed. Please try logging in.' });

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const { error } = await supabase.from('users').insert([{ email, password: hashedPassword, username: username || email.split('@')[0], balance: 0, role: 'user' }]);

    if (error) throw error;
    res.status(201).json({ message: 'User registered successfully' });
  } catch (error) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    const { data: user, error } = await supabase.from('users').select('id, email, username, balance, password, role').eq('email', email).single();
    if (error || !user || !user.password) return res.status(400).json({ error: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1d' });
    res.json({ message: 'Login successful', token, user: { id: user.id, email: user.email, username: user.username, balance: user.balance || 0, role: user.role || 'user' } });
  } catch (error) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/auth/google', authLimiter, async (req, res) => {
  try {
    const { idToken } = req.body;
    const ticket = await googleClient.verifyIdToken({ idToken, audience: GOOGLE_CLIENT_ID });
    const { email, name } = ticket.getPayload();
    let { data: user } = await supabase.from('users').select('id, email, username, balance, role').eq('email', email).single();
    
    if (!user) {
      const { data: newUser, error } = await supabase.from('users').insert([{ email, password: '', username: name || email.split('@')[0], balance: 0, role: 'user' }]).select().single();
      if (error) throw error;
      user = newUser;
    }
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1d' });
    res.json({ message: 'Google Login successful', token, user: { id: user.id, email: user.email, username: user.username, balance: user.balance || 0, role: user.role || 'user' } });
  } catch (error) { res.status(401).json({ error: 'Google authentication failed' }); }
});

app.post('/api/buy-proxy', authenticateToken, async (req, res) => {
  try {
    const { plan } = req.body;
    const { data, error } = await supabase.rpc('purchase_plan', { p_user_id: req.user.id, p_plan_id: plan });
    if (error) {
      if (error.message.includes('insufficient_balance')) return res.status(400).json({ error: 'Insufficient balance' });
      return res.status(500).json({ error: 'Server error during purchase' });
    }
    const { data: userData } = await supabase.from('users').select('balance').eq('id', req.user.id).single();
    const session = Array.isArray(data) ? data[0] : data;
    res.json({ message: 'Purchase successful', newBalance: userData.balance, proxy: { host: session.host, port: session.port, username: session.proxy_username, password: session.proxy_password, dataLimit: session.plan_id } });
  } catch (error) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/change-password', authenticateToken, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) return res.status(400).json({ error: 'Password too short' });
    const { data: user } = await supabase.from('users').select('password').eq('id', req.user.id).single();
    if (!user.password) return res.status(400).json({ error: 'Google accounts cannot change password here.' });

    const isMatch = await bcrypt.compare(oldPassword || '', user.password);
    if (!isMatch) return res.status(400).json({ error: 'Incorrect old password' });

    const hashed = await bcrypt.hash(newPassword, await bcrypt.genSalt(10));
    await supabase.from('users').update({ password: hashed }).eq('id', req.user.id);
    res.json({ message: 'Password updated' });
  } catch (error) { res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/proxies', authenticateToken, async (req, res) => {
  try {
    const response = await axios.get('https://proxmint.com/api/free-proxies?protocol=socks5&anonymity=elite&countryCode=us&limit=100');
    const rows = response.data.rows || [];
    const best = rows.sort((a, b) => a.latencyMs - b.latencyMs).slice(0, 10).map(p => ({ ip: p.ip, port: p.port, country: 'United States', latency: p.latencyMs }));
    res.json({ proxies: best });
  } catch (error) { res.status(500).json({ error: 'Failed to fetch' }); }
});

// ==========================================
// الدفع
// ==========================================
app.post('/api/verify-faucetpay', authenticateToken, async (req, res) => {
  const { txId, amount } = req.body;
  try {
    const FAUCETPAY_API_KEY = process.env.FAUCETPAY_API_KEY;
    const response = await axios.get(`https://faucetpay.io/api/v1/checktransaction`, { params: { api_key: FAUCETPAY_API_KEY, txid: txId } });
    if (!response.data || response.data.status !== 200 || parseFloat(response.data.amount) < parseFloat(amount)) return res.status(400).json({ error: 'Invalid' });

    const { error: insertError } = await supabase.from('transactions').insert([{ user_id: req.user.id, amount: parseFloat(amount), reference: txId, type: 'faucetpay_topup', status: 'completed' }]);
    if (insertError && insertError.code === '23505') return res.status(400).json({ error: 'Used' });

    const { data: userData } = await supabase.from('users').select('balance').eq('id', req.user.id).single();
    const newBalance = (userData.balance || 0) + parseFloat(amount);
    await supabase.from('users').update({ balance: newBalance }).eq('id', req.user.id);
    res.json({ newBalance });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/manual-topup', authenticateToken, async (req, res) => {
  const { txId, amount, method } = req.body;
  try {
    const { error } = await supabase.from('transactions').insert([{ user_id: req.user.id, amount: parseFloat(amount), reference: txId, type: `${method}_topup`, status: 'pending' }]);
    if (error && error.code === '23505') return res.status(400).json({ error: 'Used' });
    res.json({ message: 'Submitted' });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

// ==========================================
// لوحة الإدارة (الطلبات)
// ==========================================
app.get('/api/admin/pending-transactions', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from('transactions').select('*, users(email)').eq('status', 'pending').order('created_at', { ascending: false });
    if (error) throw error;
    res.json({ transactions: data });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/admin/approve-transaction', requireAdmin, async (req, res) => {
  try {
    await supabase.rpc('admin_approve_transaction', { p_tx_id: req.body.txId });
    res.json({ message: 'Approved' });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

app.delete('/api/admin/delete-transaction/:id', requireAdmin, async (req, res) => {
  try {
    await supabase.from('transactions').delete().eq('id', req.params.id);
    res.json({ message: 'Deleted' });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

// ==========================================
// الدردشة (الزائر)
// ==========================================
app.post('/api/support/send', authenticateToken, async (req, res) => {
  const message = String(req.body.message || '').trim();
  if (!message || message.length > 1000) return res.status(400).json({ error: 'INVALID' });

  try {
    const { error } = await supabase.rpc('send_support_message', {
      p_user: req.user.id,
      p_message: message
    });

    if (error) {
      console.error('support/send ERROR:', error.code, error.message, error.details, error.hint);
      const locked = error.message.includes('WAIT_FOR_REPLY');
      return res.status(locked ? 409 : 500).json({ error: locked ? 'WAIT' : 'SAVE_FAILED' });
    }
    res.json({ ok: true });
  } catch (error) { 
    console.error(error);
    res.status(500).json({ error: 'Error' }); 
  }
});

app.get('/api/support/messages', authenticateToken, async (req, res) => {
  try {
    const { data, error } = await supabase.from('support_messages')
      .select('*')
      .eq('user_id', req.user.id)
      .order('created_at', { ascending: true });
    if (error) throw error;
    
    await supabase.from('support_messages').update({ is_read: true }).eq('user_id', req.user.id).eq('sender', 'admin');
    res.json({ messages: data });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

// ==========================================
// الدردشة (الأدمن)
// ==========================================
app.get('/api/admin/support/chats', requireAdmin, async (req, res) => {
  try {
    const { data: messages, error } = await supabase.from('support_messages').select('*').order('created_at', { ascending: false });
    if (error) throw error;

    const { data: users } = await supabase.from('users').select('id, email, username');
    const userMap = {};
    if (users) users.forEach(u => userMap[u.id] = u);

    const uniqueChats = [];
    const map = new Set();
    messages.forEach(msg => {
      if (!map.has(msg.user_id)) {
        map.add(msg.user_id);
        msg.users = userMap[msg.user_id] || { email: 'Unknown', username: 'Unknown' };
        uniqueChats.push(msg);
      }
    });
    res.json({ chats: uniqueChats });
  } catch (error) { 
    console.error("Admin chats error:", error);
    res.status(500).json({ error: 'Error' }); 
  }
});

app.get('/api/admin/support/messages/:userId', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from('support_messages')
      .select('*')
      .eq('user_id', req.params.userId)
      .order('created_at', { ascending: true });
    if (error) throw error;
    
    await supabase.from('support_messages').update({ is_read: true }).eq('user_id', req.params.userId).eq('sender', 'user');
    res.json({ messages: data });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/admin/support/reply', requireAdmin, async (req, res) => {
  const { userId, message } = req.body;
  if (!userId || !message) return res.status(400).json({ error: 'Missing fields' });

  try {
    // تأكيد حفظ المرسل كـ admin لفتح القفل للزائر
    const { error } = await supabase.from('support_messages').insert([{ user_id: userId, message, sender: 'admin' }]);
    if (error) throw error;
    res.json({ message: 'Reply sent' });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

app.delete('/api/admin/support/delete/:userId', requireAdmin, async (req, res) => {
  try {
    await supabase.from('support_messages').delete().eq('user_id', req.params.userId);
    res.json({ message: 'Deleted' });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

// ==========================================
// أكواد الشحن
// ==========================================
app.post('/api/voucher/generate', async (req, res) => {
  const signature = req.headers['x-signature'];
  const timestamp = req.headers['x-timestamp'];
  const nonce = req.headers['x-nonce'];
  const { points, idempotencyKey } = req.body;
  if (!signature || !timestamp || !nonce || !points || !idempotencyKey) return res.status(400).json({ error: 'Missing' });

  const payload = `${timestamp}.${nonce}.${JSON.stringify(req.body)}`;
  const expected = crypto.createHmac('sha256', HMAC_SECRET).update(payload).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return res.status(401).json({ error: 'Invalid' });

  try {
    await supabase.from('nonces').insert([{ nonce }]);
    const valueCents = Math.floor(points / 10);
    const plainCode = generateVoucherCode();
    
    await supabase.from('vouchers').insert([{
      code_hash: hashVoucherCode(plainCode), code_encrypted: encryptVoucherCode(plainCode), 
      value_cents: valueCents, status: 'active', 
      expires_at: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(), idempotency_key: idempotencyKey
    }]);
    res.json({ code: plainCode, value_cents: valueCents });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/voucher/redeem', authenticateToken, async (req, res) => {
  try {
    const { data, error } = await supabase.rpc('redeem_voucher', { p_user_id: req.user.id, p_code_hash: hashVoucherCode(req.body.code.trim().toUpperCase()) });
    if (error) return res.status(400).json({ error: 'Invalid' });
    res.json({ newBalance: data });
  } catch (error) { res.status(500).json({ error: 'Error' }); }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`Server running on port ${PORT}`));