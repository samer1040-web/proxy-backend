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

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_KEY; // تأكد أنه service_role في Render
const supabase = createClient(supabaseUrl, supabaseKey, {
  auth: { persistSession: false, autoRefreshToken: false }
});

const JWT_SECRET = process.env.JWT_SECRET;
const HMAC_SECRET = process.env.HMAC_SECRET;
const AES_KEY = process.env.AES_KEY;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("FATAL: JWT_SECRET missing or short.");
  process.exit(1);
}

const GOOGLE_CLIENT_ID = '572901406239-ft74dvvuomeimdndcu3bqnrhnvmr63ur.apps.googleusercontent.com';
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

app.get('/health', (req, res) => res.json({ ok: true }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user; 
    next();
  });
};

const requireAdmin = (req, res, next) => {
  authenticateToken(req, res, async () => {
    try {
      const { data: user } = await supabase.from('users').select('role').eq('id', req.user.id).single();
      if (!user || user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
      next();
    } catch (e) { res.status(500).json({ error: 'Server error' }); }
  });
};

function generateVoucherCode() { return crypto.randomBytes(8).toString('hex').toUpperCase(); }
function hashVoucherCode(code) { return crypto.createHash('sha256').update(code).digest('hex'); }
function encryptVoucherCode(code) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(AES_KEY, 'hex'), iv);
  let encrypted = cipher.update(code, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return `${iv.toString('hex')}:${cipher.getAuthTag().toString('hex')}:${encrypted}`;
}
function decryptVoucherCode(encryptedData) {
  const [ivHex, authTagHex, encrypted] = encryptedData.split(':');
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(AES_KEY, 'hex'), iv);
  decipher.setAuthTag(authTag);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}
// Auth Routes
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const { email, password, username } = req.body;
    if (!email || !password || password.length < 8) return res.status(400).json({ error: 'Invalid data' });
    const { data: existing } = await supabase.from('users').select('email').eq('email', email).single();
    if (existing) return res.status(400).json({ error: 'Registration failed. Try login.' });
    const hashed = await bcrypt.hash(password, await bcrypt.genSalt(10));
    await supabase.from('users').insert([{ email, password: hashed, username: username || email.split('@')[0], balance: 0, role: 'user' }]);
    res.status(201).json({ message: 'Registered' });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    const { data: user } = await supabase.from('users').select('*').eq('email', email).single();
    if (!user || !user.password || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1d' });
    res.json({ token, user: { id: user.id, email: user.email, username: user.username, balance: user.balance, role: user.role } });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/auth/google', authLimiter, async (req, res) => {
  try {
    const ticket = await googleClient.verifyIdToken({ idToken: req.body.idToken, audience: GOOGLE_CLIENT_ID });
    const { email, name } = ticket.getPayload();
    let { data: user } = await supabase.from('users').select('*').eq('email', email).single();
    if (!user) {
      const { data: newUser } = await supabase.from('users').insert([{ email, password: '', username: name || email.split('@')[0], balance: 0, role: 'user' }]).select().single();
      user = newUser;
    }
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1d' });
    res.json({ token, user: { id: user.id, email: user.email, username: user.username, balance: user.balance, role: user.role } });
  } catch (e) { res.status(401).json({ error: 'Google auth failed' }); }
});

// Proxy & Payment Routes
app.post('/api/buy-proxy', authenticateToken, async (req, res) => {
  try {
    const { data, error } = await supabase.rpc('purchase_plan', { p_user_id: req.user.id, p_plan_id: req.body.plan });
    if (error) return res.status(400).json({ error: error.message.includes('insufficient') ? 'Insufficient balance' : 'Error' });
    const { data: userData } = await supabase.from('users').select('balance').eq('id', req.user.id).single();
    const session = Array.isArray(data) ? data[0] : data;
    res.json({ newBalance: userData.balance, proxy: { host: session.host, port: session.port, username: session.proxy_username, password: session.proxy_password, dataLimit: session.plan_id } });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/change-password', authenticateToken, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) return res.status(400).json({ error: 'Password too short' });
    const { data: user } = await supabase.from('users').select('password').eq('id', req.user.id).single();
    if (!user.password) return res.status(400).json({ error: 'Google accounts cannot change password here.' });
    if (!(await bcrypt.compare(oldPassword || '', user.password))) return res.status(400).json({ error: 'Incorrect old password' });
    await supabase.from('users').update({ password: await bcrypt.hash(newPassword, await bcrypt.genSalt(10)) }).eq('id', req.user.id);
    res.json({ message: 'Password updated' });
  } catch (e) { res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/proxies', authenticateToken, async (req, res) => {
  try {
    const response = await axios.get('https://proxmint.com/api/free-proxies?protocol=socks5&anonymity=elite&countryCode=us&limit=100');
    const rows = response.data.rows || [];
    const best = rows.sort((a, b) => a.latencyMs - b.latencyMs).slice(0, 10).map(p => ({ ip: p.ip, port: p.port, country: 'United States', latency: p.latencyMs }));
    res.json({ proxies: best });
  } catch (e) { res.status(500).json({ error: 'Failed' }); }
});

app.post('/api/verify-faucetpay', authenticateToken, async (req, res) => {
  const { txId, amount } = req.body;
  try {
    const response = await axios.get(`https://faucetpay.io/api/v1/checktransaction`, { params: { api_key: process.env.FAUCETPAY_API_KEY, txid: txId } });
    if (!response.data || response.data.status !== 200 || parseFloat(response.data.amount) < parseFloat(amount)) return res.status(400).json({ error: 'Invalid' });
    
    const { error: insertError } = await supabase.from('transactions').insert([{ user_id: req.user.id, amount: parseFloat(amount), reference: txId, type: 'faucetpay_topup', status: 'completed' }]);
    if (insertError && insertError.code === '23505') return res.status(400).json({ error: 'Used' });

    const { data: userData } = await supabase.from('users').select('balance').eq('id', req.user.id).single();
    const newBalance = (userData.balance || 0) + parseFloat(amount);
    await supabase.from('users').update({ balance: newBalance }).eq('id', req.user.id);
    res.json({ newBalance });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/manual-topup', authenticateToken, async (req, res) => {
  const { txId, amount, method } = req.body;
  try {
    const { error } = await supabase.from('transactions').insert([{ user_id: req.user.id, amount: parseFloat(amount), reference: txId, type: `${method}_topup`, status: 'pending' }]);
    if (error && error.code === '23505') return res.status(400).json({ error: 'Used' });
    res.json({ message: 'Submitted' });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// Admin Routes
app.get('/api/admin/pending-transactions', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from('transactions').select('*, users(email)').eq('status', 'pending').order('created_at', { ascending: false });
    if (error) throw error;
    res.json({ transactions: data });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/admin/approve-transaction', requireAdmin, async (req, res) => {
  try {
    await supabase.rpc('admin_approve_transaction', { p_tx_id: req.body.txId });
    res.json({ message: 'Approved' });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.delete('/api/admin/delete-transaction/:id', requireAdmin, async (req, res) => {
  try {
    await supabase.from('transactions').delete().eq('id', req.params.id);
    res.json({ message: 'Deleted' });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

// Support Chat Routes
app.post('/api/support/send', authenticateToken, async (req, res) => {
  const message = String(req.body.message || '').trim();
  if (!message || message.length > 1000) return res.status(400).json({ error: 'INVALID' });
  
  try {
    const { error } = await supabase.from('support_messages').insert([{ 
      user_id: Number(req.user.id), 
      sender: 'user', 
      message 
    }]);
    
    if (error) {
      console.error("Chat Send Error:", error);
      return res.status(500).json({ error: error.message });
    }
    res.json({ ok: true });
  } catch (e) { 
    console.error("Catch Error:", e);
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
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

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
        msg.users = userMap[msg.user_id] || { email: 'Unknown' };
        uniqueChats.push(msg);
      }
    });
    res.json({ chats: uniqueChats });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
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
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/admin/support/reply', requireAdmin, async (req, res) => {
  const { userId, message } = req.body;
  if (!userId || !message) return res.status(400).json({ error: 'Missing' });
  try {
    const { error } = await supabase.from('support_messages').insert([{ user_id: userId, sender: 'admin', message }]);
    if (error) throw error;
    res.json({ message: 'Reply sent' });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.delete('/api/admin/support/delete/:userId', requireAdmin, async (req, res) => {
  try {
    await supabase.from('support_messages').delete().eq('user_id', req.params.userId);
    res.json({ message: 'Deleted' });
  } catch (e) { res.status(500).json({ error: 'Error' }); }
});

app.post('/api/voucher/generate', async (req, res) => {
  if (process.env.VOUCHER_GEN_ENABLED !== 'true') return res.status(503).json({ error: 'SERVICE_DISABLED' });

  const { amount_cents, lootearn_tx_id, timestamp } = req.body;
  const signature = req.headers['x-signature'];

  if (!amount_cents || !lootearn_tx_id || !timestamp || !signature) return res.status(400).json({ error: 'MISSING_FIELDS' });

  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > 300) return res.status(400).json({ error: 'STALE_REQUEST' });

  const payloadString = JSON.stringify({ amount_cents, lootearn_tx_id, timestamp });
  const expectedSignature = crypto.createHmac('sha256', HMAC_SECRET).update(payloadString).digest('hex');

  if (signature !== expectedSignature) return res.status(401).json({ error: 'INVALID_SIGNATURE' });
  if (amount_cents < 30 || amount_cents > 1000) return res.status(400).json({ error: 'INVALID_AMOUNT' });

  try {
        // نجلب المبلغ (value_cents) أيضاً للتحقق منه
    const { data: existing } = await supabase.from('vouchers').select('code_encrypted, status, value_cents').eq('lootearn_tx_id', lootearn_tx_id).single();
    if (existing) {
      // إذا كان رقم العملية موجوداً ولكن المبلغ مختلف، نرفض الطلب (منع التلاعب)
      if (existing.value_cents !== amount_cents) {
        return res.status(400).json({ error: 'AMOUNT_MISMATCH' });
      }
      // إذا كان الكود مستخدماً أو ملغياً
      if (existing.status !== 'active') {
        return res.status(400).json({ error: 'ALREADY_USED_OR_CANCELLED' });
      }
      // إذا كان كل شيء سليماً، نعيد نفس الكود
      return res.json({ code: decryptVoucherCode(existing.code_encrypted) });
    }

    const rawCode = crypto.randomBytes(16).toString('hex').toUpperCase();
    const { error } = await supabase.from('vouchers').insert([{
      code_hash: hashVoucherCode(rawCode),
      code_encrypted: encryptVoucherCode(rawCode),
      value_cents: amount_cents,
                  lootearn_tx_id: lootearn_tx_id,
      idempotency_key: lootearn_tx_id,
      status: 'active',
      expires_at: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString()
    }]);
    
    if (error) throw error;
    res.json({ code: rawCode });
  } catch (e) {
    console.error("Voucher Generate Error:", e);
    res.status(500).json({ error: 'SERVER_ERROR' });
  }
});

// 1. إضافة محدد محاولات صارم (Rate Limiter) خاص بالأكواد
const voucherLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 دقيقة
  max: 5, // 5 محاولات كحد أقصى لكل IP
  message: { error: 'TOO_MANY_ATTEMPTS' }
});

// 2. مسار التفعيل المحصن
app.post('/api/voucher/redeem', authenticateToken, voucherLimiter, async (req, res) => {
  try {
    const code = String(req.body.code || '').trim().toUpperCase();
    
    // التحقق من شكل الكود (16 بايت = 32 حرف Hex) لمنع إرهاق قاعدة البيانات بالطلبات العشوائية
    if (!code || code.length !== 32 || !/^[A-F0-9]{32}$/.test(code)) {
       return res.status(400).json({ error: 'INVALID_FORMAT' });
    }

    const { data, error } = await supabase.rpc('redeem_voucher', { 
      p_user_id: req.user.id, 
      p_code_hash: hashVoucherCode(code) 
    });

    if (error) {
            console.error('Redeem RPC Error:', error);
      // ترجمة أخطاء قاعدة البيانات إلى رموز مفهومة للواجهة الأمامية
      if (error.message.includes('INVALID_CODE')) return res.status(400).json({ error: 'INVALID_CODE' });
      if (error.message.includes('USED_OR_CANCELLED')) return res.status(400).json({ error: 'USED_CODE' });
      if (error.message.includes('EXPIRED')) return res.status(400).json({ error: 'EXPIRED_CODE' });
      return res.status(400).json({ error: 'FAILED' });
    }

    res.json({ newBalance: data });
  } catch (e) { 
    console.error("Redeem Error:", e);
    res.status(500).json({ error: 'SERVER_ERROR' }); 
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`Server running on port ${PORT}`));