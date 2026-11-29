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
const supabaseKey = process.env.SUPABASE_KEY;
const supabase = createClient(supabaseUrl, supabaseKey);

const JWT_SECRET = process.env.JWT_SECRET;
const HMAC_SECRET = process.env.HMAC_SECRET;
const AES_KEY = process.env.AES_KEY;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("FATAL SECURITY ERROR: JWT_SECRET is missing or too short. Server shutting down.");
  process.exit(1);
}
if (!HMAC_SECRET || !AES_KEY) {
  console.error("FATAL SECURITY ERROR: HMAC_SECRET or AES_KEY is missing. Server shutting down.");
  process.exit(1);
}

const GOOGLE_CLIENT_ID = '572901406239-ft74dvvuomeimdndcu3bqnrhnvmr63ur.apps.googleusercontent.com';
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

app.get('/health', (req, res) => res.json({ ok: true, timestamp: new Date() }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: 'Too many requests from this IP, please try again later.' }
});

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

// حماية مسارات الإدارة (للمدير فقط)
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

// ==========================================
// دوال التشفير (للاستخدام في أكواد الشحن)
// ==========================================
function generateVoucherCode() {
  return crypto.randomBytes(8).toString('hex').toUpperCase();
}
function hashVoucherCode(code) {
  return crypto.createHash('sha256').update(code).digest('hex');
}
function encryptVoucherCode(code) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(AES_KEY, 'hex'), iv);
  let encrypted = cipher.update(code, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

// ==========================================
// المسارات الأساسية (المصادقة والبروكسي)
// ==========================================
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const { email, password, username } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Please enter email and password' });
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) return res.status(400).json({ error: 'Invalid email format' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Password must be 8-72 characters' });
    if (username && username.length > 20) return res.status(400).json({ error: 'Username is too long' });

    const { data: existingUser } = await supabase.from('users').select('email').eq('email', email).single();
    if (existingUser) return res.status(400).json({ error: 'Registration failed. Please try logging in.' });

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const { error } = await supabase.from('users').insert([{ email, password: hashedPassword, username: username || email.split('@')[0], balance: 0, role: 'user' }]);

    if (error) throw error;
    res.status(201).json({ message: 'User registered successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error during registration' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Please enter email and password' });
    
    const { data: user, error } = await supabase.from('users').select('id, email, username, balance, password, role').eq('email', email).single();
    if (error || !user || !user.password) return res.status(400).json({ error: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1d' });
    res.json({ message: 'Login successful', token, user: { id: user.id, email: user.email, username: user.username, balance: user.balance || 0, role: user.role || 'user' } });
  } catch (error) {
    res.status(500).json({ error: 'Server error during login' });
  }
});

app.post('/api/auth/google', authLimiter, async (req, res) => {
  try {
    const { idToken } = req.body;
    const ticket = await googleClient.verifyIdToken({ idToken: idToken, audience: GOOGLE_CLIENT_ID });
    const payload = ticket.getPayload();
    const { email, name } = payload;
    let { data: user } = await supabase.from('users').select('id, email, username, balance, role').eq('email', email).single();
    
    if (!user) {
      const { data: newUser, error } = await supabase.from('users').insert([{ email, password: '', username: name || email.split('@')[0], balance: 0, role: 'user' }]).select().single();
      if (error) throw error;
      user = newUser;
    }
    
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1d' });
    res.json({ message: 'Google Login successful', token, user: { id: user.id, email: user.email, username: user.username, balance: user.balance || 0, role: user.role || 'user' } });
  } catch (error) {
    res.status(401).json({ error: 'Google authentication failed' });
  }
});

app.post('/api/buy-proxy', authenticateToken, async (req, res) => {
  try {
    const { plan } = req.body;
    const userId = req.user.id; 
    const { data, error } = await supabase.rpc('purchase_plan', { p_user_id: userId, p_plan_id: plan });
    if (error) {
      if (error.message.includes('insufficient_balance')) return res.status(400).json({ error: 'Insufficient balance' });
      if (error.message.includes('invalid_plan')) return res.status(400).json({ error: 'Invalid plan' });
      return res.status(500).json({ error: 'Server error during purchase' });
    }
    const { data: userData } = await supabase.from('users').select('balance').eq('id', userId).single();
    const session = Array.isArray(data) ? data[0] : data;
    res.json({ message: 'Purchase successful', newBalance: userData.balance, proxy: { host: session.host, port: session.port, username: session.proxy_username, password: session.proxy_password, dataLimit: session.plan_id } });
  } catch (error) {
    res.status(500).json({ error: 'Server error during purchase' });
  }
});

app.post('/api/change-password', authenticateToken, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    const userId = req.user.id;
    
    if (!newPassword || newPassword.length < 8 || newPassword.length > 72) return res.status(400).json({ error: 'New password must be 8-72 characters' });
    
    const { data: user, error } = await supabase.from('users').select('password').eq('id', userId).single();
    if (error || !user) return res.status(404).json({ error: 'User not found' });

    if (!user.password) {
        return res.status(400).json({ error: 'Google accounts cannot change password directly here.' });
    }

    const isMatch = await bcrypt.compare(oldPassword || '', user.password);
    if (!isMatch) return res.status(400).json({ error: 'Incorrect old password' });

    const salt = await bcrypt.genSalt(10);
    const hashedNewPassword = await bcrypt.hash(newPassword, salt);
    await supabase.from('users').update({ password: hashedNewPassword }).eq('id', userId);
    res.json({ message: 'Password updated successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error during password change' });
  }
});

app.get('/api/proxies', authenticateToken, async (req, res) => {
  try {
    const response = await axios.get('https://proxmint.com/api/free-proxies?protocol=socks5&anonymity=elite&countryCode=us&limit=100');
    const rows = response.data.rows || [];
    const bestProxies = rows.sort((a, b) => a.latencyMs - b.latencyMs).slice(0, 10).map(p => ({ ip: p.ip, port: p.port, country: 'United States', latency: p.latencyMs }));
    res.json({ proxies: bestProxies });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch proxies', proxies: [] });
  }
});

// ==========================================
// مسارات الدفع
// ==========================================
app.post('/api/verify-faucetpay', authenticateToken, async (req, res) => {
  const { txId, amount } = req.body;
  const userId = req.user.id;

  if (!txId || !amount) return res.status(400).json({ error: 'Missing transaction ID or amount' });

  try {
    const FAUCETPAY_API_KEY = process.env.FAUCETPAY_API_KEY;
    if (!FAUCETPAY_API_KEY) {
        return res.status(500).json({ error: 'FaucetPay API Key is missing in server config' });
    }

    const response = await axios.get(`https://faucetpay.io/api/v1/checktransaction`, {
      params: { api_key: FAUCETPAY_API_KEY, txid: txId }
    });

    if (!response.data || response.data.status !== 200 || parseFloat(response.data.amount) < parseFloat(amount)) {
       return res.status(400).json({ error: 'Transaction not found or invalid amount' });
    }

    const { error: insertError } = await supabase.from('transactions').insert([{ 
        user_id: userId, amount: parseFloat(amount), reference: txId, type: 'faucetpay_topup', status: 'completed' 
    }]);

    if (insertError) {
        if (insertError.code === '23505') return res.status(400).json({ error: 'Transaction ID already used' });
        throw insertError;
    }

    const { data: userData, error: userError } = await supabase.from('users').select('balance').eq('id', userId).single();
    if (userError) throw userError;

    const newBalance = (userData.balance || 0) + parseFloat(amount);
    const { error: updateError } = await supabase.from('users').update({ balance: newBalance }).eq('id', userId);
    if (updateError) throw updateError;

    res.json({ message: 'Payment verified successfully', newBalance: newBalance });
  } catch (error) {
    res.status(500).json({ error: 'Server error during payment verification' });
  }
});

app.post('/api/manual-topup', authenticateToken, async (req, res) => {
  const { txId, amount, method } = req.body;
  const userId = req.user.id;

  if (!txId || !amount) return res.status(400).json({ error: 'Missing transaction ID or amount' });

  try {
    const { error: insertError } = await supabase.from('transactions').insert([{ 
        user_id: userId, 
        amount: parseFloat(amount), 
        reference: txId, 
        type: `${method}_topup`, 
        status: 'pending' 
    }]);

    if (insertError) {
        if (insertError.code === '23505') return res.status(400).json({ error: 'Transaction ID already submitted' });
        throw insertError;
    }

    res.json({ message: 'Request submitted for manual review' });
  } catch (error) {
    res.status(500).json({ error: 'Server error during request submission' });
  }
});

// ==========================================
// مسارات لوحة الإدارة (Admin Panel)
// ==========================================
app.get('/api/admin/pending-transactions', requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('transactions')
      .select('*, users(email, username)')
      .eq('status', 'pending')
      .order('created_at', { ascending: false });
      
    if (error) throw error;
    res.json({ transactions: data });
  } catch (error) {
    res.status(500).json({ error: 'Server error fetching pending transactions' });
  }
});

app.post('/api/admin/approve-transaction', requireAdmin, async (req, res) => {
  const { txId } = req.body;
  if (!txId) return res.status(400).json({ error: 'Missing Transaction ID' });

  try {
    // استدعاء الدالة الذرية التي أنشأناها في قاعدة البيانات
    const { error } = await supabase.rpc('admin_approve_transaction', { p_tx_id: txId });
    
    if (error) {
      if (error.message.includes('TRANSACTION_NOT_PENDING')) {
        return res.status(400).json({ error: 'Transaction is already processed or not pending' });
      }
      throw error;
    }

    res.json({ message: 'Transaction approved and balance added successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error approving transaction' });
  }
});

app.post('/api/admin/reject-transaction', requireAdmin, async (req, res) => {
  const { txId } = req.body;
  if (!txId) return res.status(400).json({ error: 'Missing Transaction ID' });

  try {
    const { error } = await supabase
      .from('transactions')
      .update({ status: 'rejected' })
      .eq('id', txId)
      .eq('status', 'pending'); // تأكيد أنه معلق فقط

    if (error) throw error;
    res.json({ message: 'Transaction rejected successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Server error rejecting transaction' });
  }
});

// ==========================================
// مسارات توليد واستبدال أكواد الشحن
// ==========================================
app.post('/api/voucher/generate', async (req, res) => {
  const signature = req.headers['x-signature'];
  const timestamp = req.headers['x-timestamp'];
  const nonce = req.headers['x-nonce'];
  const { points, idempotencyKey } = req.body;

  if (!signature || !timestamp || !nonce || !points || !idempotencyKey) {
    return res.status(400).json({ error: 'Missing required headers or body fields' });
  }

  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - parseInt(timestamp)) > 300) {
    return res.status(401).json({ error: 'Request expired' });
  }

  const payload = `${timestamp}.${nonce}.${JSON.stringify(req.body)}`;
  const expectedSignature = crypto.createHmac('sha256', HMAC_SECRET).update(payload).digest('hex');
  
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSignature))) {
    return res.status(401).json({ error: 'Invalid signature' });
  }

  try {
    const { error: nonceError } = await supabase.from('nonces').insert([{ nonce }]);
    if (nonceError) {
      if (nonceError.code === '23505') return res.status(401).json({ error: 'Nonce already used' });
      throw nonceError;
    }

    const { data: existingVoucher } = await supabase.from('vouchers').select('*').eq('idempotency_key', idempotencyKey).single();
    if (existingVoucher) {
      return res.status(200).json({ message: 'Voucher already generated', value_cents: existingVoucher.value_cents });
    }

    const valueCents = Math.floor(points / 10);
    const plainCode = generateVoucherCode();
    const codeHash = hashVoucherCode(plainCode);
    const codeEncrypted = encryptVoucherCode(plainCode);

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 30);

    const { error: insertError } = await supabase.from('vouchers').insert([{
      code_hash: codeHash,
      code_encrypted: codeEncrypted,
      value_cents: valueCents,
      status: 'active',
      expires_at: expiresAt.toISOString(),
      idempotency_key: idempotencyKey
    }]);

    if (insertError) throw insertError;

    await supabase.from('audit_log').insert([{ action: 'create', details: { points, valueCents } }]);

    res.json({ message: 'Voucher generated successfully', code: plainCode, value_cents: valueCents });
  } catch (error) {
    res.status(500).json({ error: 'Server error during voucher generation' });
  }
});

app.post('/api/voucher/redeem', authenticateToken, async (req, res) => {
  const { code } = req.body;
  const userId = req.user.id;

  if (!code) return res.status(400).json({ error: 'Voucher code is required' });

  try {
    const codeHash = hashVoucherCode(code.trim().toUpperCase());
    const { data, error } = await supabase.rpc('redeem_voucher', {
      p_user_id: userId,
      p_code_hash: codeHash
    });

    if (error) {
      if (error.message.includes('INVALID_OR_USED_VOUCHER')) {
        return res.status(400).json({ error: 'Invalid, expired, or already used voucher' });
      }
      throw error;
    }

    res.json({ message: 'Voucher redeemed successfully', newBalance: data });
  } catch (error) {
    res.status(500).json({ error: 'Server error during voucher redemption' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`Server running on port ${PORT}`));