const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');
const xss = require('xss-clean');
const hpp = require('hpp');
const path = require('path');
const crypto = require('crypto');
require('dotenv').config();

const app = express();

// YOUR BUSINESS CONFIGURATION
const CONFIG = {
  upiId: 'ca1990@ybl',
  whatsappNumber: '919136031652',
  firmName: 'CA Professional Services',
  adminUser: 'admin',
  // Default password: "admin123" (change after first login)
  adminPassHash: 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f'
};

// Security Middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https:", "https://fonts.googleapis.com"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.tailwindcss.com", "https://cdnjs.cloudflare.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "https://cdnjs.cloudflare.com"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"]
    }
  }
}));

// CORS
app.use(cors({ origin: true, credentials: true }));

// Rate Limiting
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));

app.use(express.json({ limit: '10kb' }));
app.use(mongoSanitize());
app.use(xss());
app.use(hpp());

// MongoDB Connection
const connectDB = async () => {
  try {
    const conn = await mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/ca_secure');
    console.log(`✅ MongoDB Connected: ${conn.connection.host}`);
  } catch (err) {
    console.error('❌ MongoDB Error:', err);
    process.exit(1);
  }
};
connectDB();

// Schemas
const bookingSchema = new mongoose.Schema({
  bookingId: { type: String, unique: true, index: true },
  serviceName: String,
  servicePrice: Number,
  customerName: { type: String, required: true },
  customerPhone: { type: String, required: true },
  customerEmail: String,
  utrNumber: { type: String, required: true, unique: true },
  paymentStatus: { type: String, enum: ['pending', 'verified', 'rejected'], default: 'pending' },
  status: { type: String, enum: ['pending', 'confirmed', 'completed', 'cancelled'], default: 'pending' },
  ipAddress: String,
  userAgent: String,
  createdAt: { type: Date, default: Date.now },
  verifiedAt: Date
});

const securityLogSchema = new mongoose.Schema({
  type: String,
  details: String,
  ip: String,
  userAgent: String,
  timestamp: { type: Date, default: Date.now }
});

const Booking = mongoose.model('Booking', bookingSchema);
const SecurityLog = mongoose.model('SecurityLog', securityLogSchema);

// JWT
const jwt = require('jsonwebtoken');
const signToken = (id) => jwt.sign({ id }, process.env.JWT_SECRET || 'ca-secure-secret-key', { expiresIn: '30m' });

const protect = async (req, res, next) => {
  try {
    let token;
    if(req.headers.authorization?.startsWith('Bearer')) {
      token = req.headers.authorization.split(' ')[1];
    }
    if(!token) return res.status(401).json({ status: 'fail', message: 'Not authorized' });
    
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'ca-secure-secret-key');
    req.user = decoded;
    next();
  } catch(err) {
    res.status(401).json({ status: 'fail', message: 'Invalid token' });
  }
};

// Routes

// Get Config (Public)
app.get('/api/config', (req, res) => {
  res.json({
    status: 'success',
    data: {
      upiId: CONFIG.upiId,
      whatsappNumber: CONFIG.whatsappNumber,
      firmName: CONFIG.firmName
    }
  });
});

// Login
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const inputHash = crypto.createHash('sha256').update(password).digest('hex');
  
  if(username !== CONFIG.adminUser || inputHash !== CONFIG.adminPassHash) {
    await SecurityLog.create({
      type: 'FAILED_LOGIN',
      details: `Failed login: ${username}`,
      ip: req.ip,
      userAgent: req.headers['user-agent']
    });
    return res.status(401).json({ status: 'fail', message: 'Invalid credentials' });
  }
  
  const token = signToken('admin');
  res.json({ status: 'success', token });
});

// Create Booking
app.post('/api/bookings', async (req, res) => {
  try {
    const { serviceName, servicePrice, customerName, customerPhone, customerEmail, utrNumber } = req.body;
    
    if(!/^[A-Z0-9]{12}$/i.test(utrNumber)) {
      return res.status(400).json({ status: 'fail', message: 'Invalid UTR format' });
    }
    
    const existing = await Booking.findOne({ utrNumber: utrNumber.toUpperCase() });
    if(existing) {
      return res.status(409).json({ status: 'fail', message: 'UTR already used' });
    }
    
    const bookingId = 'CA' + Date.now().toString(36).toUpperCase();
    
    const booking = await Booking.create({
      bookingId,
      serviceName,
      servicePrice,
      customerName,
      customerPhone,
      customerEmail,
      utrNumber: utrNumber.toUpperCase(),
      ipAddress: req.ip,
      userAgent: req.headers['user-agent']?.substring(0, 100)
    });
    
    // WhatsApp URL for admin notification
    const whatsappMsg = `🔔 *NEW BOOKING!*%0A%0A📋 *ID:* ${bookingId}%0A💼 *Service:* ${serviceName}%0A💰 *Amount:* ₹${servicePrice}%0A👤 *Customer:* ${customerName}%0A📱 *Phone:* ${customerPhone}%0A🏦 *UTR:* ${utrNumber.toUpperCase()}%0A%0A🔒 *Verify in Admin Panel*`;
    
    res.status(201).json({
      status: 'success',
      data: {
        booking: {
          id: bookingId,
          serviceName,
          amount: servicePrice,
          whatsappUrl: `https://wa.me/${CONFIG.whatsappNumber}?text=${whatsappMsg}`
        }
      }
    });
    
  } catch(err) {
    console.error('Booking Error:', err);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// Get Bookings (Admin)
app.get('/api/bookings', protect, async (req, res) => {
  const bookings = await Booking.find().sort('-createdAt');
  res.json({ status: 'success', results: bookings.length, data: { bookings } });
});

// Verify Booking (Admin)
app.patch('/api/bookings/verify/:id', protect, async (req, res) => {
  const { verified } = req.body;
  const booking = await Booking.findById(req.params.id);
  
  if(!booking) return res.status(404).json({ status: 'fail', message: 'Not found' });
  
  booking.paymentStatus = verified ? 'verified' : 'rejected';
  booking.status = verified ? 'confirmed' : 'cancelled';
  booking.verifiedAt = new Date();
  await booking.save();
  
  res.json({ status: 'success', data: { booking } });
});

// Track Booking (Public)
app.get('/api/bookings/track/:phone', async (req, res) => {
  const bookings = await Booking.find({ customerPhone: req.params.phone })
    .select('bookingId serviceName servicePrice status paymentStatus createdAt')
    .sort('-createdAt');
  
  if(bookings.length === 0) {
    return res.status(404).json({ status: 'fail', message: 'No bookings found' });
  }
  
  res.json({ status: 'success', data: { bookings } });
});

// Static Files
app.use(express.static(path.join(__dirname, 'public')));

// Serve Frontend
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`
  🔒 =================================
     CA SECURE SERVICES RUNNING
  =================================
  🌐 Port: ${PORT}
  💳 UPI ID: ${CONFIG.upiId}
  📱 WhatsApp: ${CONFIG.whatsappNumber}
  🔐 Security: Enabled
  =================================
  `);
});