const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

const JWT_SECRET = process.env.JWT_SECRET || 'parking_system_2026';

// REGISTER
app.post('/api/register', async (req, res) => {
  const { username, email, full_name, phone, password } = req.body;
  if (!username || !email || !full_name || !phone || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  try {
    const hashed = await bcrypt.hash(password, 12);
    await pool.query(
      'INSERT INTO users(username, email, full_name, phone, password) VALUES($1, $2, $3, $4, $5)',
      [username, email, full_name, phone, hashed]
    );
    res.status(201).json({ message: 'Account created successfully!' });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'User already exists' });
    res.status(500).json({ error: 'Server error' });
  }
});

// LOGIN
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  try {
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, result.rows[0].password);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ userId: result.rows[0].id, username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({
      token,
      user: {
        id: result.rows[0].id,
        username: result.rows[0].username,
        email: result.rows[0].email,
        full_name: result.rows[0].full_name,
        phone: result.rows[0].phone
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`🅿️ Auth service running on port ${PORT}`));