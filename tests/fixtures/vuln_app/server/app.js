const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const app = express();
app.use(cors({ origin: '*' }));
const authMiddleware = require('./auth');

app.post('/api/login', (req, res) => {
  const token = jwt.sign({ id: 1 }, 'supersecretjwtkey123');
  res.cookie('session', token);
  res.json({ token });
});
app.get('/api/users/:id', authMiddleware, (req, res) => res.json(db.find(req.params.id)));
app.get('/api/admin/users', authMiddleware, (req, res) => res.json(db.all()));
app.delete('/api/admin/users/:id', (req, res) => res.send('deleted'));
app.post('/api/orders', (req, res) => {
  db.query(`SELECT * FROM orders WHERE owner = ${req.body.owner}`);
  res.send('ok');
});
app.get('/api/report', (req, res) => { eval(req.query.expr); res.send('x'); });
