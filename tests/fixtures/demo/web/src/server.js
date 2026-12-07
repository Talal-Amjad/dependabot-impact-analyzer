const express = require('express');
const _ = require('lodash');
const users = require('./routes/users');
const app = express();
app.use('/users', users);
module.exports = _.identity(app);
