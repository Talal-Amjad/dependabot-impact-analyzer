const express = require('express');
const _ = require('lodash');
const router = express.Router();
router.get('/', (req, res) => res.json(_.map([1, 2], (n) => ({ id: n }))));
module.exports = router;
